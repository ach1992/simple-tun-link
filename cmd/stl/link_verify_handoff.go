package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/app"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/carrier/wss"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/masquehost"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type handoffVerificationResult struct {
	SchemaVersion int                           `json:"schema_version"`
	Operation     string                        `json:"operation"`
	LinkID        domain.LinkID                 `json:"link_id"`
	Backend       domain.Backend                `json:"backend"`
	Verification  app.SenderHandoffVerification `json:"verification"`
}

func linkVerifyHandoffCommand(args []string, in io.Reader, out, errOut io.Writer, opts *runtimeOptions) int {
	const op = "link_verify_handoff"
	asJSON := slices.Contains(args, "--json")
	fail := func(code stlerr.Code, detail string) int {
		return readCommandError(out, errOut, asJSON, code, op, detail)
	}
	if !((len(args) == 5 || len(args) == 6 && args[5] == "--json") && args[0] == "--backend" && args[2] == "--stdin" && args[3] == "--confirm") {
		return fail(stlerr.CodeInvalid, "usage: stl link verify-handoff --backend BACKEND --stdin --confirm SHA256 [--json]")
	}
	kind := domain.Backend(args[1])
	root := createStateRoot(opts)
	var offer app.CarrierSenderHandoff
	var verify func(context.Context, *app.Engine) (app.SenderHandoffVerification, error)
	matches := func(raw string) bool {
		return subtle.ConstantTimeCompare([]byte(setupLinkConfirmation(raw)), []byte(args[4])) == 1
	}
	switch kind {
	case domain.BackendIPsec:
		raw, err := readSetupLink(in)
		if err != nil || !matches(raw) {
			return fail(stlerr.CodeInvalid, "invalid or unconfirmed original private handoff")
		}
		parsed, err := pairing.DecodeSetupLink(raw)
		if err != nil {
			return fail(stlerr.CodeInvalid, "invalid original IPsec handoff")
		}
		defer parsed.ClearRecipientCredential()
		if !importableIPsecOffer(parsed) {
			return fail(stlerr.CodeInvalid, "unsupported original IPsec handoff")
		}
		offer.Sender = parsed.Link()
		secret := parsed.RecipientCredential()
		defer clear(secret)
		keys, err := ipsecbackend.NewPSKStore(root)
		if err != nil {
			return fail(stlerr.CodeState, "protected IPsec store unavailable")
		}
		verify = func(ctx context.Context, e *app.Engine) (app.SenderHandoffVerification, error) {
			return e.VerifyIPsecSenderHandoff(ctx, offer.Sender, args[4], secret, keys, nil)
		}
	case domain.BackendWireGuardWSS:
		parsed, raw, err := decodeWSSOffer(in)
		if err != nil {
			return fail(stlerr.CodeInvalid, "invalid original WSS handoff")
		}
		defer parsed.clear()
		defer clear(raw)
		if !matches(string(raw)) {
			return fail(stlerr.CodeInvalid, "original handoff confirmation differs")
		}
		offer.Sender, offer.Receiver, offer.PeerMaterial = parsed.Sender, parsed.Receiver, parsed.ReceiverTLS
		offer.VerifyLocalPair = wss.VerifySenderPair
	case domain.BackendWireGuardQUIC:
		parsed, raw, err := decodeQUICOffer(in)
		if err != nil {
			return fail(stlerr.CodeInvalid, "invalid original QUIC handoff")
		}
		defer parsed.clear()
		defer clear(raw)
		if !matches(string(raw)) {
			return fail(stlerr.CodeInvalid, "original handoff confirmation differs")
		}
		offer.Sender, offer.Receiver, offer.PeerMaterial = parsed.Sender, parsed.Receiver, parsed.ReceiverTLS
	case domain.BackendMASQUE:
		parsed, raw, err := decodeMASQUEOffer(in, root)
		if err != nil {
			return fail(stlerr.CodeInvalid, "invalid original MASQUE handoff")
		}
		defer parsed.Clear()
		defer clear(raw)
		if !matches(string(raw)) {
			return fail(stlerr.CodeInvalid, "original handoff confirmation differs")
		}
		offer.Sender, offer.Receiver, offer.PeerMaterial = parsed.Sender, parsed.Receiver, parsed.ReceiverMaterial
		offer.VerifyLocalPair = verifyMASQUESenderPair
	default:
		return fail(stlerr.CodeUnsupported, "unsupported sender verification backend")
	}
	if offer.Sender.Backend != kind {
		return fail(stlerr.CodeInvalid, "selected backend and handoff differ")
	}
	if verify == nil {
		if kind != domain.BackendMASQUE {
			keys, err := wgbackend.NewKeyStore(root)
			if err != nil {
				return fail(stlerr.CodeState, "protected sender key store unavailable")
			}
			offer.Keys = keys
		}
		offer.Digest = args[4]
		verify = func(ctx context.Context, e *app.Engine) (app.SenderHandoffVerification, error) {
			return e.VerifyCarrierSenderHandoff(ctx, offer)
		}
	}
	engine, err := buildRuntimeEngine(runtimeOptions{stateRoot: root})
	if err != nil {
		return fail(stlerr.CodeState, "sender verification runtime unavailable")
	}
	ctx, cancel, err := signalLinkOperationContext(lifecycleTimeLimit)
	if err != nil {
		return fail(stlerr.CodeInvalid, "invalid operation deadline")
	}
	defer cancel()
	proof, err := verify(ctx, engine)
	if err != nil {
		code := stlerr.CodeOf(err)
		if code == stlerr.CodeInternal {
			code = stlerr.CodeState
		}
		return fail(code, "original sender identity or protected material unverified; retain original private handoff and inspect State")
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(handoffVerificationResult{SchemaVersion: jsonSchemaVersion, Operation: op, LinkID: offer.Sender.ID, Backend: kind, Verification: proof}); err != nil {
			return 1
		}
	} else {
		fmt.Fprintf(out, "Saved sender verification for %s: %s (%s); reconciliation required: %t. No host or peer health assertion.\n", offer.Sender.ID, proof.Phase, proof.Proof, proof.ReconciliationRequired)
	}
	return 0
}

func verifyMASQUESenderPair(root string, sender, receiver domain.Link, _ state.LinkRecord, material map[string][]byte) error {
	return masquehost.VerifySenderPair(root, sender, receiver, material)
}
