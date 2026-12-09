package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/ach1992/simple-tun-link/internal/state"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	wg "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/carrier/wss"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func testWSSCreateRequest() wssCreateRequest {
	return wssCreateRequest{
		SchemaVersion: 1, LinkID: domain.LinkID("lnk_0123456789abcdef0123456789abcdef"),
		Underlay:   desiredUnderlayV1{Local: netip.MustParseAddr("198.51.100.21"), Peer: netip.MustParseAddr("203.0.113.34")},
		Addresses:  desiredLinkAddressesV1{Local: netip.MustParsePrefix("10.75.0.1/30"), Peer: netip.MustParsePrefix("10.75.0.2/30")},
		ListenPort: 51821, PeerPort: 51822, Role: "listen", TCPPort: 59443,
		RemoteForwardUDPPort: 53001, LocalKeepalive: 25, PeerKeepalive: 25,
	}
}
func TestR1WSSOfferRoundTripAndSecretsStayOutOfState(t *testing.T) {
	r := testWSSCreateRequest()
	senderKey, senderPub, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer senderKey.Zeroize()
	peerKey, peerPub, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer peerKey.Zeroize()
	sender, peer, err := makeWSSPair(r, r.LinkID, senderPub, peerPub)
	if err != nil {
		t.Fatalf("wss pairing: %v", err)
	}
	serverBundle, clientBundle, err := wss.GeneratePair(r.LinkID, "198.51.100.21")
	if err != nil {
		t.Fatal(err)
	}
	defer serverBundle.Clear()
	defer clientBundle.Clear()
	offer := wssOffer{SchemaVersion: 1, Sender: sender, Receiver: peer,
		ReceiverWGKey: peerKey.SecretWireValue(), ReceiverTLS: clientBundle}
	raw, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, contents, err := decodeWSSOffer(bytes.NewReader(append(raw, '\n')))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	defer rebuilt.clear()
	if string(raw) != string(contents) || rebuilt.Sender != sender || rebuilt.Receiver != peer {
		t.Fatal("WSS handoff identity mismatch")
	}
	generic, _ := json.Marshal(sender)
	if bytes.Contains(generic, []byte(peerKey.SecretWireValue())) ||
		bytes.Contains(generic, clientBundle["client-key.pem"]) ||
		strings.Contains(string(generic), "authorization-headers") {
		t.Fatal("secret material leaked to public desired State")
	}
	tampered := rebuilt
	tampered.Receiver.WireGuard.ListenPort++
	if tampered.validate() == nil {
		t.Fatal("accepted a nonreciprocal WSS peer port")
	}
	other := testWSSCreateRequest()
	other.Role = "dial"
	other.LocalForwardUDPPort = 53004
	other.RemoteForwardUDPPort = 53006
	if _, _, err = makeWSSPair(other, other.LinkID, senderPub, peerPub); err == nil {
		t.Fatal("accepted remote listening side with an irrelevant UDP forwarder")
	}
}

func TestWSSActivationErrorRetainsTypedEvidenceWithoutLeakingCause(t *testing.T) {
	const sentinel = "DO_NOT_EXPOSE_UNTRUSTED_CREDENTIAL_DETAIL"
	id := domain.LinkID("lnk_0123456789abcdef0123456789abcdef")
	observed := stlerr.Wrap(stlerr.CodeApply, "ensure", string(id),
		string(domain.BackendWireGuardWSS), sentinel, fmt.Errorf("%s", sentinel))
	tests := []struct {
		name       string
		evidence   stlerr.OperationEvidence
		reasonCode string
	}{
		{
			name: "partial-apply-rollback-incomplete",
			evidence: stlerr.OperationEvidence{
				Stage: "apply", HostMutation: "attempted", DesiredState: "no_commit_attempted",
				Rollback: "incomplete", CredentialProvision: "attempted",
			},
			reasonCode: "rollback_incomplete",
		},
		{
			name: "rejected-before-host-apply",
			evidence: stlerr.OperationEvidence{
				Stage: "validate", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required",
			},
			reasonCode: "rejected_before_host_apply",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := stlerr.WithEvidence(observed, tt.evidence)
			var stdout, stderr bytes.Buffer
			rc := wssActivationFailure("import-wss", true, id, app.Result{}, err,
				"activation not verified; preserve original private handoff and inspect owned State before retry",
				&stdout, &stderr)
			if rc != 1 || stderr.Len() != 0 {
				t.Fatalf("unexpected CLI return code or stderr: code=%d, stderr=%q", rc, stderr.String())
			}
			if strings.Contains(stdout.String(), sentinel) {
				t.Fatal("untrusted secret-bearing cause leaked into JSON")
			}
			var output lifecycleFailureResponse
			if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
				t.Fatal(err)
			}
			if output.Error == nil || output.Error.Code != stlerr.CodeState ||
				output.Error.Operation != "link_create_wireguard" ||
				output.Error.ReasonCode != tt.reasonCode ||
				output.Error.Detail != "import-wss: activation not verified; preserve original private handoff and inspect owned State before retry" ||
				output.Error.Evidence == nil || *output.Error.Evidence != tt.evidence ||
				output.Outcome != "unconfirmed" || !output.ReconciliationRequired ||
				output.PartialResult == nil || output.PartialResult.LinkID != id {
				t.Fatalf("missing safe field-recovery evidence: %#v", output)
			}
		})
	}
}

func TestVerifyOriginalWSSPendingSender(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	r := testWSSCreateRequest()
	local, pub, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Zeroize()
	peer, peerPub, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Zeroize()
	sender, receiver, err := makeWSSPair(r, r.LinkID, pub, peerPub)
	if err != nil {
		t.Fatal(err)
	}
	server, client, err := wss.GeneratePair(r.LinkID, "198.51.100.21")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Clear()
	defer client.Clear()
	keys, err := wg.NewKeyStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.PutRecipient(sender.ID, []byte(local.SecretWireValue()), pub); err != nil {
		t.Fatal(err)
	}
	if err := wss.Stage(root, sender, server); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(wssOffer{SchemaVersion: 1, Sender: sender, Receiver: receiver, ReceiverWGKey: peer.SecretWireValue(), ReceiverTLS: client})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	digest := setupLinkConfirmation(string(raw))
	if err := state.NewFileStore(root).Update(context.Background(), func(s *state.Snapshot) error {
		s.PendingSenders = append(s.PendingSenders, state.PendingSender{Link: sender, HandoffSHA256: digest})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	opts := &runtimeOptions{stateRoot: root}
	for _, tc := range []struct {
		raw  string
		want bool
	}{{string(raw), true}, {string(raw) + " ", false}} {
		rc, out, _ := creatorRun([]string{"link", "verify-handoff", "--backend", "wireguard-wss", "--stdin", "--confirm", setupLinkConfirmation(tc.raw), "--json"}, tc.raw, opts)
		if (rc == 0) != tc.want || (tc.want && (!strings.Contains(out, "original_digest") || !strings.Contains(out, "pending"))) || strings.Contains(out, peer.SecretWireValue()) {
			t.Fatalf("incorrect pending sender verification: rc=%d want=%v", rc, tc.want)
		}
	}
	after, err := os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("verification changed State")
	}
	if got, err := keys.LocalPublicIdentity(sender.ID); err != nil || got != pub {
		t.Fatal("verification changed credential")
	}
	// Model a completed creator whose response was lost. Use real protected
	// keys and recorded WSS file fingerprints; no network setup in this unit test.
	restrictions := filepath.Join(root, "credentials", "wss", string(sender.ID), "restrictions.yaml")
	if err := wss.WritePrivateNoReplace(restrictions, []byte("fixture-only-original-policy\n")); err != nil {
		t.Fatal(err)
	}
	files, err := wss.CaptureFileIdentity(root, sender)
	if err != nil {
		t.Fatal(err)
	}
	tuned := sender
	tuned.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 37}
	store := state.NewFileStore(root)
	if err := store.Update(context.Background(), func(s *state.Snapshot) error {
		s.DeletePendingSender(sender.ID)
		s.Upsert(state.LinkRecord{Desired: tuned, WSSFiles: files, WSSOrigin: strings.Repeat("a", 32),
			PairingReceipt: state.PairingReceipt{Origin: "sender", HandoffSHA256: digest}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err = os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	rc, out, _ := creatorRun([]string{"link", "verify-handoff", "--backend", "wireguard-wss", "--stdin", "--confirm", digest, "--json"}, string(raw), opts)
	var verified handoffVerificationResult
	if rc != 0 || json.Unmarshal([]byte(out), &verified) != nil || verified.LinkID != sender.ID ||
		verified.Verification != (app.SenderHandoffVerification{Phase: "committed", Proof: "original_digest"}) || strings.Contains(out, peer.SecretWireValue()) {
		t.Fatal("incorrect committed original verification")
	}
	after, err = os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("committed verification rewrote State")
	}
	for _, tc := range []struct {
		name      string
		receipt   state.PairingReceipt
		wantProof string
	}{
		{"historical", state.PairingReceipt{}, "legacy_credential_intent"},
		{"recipient", state.PairingReceipt{Origin: "recipient"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Independently model a historical or imported Link; never
			// rewrite an immutable receipt in an existing State.
			root := filepath.Join(t.TempDir(), "state")
			keys, err := wg.NewKeyStore(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := keys.PutRecipient(sender.ID, []byte(local.SecretWireValue()), pub); err != nil {
				t.Fatal(err)
			}
			if err := wss.Stage(root, sender, server); err != nil {
				t.Fatal(err)
			}
			if err := wss.WritePrivateNoReplace(filepath.Join(root, "credentials", "wss", string(sender.ID), "restrictions.yaml"), []byte("fixture-only-original-policy\n")); err != nil {
				t.Fatal(err)
			}
			files, err := wss.CaptureFileIdentity(root, sender)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.NewFileStore(root).Update(context.Background(), func(s *state.Snapshot) error {
				s.Upsert(state.LinkRecord{Desired: tuned, WSSFiles: files, WSSOrigin: strings.Repeat("a", 32), PairingReceipt: tc.receipt})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			opts := &runtimeOptions{stateRoot: root}
			before, err := os.ReadFile(filepath.Join(root, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			rc, out, _ := creatorRun([]string{"link", "verify-handoff", "--backend", "wireguard-wss", "--stdin", "--confirm", digest, "--json"}, string(raw), opts)
			if tc.wantProof == "" {
				if rc == 0 {
					t.Fatal("recipient receipt was accepted as sender")
				}
			} else {
				var got handoffVerificationResult
				if rc != 0 || json.Unmarshal([]byte(out), &got) != nil ||
					got.Verification != (app.SenderHandoffVerification{Phase: "committed", Proof: tc.wantProof}) {
					t.Fatal("historical material equivalence did not retain its weaker proof")
				}
			}
			after, err := os.ReadFile(filepath.Join(root, "state.json"))
			if err != nil || !bytes.Equal(before, after) || strings.Contains(out, peer.SecretWireValue()) {
				t.Fatal("provenance verification mutated State or exposed private material")
			}
		})
	}
}
