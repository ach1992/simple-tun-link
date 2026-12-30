package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type setupReport struct {
	machine             bool
	Confirmation        string                    `json:"confirmation,omitempty"`
	Version             int                       `json:"schema_version"`
	Operation           string                    `json:"operation"`
	ID                  domain.LinkID             `json:"link_id,omitempty"`
	Phase               string                    `json:"phase"`
	Retain              bool                      `json:"retain_original"`
	Evidence            *stlerr.OperationEvidence `json:"evidence,omitempty"`
	Creator             string                    `json:"creator,omitempty"`
	Recipient           string                    `json:"recipient,omitempty"`
	Outer               string                    `json:"outer,omitempty"`
	CreatorAlternates   []netip.AddrPort          `json:"creator_alternates,omitempty"`
	RecipientAlternates []netip.AddrPort          `json:"recipient_alternates,omitempty"`
	CreatorPrivate      string                    `json:"creator_private,omitempty"`
	RecipientPrivate    string                    `json:"recipient_private,omitempty"`
	Role                string                    `json:"role,omitempty"`
	Proof               string                    `json:"proof,omitempty"`
	Revision            string                    `json:"revision,omitempty"`
	Incarnation         string                    `json:"incarnation,omitempty"`
	PeerVerified        bool                      `json:"peer_delivery_verified"`
}

func linkSpoofCommand(args []string, out, errOut io.Writer, opts *runtimeOptions) int {
	if len(args) == 0 {
		return 2
	}
	r := setupReport{Version: 1, Operation: args[0], Phase: "input_rejected"}
	r.Retain = args[0] != "create-spoof"
	machine, human := false, false
	for _, a := range args[1:] {
		name, value, has := strings.Cut(a, "=")
		if name != "-json" && name != "--json" {
			continue
		}
		v, e := strconv.ParseBool(value)
		if !has || v || e != nil {
			machine = true
		} else {
			human = true
		}
	}
	if machine && human && args[0] != "spoof-status" {
		_ = json.NewEncoder(out).Encode(r)
		return 2
	}
	if !machine || args[0] == "spoof-status" {
		return runSpoofCommand(args, out, errOut, opts, &r)
	}
	// Never forward a flag diagnostic, OS error, or partially formatted human result.
	r.machine = true
	var buf strings.Builder
	rc := runSpoofCommand(args, &buf, io.Discard, opts, &r)
	if rc != 0 {
		if json.NewEncoder(out).Encode(r) != nil {
			return 1
		}
		return rc
	}
	if !json.Valid([]byte(buf.String())) {
		return 1
	}
	if _, err := io.WriteString(out, buf.String()); err != nil {
		return 1
	}
	return 0
}

func matchesIssuance(m spoofhost.Material, o pairing.SpoofSetup) bool {
	code, err := o.EncodeSensitive()
	return err == nil && (m.Issuance() == "" || m.Issuance() == m.WithIssuance(code).Issuance())
}

// An omitted guard permits discovery. An explicit empty or repeated guard
// must never silently discard the caller's selection.
func setupGuard(f *flag.FlagSet, name string) *string {
	var value string
	f.Func(name, "exact "+name, func(v string) error {
		if value != "" || strings.TrimSpace(v) == "" {
			return errors.New("expected a single nonempty selection")
		}
		value = v
		return nil
	})
	return &value
}

func reviewSpoof(args []string, out io.Writer, opts *runtimeOptions) int {
	r := setupReport{Version: 1, Operation: "review-spoof", Retain: true, Proof: "none"}
	finish := func(phase string, rc int) int {
		r.Phase = phase
		if json.NewEncoder(out).Encode(r) != nil {
			return 1
		}
		return rc
	}
	f := flag.NewFlagSet("review-spoof", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	allocate := f.Bool("allocate-id", false, "")
	path := setupGuard(f, "setup")
	machine := f.Bool("json", false, "")
	role := setupGuard(f, "role")
	id := setupGuard(f, "link-id")
	recipient := setupGuard(f, "recipient")
	rev := setupGuard(f, "revision")
	inc := setupGuard(f, "incarnation")
	expected := setupGuard(f, "phase")
	if f.Parse(args) != nil || f.NArg() != 0 || !*machine || (*role != "" && *role != "creator" && *role != "recipient") {
		return finish("input_rejected", 2)
	}
	if *allocate {
		if f.NFlag() != 2 {
			return finish("input_rejected", 2)
		}
		generated, e := domain.NewLinkID()
		if e != nil {
			return finish("allocation_failed", 1)
		}
		r.ID = generated
		r.Retain = false
		return finish("candidate", 0)
	}
	o, token, err := readProtectedOffer(*path)
	if err != nil {
		return finish("invalid_setup", 1)
	}
	r.ID = o.LinkID()
	r.Outer = o.OuterProtocol()
	r.CreatorAlternates = o.CreatorAlternates()
	r.RecipientAlternates = o.RecipientAlternates()
	r.Creator = o.CreatorEndpoint().String()
	r.Recipient = o.RecipientEndpoint().String()
	r.CreatorPrivate = o.CreatorPrivateIPv4().String()
	r.RecipientPrivate = o.RecipientPrivateIPv4().String()
	if (*id != "" && *id != string(r.ID)) || (*recipient != "" && *recipient != r.Recipient) {
		return finish("conflicting", 1)
	}
	if *role == "" {
		if *inc != "" || *rev != "" || *expected != "" {
			return finish("input_rejected", 2)
		}
		r.Confirmation = token
		return finish("preview", 0)
	}
	root := state.DefaultRoot
	if opts != nil {
		root = opts.stateRoot
	}
	phase := r.inspectSetup(root, o, *role)
	if phase != "committed" && phase != "pending" {
		return finish(phase, 1)
	}
	if (*inc != "" && *inc != r.Incarnation) || (*rev != "" && *rev != r.Revision) || (*expected != "" && *expected != phase) {
		r.Proof = "none"
		return finish("conflicting", 1)
	}
	r.Confirmation = token
	return finish(phase, 0)
}

// Read only protected local evidence. No Engine initialization, host probes,
// route changes or inferred peer connectivity. A preview alone proves nothing.
func (r *setupReport) inspectSetup(root string, o pairing.SpoofSetup, role string) string {
	store := state.NewFileStore(root)
	snapshot, err := store.LoadCommitted(context.Background())
	if err != nil {
		return "reconciliation_required"
	}
	if retired, ok := snapshot.FindSpoofRemovalReceipt(r.ID); ok {
		if retired.Retired {
			return "retired"
		}
		return "reconciliation_required"
	}
	record, saved := snapshot.Find(r.ID)
	if _, ok := snapshot.FindReplacement(r.ID); ok {
		return "conflicting"
	}
	if _, ok := snapshot.FindLocalHostOperation(r.ID); ok {
		return "reconciliation_required"
	}
	pending, staged := snapshot.FindPendingSpoof(r.ID)
	if !saved && !staged && snapshot.RetainedIdentity(r.ID) {
		return "conflicting"
	}
	if !saved && !staged {
		return "reconciliation_required"
	}
	if saved && (record.Desired.Backend != domain.BackendSpoof || record.Desired.Spoof.Role != role) {
		return "conflicting"
	}
	if err := spoofhost.CheckProtectedDirectories(root, r.ID); err != nil {
		return "reconciliation_required"
	}
	m, _, err := spoofhost.ReadMaterial(root, r.ID, "")
	if err != nil {
		return "reconciliation_required"
	}
	pub, err := m.PublicKey()
	if err != nil || m.Role() != role || m.BootstrapKey() != o.Secret() || (role == "creator" && pub != o.CreatorPublicKey()) || !matchesIssuance(m, o) {
		return "conflicting"
	}
	cfg, err := spoofhost.ReadConfig(root, r.ID)
	if err != nil {
		return "reconciliation_required"
	}
	c := cfg.Link.Spoof
	reconstructed, err := spoofLinkFromSetup(o, m, c.SourceFile, c.Interface, c.TxProfile, c.DiscoveryPPS, c.BackgroundPPS, c.PrivateMTU, c.ManageIngress, spoofLocalNetwork{BindIPv4: c.BindIPv4.String(), BindPort: c.BindPort, BindAlternates: c.BindAlternates, IngressInterface: c.IngressInterface})
	if err != nil || reconstructed != cfg.Link {
		return "conflicting"
	}
	if staged && !spoofhost.MatchesConfig(pending, cfg) {
		return "conflicting"
	}
	phase := "pending"
	if saved {
		if !spoofhost.MatchesConfig(record.Desired, cfg) {
			return "conflicting"
		}
		r.Revision = record.ProviderIdentity.Revision
		r.Incarnation = record.ProviderIdentity.Incarnation
		phase = "committed"
	}
	latest, err := store.LoadCommitted(context.Background())
	if err != nil {
		return "reconciliation_required"
	}
	now, exists := latest.Find(r.ID)
	current, stillPending := latest.FindPendingSpoof(r.ID)
	_, local := latest.FindLocalHostOperation(r.ID)
	_, replacing := latest.FindReplacement(r.ID)
	if local || replacing || stillPending != staged || current != pending || exists != saved || now.ProviderIdentity != record.ProviderIdentity || now.Desired != record.Desired || latest.RetainedIdentity(r.ID) != snapshot.RetainedIdentity(r.ID) {
		return "reconciliation_required"
	}
	r.Role = role
	r.Proof = "recipient_equivalent"
	if role == "creator" {
		r.Proof = "historical_equivalence"
		if m.Issuance() != "" && (!saved || r.Incarnation != "") {
			r.Proof = "original_digest"
		}
	}
	return phase
}
