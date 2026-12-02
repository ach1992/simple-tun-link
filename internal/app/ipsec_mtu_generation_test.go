package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/managedmtu"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Test-only adapter for deterministic Engine sequencing. No host commands or
// VICI calls execute; creation phases use the real Engine journal callbacks.
type ipsecGenerationFixture struct {
	e                                          *Engine
	profile                                    ipsec.Profile
	local                                      backend.LocalActivation
	mtu, writes, routes, adminWrites, connects int
	wrongIndex, routeUnavailable, wrongSource  bool
	loadVICI                                   bool
}
type ipsecGenerationObservation struct {
	local  backend.LocalActivation
	claims []domain.ResourceClaim
}

func (o ipsecGenerationObservation) LocalActivation() backend.LocalActivation  { return o.local }
func (o ipsecGenerationObservation) ObservedResources() []domain.ResourceClaim { return o.claims }

type ipsecGenerationPlan struct {
	before   backend.LocalActivation
	claims   []domain.ResourceClaim
	loadVICI bool
}

func (p ipsecGenerationPlan) Empty() bool                       { return false }
func (p ipsecGenerationPlan) Resources() []domain.ResourceClaim { return p.claims }
func (p ipsecGenerationPlan) NeedsIPsecXFRMCreate() bool        { return p.before.State == "absent" }
func (p ipsecGenerationPlan) NeedsIPsecVICILoad() bool          { return p.loadVICI || p.NeedsIPsecXFRMCreate() }
func (p ipsecGenerationPlan) IPsecRetainedIfIndex() int         { return p.before.IfIndex }
func (p ipsecGenerationPlan) VerifyAppliedObservation(o backend.Observation) error {
	if !p.NeedsIPsecXFRMCreate() && o.(ipsecGenerationObservation).local.IfIndex != p.before.IfIndex {
		return errors.New("retained generation mismatch")
	}
	return nil
}
func (f *ipsecGenerationFixture) Kind() domain.Backend { return domain.BackendIPsec }
func (f *ipsecGenerationFixture) Inspect(_ context.Context, _ domain.Link) (backend.Observation, error) {
	var claims []domain.ResourceClaim
	if f.local.State != "absent" {
		claims = f.profile.ResourceClaims()
	}
	return ipsecGenerationObservation{f.local, claims}, nil
}
func (f *ipsecGenerationFixture) Plan(_ context.Context, _ backend.Request, o backend.Observation) (backend.Plan, error) {
	return ipsecGenerationPlan{o.(ipsecGenerationObservation).local, f.profile.ResourceClaims(), f.loadVICI}, nil
}
func (f *ipsecGenerationFixture) Validate(context.Context, backend.Request, backend.Observation, backend.Plan) error {
	return nil
}
func (f *ipsecGenerationFixture) CredentialDigest(domain.LinkID) (string, error) {
	return strings.Repeat("a", 64), nil
}
func (f *ipsecGenerationFixture) Connect(context.Context, domain.Link, []domain.ResourceClaim) error {
	f.connects++
	return nil
}
func (f *ipsecGenerationFixture) Apply(ctx context.Context, req backend.Request, _ backend.Observation, p backend.Plan) (backend.Rollback, error) {
	old := f.local
	if p.(ipsecGenerationPlan).NeedsIPsecXFRMCreate() {
		if err := f.e.advanceIPsecXFRMPhase(ctx, f.profile, state.IPsecXFRMPrepared, state.IPsecXFRMIssuingCreate, 0); err != nil {
			return nil, err
		}
		for _, edge := range [][2]string{{state.IPsecXFRMIssuingCreate, state.IPsecXFRMIndexed}, {state.IPsecXFRMIndexed, state.IPsecXFRMAliased}, {state.IPsecXFRMAliased, state.IPsecXFRMConfigured}} {
			if err := f.e.advanceIPsecXFRMPhase(ctx, f.profile, edge[0], edge[1], 42); err != nil {
				return nil, err
			}
		}
		f.local = backend.LocalActivation{State: "up", IfIndex: 42}
	}
	if p.(ipsecGenerationPlan).NeedsIPsecVICILoad() {
		for _, edge := range [][2]string{{state.IPsecVICIPrepared, state.IPsecVICIIssuingShared}, {state.IPsecVICIIssuingShared, state.IPsecVICISharedObserved}, {state.IPsecVICISharedObserved, state.IPsecVICIIssuingConnection}, {state.IPsecVICIIssuingConnection, state.IPsecVICIConnectionSeen}} {
			if err := f.e.advanceIPsecVICIPhase(ctx, f.profile, edge[0], edge[1]); err != nil {
				return nil, err
			}
		}
		f.local.State = "up"
		return func(context.Context) error {
			if old.State != "absent" {
				f.local = old
			}
			return errors.New("fixture reconstruction journal retained")
		}, nil
	}
	f.adminWrites++
	f.local.State = "up"
	return func(context.Context) error { f.local = old; return nil }, nil
}
func (f *ipsecGenerationFixture) Verify(ctx context.Context, r backend.Request) (backend.Observation, error) {
	return f.Inspect(ctx, r.Link)
}
func (f *ipsecGenerationFixture) Run(_ context.Context, name string, args ...string) (linux.CommandResult, error) {
	var row map[string]any
	switch {
	case name == "ip" && slices.Contains(args, "route"):
		f.routes++
		if f.routeUnavailable {
			return linux.CommandResult{}, errors.New("route unavailable")
		}
		src := f.profile.Link.Underlay.Local.String()
		if f.wrongSource {
			src = "192.0.2.99"
		}
		row = map[string]any{"dst": f.profile.Link.Underlay.Peer.String(), "dev": "eth0", "prefsrc": src, "mtu": 1500}
	case name == "ip" && slices.Contains(args, "link") && args[len(args)-1] == "eth0":
		row = map[string]any{"ifindex": 2, "ifname": "eth0", "mtu": 1500}
	case name == "ip" && slices.Contains(args, "link") && args[len(args)-1] == f.profile.InterfaceName:
		idx := f.local.IfIndex
		if f.wrongIndex {
			idx++
		}
		alias, _ := linux.OwnerTag(f.profile.Link.ID)
		row = map[string]any{"ifindex": idx, "ifname": f.profile.InterfaceName, "ifalias": alias, "mtu": f.mtu}
	default:
		return linux.CommandResult{}, fmt.Errorf("unexpected injected MTU command")
	}
	raw, err := json.Marshal([]map[string]any{row})
	return linux.CommandResult{Stdout: raw}, err
}
func newIPsecGenerationFixture(t *testing.T, paused, absent bool, policy domain.MTUPolicy) (*ipsecGenerationFixture, *state.FileStore, domain.Link) {
	t.Helper()
	link := stagedIPsecLink("lnk_11111111111111111111111111111111", "10.84.60.0/31")
	link.MTU = policy
	profile, err := ipsec.NewProfile(link)
	if err != nil {
		t.Fatal(err)
	}
	f := &ipsecGenerationFixture{profile: profile, local: backend.LocalActivation{State: "down", IfIndex: 41}, mtu: 1400}
	if absent {
		f.local = backend.LocalActivation{State: "absent"}
	}
	reg, err := backend.NewRegistry(f, newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	if err = store.Update(context.Background(), func(s *state.Snapshot) error {
		s.Upsert(state.LinkRecord{Desired: link, Paused: paused, OwnedResources: profile.ResourceClaims()})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.e, err = New(reg, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	f.e.SetMTUManager(managedmtu.HostMTUManager{Runner: f, SetByIndex: func(_ context.Context, idx, value int) error {
		f.writes++
		if idx != f.local.IfIndex || f.wrongIndex {
			return errors.New("unexpected write to replacement")
		}
		f.mtu = value
		return nil
	}})
	return f, store, link
}

func TestIPsecEngineMTUBindsOriginalGeneration(t *testing.T) {
	for _, scenario := range []string{"repair", "retained-vici-resume", "create-resume"} {
		for _, replacement := range []bool{false, true} {
			for _, alreadyEqual := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/replacement=%t/alreadyEqual=%t", scenario, replacement, alreadyEqual), func(t *testing.T) {
					ctx := context.Background()
					paused, create := scenario != "repair", scenario == "create-resume"
					f, store, link := newIPsecGenerationFixture(t, paused, create, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1320})
					f.loadVICI = scenario == "retained-vici-resume"
					f.wrongIndex = replacement
					if alreadyEqual {
						f.mtu = 1320
					}
					oldMTU := f.mtu
					var err error
					if paused {
						_, err = f.e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "resume"})
					} else {
						_, err = f.e.Repair(ctx, link.ID, nil)
					}
					saved, loadErr := store.Load(ctx)
					if loadErr != nil {
						t.Fatal(loadErr)
					}
					rec, _ := saved.Find(link.ID)
					_, reapply := saved.FindIPsecReapplyOperation(link.ID)
					_, device := saved.FindIPsecXFRMOperation(link.ID)
					if replacement {
						if err == nil || f.writes != 0 || rec.Paused != paused || reapply != paused || device != create || f.mtu != oldMTU {
							t.Fatalf("replacement was adopted or journal lost: err=%v writes=%d", err, f.writes)
						}
					} else {
						writes := 1
						if alreadyEqual {
							writes = 0
						}
						if err != nil || f.writes != writes || f.mtu != 1320 || rec.Paused || reapply || device {
							t.Fatalf("original generation was not committed: err=%v writes=%d", err, f.writes)
						}
					}
				})
			}
		}
	}
}

func TestIPsecRetainedActivationDoesNotRecomputeMTU(t *testing.T) {
	for _, mode := range []domain.MTUMode{domain.MTUManual, domain.MTUAuto} {
		for _, action := range []string{"resume", "restart"} {
			for _, missing := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/missing=%t", mode, action, missing), func(t *testing.T) {
					policy := domain.MTUPolicy{Mode: mode}
					if mode == domain.MTUManual {
						policy.Bytes = 1320
					}
					f, store, link := newIPsecGenerationFixture(t, action == "resume", false, policy)
					if action == "restart" {
						f.local.State = "up"
					}
					f.routeUnavailable = missing
					f.wrongSource = !missing
					r, err := f.e.ActivateSaved(context.Background(), link.ID, ActivationRequest{Action: action})
					saved, loadErr := store.Load(context.Background())
					if loadErr != nil {
						t.Fatal(loadErr)
					}
					rec, _ := saved.Find(link.ID)
					if err != nil || r.LocalActivation == nil || r.LocalActivation.State != "up" || f.routes != 0 || f.writes != 0 || f.mtu != 1400 || rec.Paused || rec.Desired != link || len(saved.IPsecReapplyOperations) != 0 || len(saved.IPsecXFRMOperations) != 0 {
						t.Fatalf("retained local activation depended on MTU/route: %v", err)
					}
				})
			}
		}
	}
}

func TestIPsecPausedJournalBlocksConnectAndRestoreButNotSibling(t *testing.T) {
	ctx := context.Background()
	f, store, link := newIPsecGenerationFixture(t, true, false, domain.MTUPolicy{})
	sibling := linkFor(t, "independent", "10.84.62.0/31", "10.84.62.1/31")
	if _, err := f.e.Ensure(ctx, sibling); err != nil {
		t.Fatal(err)
	}
	if err := f.e.ConnectIPsec(ctx, link.ID); err == nil || stlerr.Public(err).ReasonCode != "link_paused" || stlerr.EvidenceOf(err) == nil || stlerr.EvidenceOf(err).HostMutation != "not_attempted" {
		t.Fatalf("paused Connect lacked pre-effect denial: %v", err)
	}
	for _, phase := range []string{state.IPsecVICIIssuingConnection, state.IPsecVICIConnectionSeen} {
		t.Run(phase, func(t *testing.T) {
			if err := store.Update(ctx, func(s *state.Snapshot) error {
				s.DeleteIPsecReapplyOperation(link.ID)
				s.IPsecReapplyOperations = append(s.IPsecReapplyOperations, state.IPsecReapplyOperation{Intent: link, Nonce: strings.Repeat("b", 32), Phase: phase, RetainedIfIndex: 41, PausedPSKSHA256: strings.Repeat("a", 64)})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			results, err := f.e.RestoreAll(ctx)
			if err == nil || len(results) != 1 || results[0].LinkID != sibling.ID {
				t.Fatalf("paused journal hidden or sibling blocked: %v %+v", err, results)
			}
			if err := f.e.ConnectIPsec(ctx, link.ID); err == nil || stlerr.EvidenceOf(err) == nil || stlerr.EvidenceOf(err).HostMutation != "not_attempted" {
				t.Fatalf("journal Connect lacked pre-effect denial: %v", err)
			}
			if phase == state.IPsecVICIIssuingConnection {
				if _, err := f.e.ReconcileIPsec(ctx, link.ID); err == nil || stlerr.Public(err).ReasonCode != "ipsec_reapply_owner_verification_required" {
					t.Fatalf("uncertain issuance was accepted: %v", err)
				}
			}
			saved, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			op, ok := saved.FindIPsecReapplyOperation(link.ID)
			if !ok || op.Phase != phase || f.adminWrites != 0 || f.connects != 0 || f.local.State != "down" {
				t.Fatal("blocked operations altered journal or interface")
			}
		})
	}
}

func (f *ipsecGenerationFixture) ReconcilePausedReapply(_ context.Context, link domain.Link, claims []domain.ResourceClaim, index int, digest string, expectVICI bool) (bool, error) {
	if link != f.profile.Link || !ipsecClaimsRecordedEngine(claims, f.profile) ||
		index != f.local.IfIndex || digest != strings.Repeat("a", 64) || expectVICI == f.loadVICI {
		return false, errors.New("fixture original generation/credential/issuance mismatch")
	}
	if f.local.State == "down" {
		return false, nil
	}
	f.adminWrites++
	f.local.State = "down"
	return true, nil
}

func TestIPsecPausedReconstructionReconciliationPinsGeneration(t *testing.T) {
	ctx := context.Background()
	f, store, link := newIPsecGenerationFixture(t, true, true, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1320})
	f.wrongIndex = true
	if _, err := f.e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "resume"}); err == nil {
		t.Fatal("expected interrupted reconstruction")
	}
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original := f.local.IfIndex
	f.local.IfIndex++
	f.wrongIndex = false
	if _, err = f.e.ReconcileIPsec(ctx, link.ID); err == nil || stlerr.Public(err).ReasonCode != "ipsec_reapply_owner_verification_required" {
		t.Fatalf("replacement reconciliation must fail: %v", err)
	}
	still, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.adminWrites != 0 || f.writes != 0 || !stateMatchesPrior(still, link.ID, before.Links[0]) ||
		!slices.Equal(still.IPsecReapplyOperations, before.IPsecReapplyOperations) ||
		!slices.Equal(still.IPsecXFRMOperations, before.IPsecXFRMOperations) {
		t.Fatal("replacement reconciliation changed original journal or host")
	}
	f.local.IfIndex = original
	result, err := f.e.ReconcileIPsec(ctx, link.ID)
	if err != nil {
		t.Fatal(err)
	}
	after, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := after.Find(link.ID)
	if !rec.Paused || rec.Desired != link || f.local.State != "down" || f.mtu != 1320 ||
		f.adminWrites != 1 || f.writes != 1 || result.LocalActivation == nil ||
		result.LocalActivation.IfIndex != original || len(after.IPsecReapplyOperations)+len(after.IPsecXFRMOperations) != 0 {
		t.Fatal("proven recovery did not converge to exact paused intent")
	}
}

func TestIPsecReapplyBeyondFormerJournalCountCeiling(t *testing.T) {
	ctx := context.Background()
	f, store, target := newIPsecGenerationFixture(t, true, false, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1320})
	f.loadVICI = true
	const count = 4097
	if err := store.Update(ctx, func(s *state.Snapshot) error {
		for i := 0; i < count; i++ {
			id := domain.LinkID(fmt.Sprintf("lnk_%08x%024x", i+1, i+1))
			link := stagedIPsecLink(id, fmt.Sprintf("10.85.%d.%d/31", i*2/256, i*2%256))
			profile, err := ipsec.NewProfile(link)
			if err != nil {
				return err
			}
			s.Links = append(s.Links, state.LinkRecord{Desired: link, OwnedResources: profile.ResourceClaims()})
			s.IPsecReapplyOperations = append(s.IPsecReapplyOperations, state.IPsecReapplyOperation{
				Intent: link, Nonce: fmt.Sprintf("%032x", i+1), Phase: state.IPsecVICIPrepared,
			})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.ActivateSaved(ctx, target.ID, ActivationRequest{Action: "resume"}); err != nil {
		t.Fatalf("independent reapply rejected by existing journal count: %v", err)
	}
	after, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := after.Find(target.ID)
	if !ok || rec.Paused || f.mtu != 1320 || !slices.Equal(before.IPsecReapplyOperations, after.IPsecReapplyOperations) {
		t.Fatal("reapply failed or unrelated durable journals changed")
	}
}
