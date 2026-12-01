package app

import (
	"context"
	"errors"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"net/netip"
	"reflect"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	masqueb "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type replacementTestTarget struct{ *fakeBackend }

func (b *replacementTestTarget) Plan(ctx context.Context, req backend.Request, o backend.Observation) (backend.Plan, error) {
	p, err := b.fakeBackend.Plan(ctx, req, o)
	if err != nil || req.Operation == backend.OperationRemove {
		return p, err
	}
	claims := append(p.Resources(),
		domain.ResourceClaim{Kind: domain.ResourceLinkAddress, Key: req.Link.Addresses.Local.Addr().String()},
		domain.ResourceClaim{Kind: domain.ResourceLinkSubnet, Key: req.Link.Addresses.Local.Masked().String()})
	claims, err = validatedClaims(claims)
	if err != nil {
		return nil, err
	}
	obs := o.(fakeObservation)
	return fakePlan{empty: obs.present && sameClaims(obs.resources, claims), resources: claims}, nil
}
func (b *replacementTestTarget) ValidateReplacementTarget(_ context.Context, _ backend.Request, o backend.Observation, _ backend.Plan, _ *backend.AddressRelease) error {
	if o.(fakeObservation).present {
		return errors.New("target occupied")
	}
	return nil
}
func (b *replacementTestTarget) VerifyReplacementVacancy(ctx context.Context, link domain.Link) error {
	o, err := b.Inspect(ctx, link)
	if err != nil {
		return err
	}
	if o.(fakeObservation).present {
		return errors.New("target vacancy not proven")
	}
	return nil
}

func replacementFixture(t *testing.T) (*Engine, *state.FileStore, *managedMASQUEFakeHost, *replacementTestTarget, *managedMASQUERetirer, domain.Link, domain.Link) {
	t.Helper()
	host := &managedMASQUEFakeHost{}
	source, err := masqueb.New(host)
	if err != nil {
		t.Fatal(err)
	}
	target := &replacementTestTarget{newFakeBackend()}
	registry, err := backend.NewRegistry(source, target)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	engine, err := New(registry, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	retirer := &managedMASQUERetirer{}
	engine.SetMASQUERetirementStore(retirer)
	original := testMASQUEDesired()
	original.Underlay.Local = netip.MustParseAddr("192.0.2.10")
	original.Underlay.Peer = netip.MustParseAddr("198.51.100.20")
	next := linkFor(t, "replacement", "10.252.97.2/30", "10.252.97.1/30")
	if _, err := engine.EnsureWithMASQUEProvision(context.Background(), original, func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	return engine, store, host, target, retirer, original, next
}

func TestReplacementTrialRollbackAndCommit(t *testing.T) {
	for _, commit := range []bool{false, true} {
		name := "rollback"
		if commit {
			name = "commit"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e, store, host, target, retirement, old, next := replacementFixture(t)
			sibling := linkFor(t, "unrelated", "10.80.20.0/31", "10.80.20.1/31")
			if _, err := e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			preview, err := e.PreviewReplacement(ctx, old.ID, next)
			if err != nil {
				t.Fatal(err)
			}
			again, err := e.PreviewReplacement(ctx, old.ID, next)
			if err != nil || again.Confirmation != preview.Confirmation || host.stops != 0 || target.applyCount != 1 {
				t.Fatalf("preview not read-only/stable: %v", err)
			}
			if _, err := e.StageReplacement(ctx, old.ID, next, "stale", false); err == nil {
				t.Fatal("stale confirmation accepted")
			}
			p, err := e.StageReplacement(ctx, old.ID, next, preview.Confirmation, false)
			if err != nil || p.Phase != state.ReplacementStaged || host.stops != 0 {
				t.Fatalf("stage: %+v %v", p, err)
			}
			if _, err := e.RestoreAll(ctx); err != nil {
				t.Fatal(err)
			}
			p, err = e.AdvanceReplacement(ctx, old.ID, preview.Confirmation, "cutover", false)
			if err != nil || p.Phase != state.ReplacementTrial || !p.LocalVerified {
				t.Fatalf("begin: %+v %v", p, err)
			}
			s, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			rec, ok := s.Find(old.ID)
			if !ok || !rec.Paused || retirement.calls != 0 || host.stops != 1 {
				t.Fatal("original not retained")
			}
			if _, err := e.Ensure(ctx, next); err == nil {
				t.Fatal("ordinary Ensure bypass")
			}
			if _, err := e.ActivateSaved(ctx, old.ID, ActivationRequest{Action: "resume"}); err == nil {
				t.Fatal("ordinary Resume bypass")
			}
			if _, err := e.Remove(ctx, next.ID); err == nil {
				t.Fatal("ordinary Remove bypass")
			}
			third := linkFor(t, "collision", "10.252.97.2/30", "10.252.97.1/30")
			if _, err := e.Ensure(ctx, third); err == nil {
				t.Fatal("overlapping new Link bypass")
			}
			// Simulate runtime loss; only committed successor and independent
			// Links may be restored while the old Link remains paused.
			delete(target.present, next.ID)
			delete(target.present, sibling.ID)
			if _, err := e.RestoreAll(ctx); err != nil {
				t.Fatal(err)
			}
			if host.starts != 1 || target.present[next.ID] == nil || target.present[sibling.ID] == nil {
				t.Fatal("trial restore lost desired isolation")
			}
			if _, err := e.AdvanceReplacement(ctx, old.ID, preview.Confirmation, "commit", false); err == nil {
				t.Fatal("commit without peer confirmation accepted")
			}
			action := "rollback"
			if commit {
				action = "commit"
			}
			p, err = e.AdvanceReplacement(ctx, old.ID, preview.Confirmation, action, commit)
			if err != nil || !p.Completed {
				t.Fatalf("finalize: %+v %v", p, err)
			}
			s, err = store.Load(ctx)
			if err != nil || len(s.Replacements) != 0 {
				t.Fatalf("journal not settled: %v", err)
			}
			oldRec, hasOld := s.Find(old.ID)
			_, hasNext := s.Find(next.ID)
			if commit {
				if hasOld || !hasNext || retirement.calls != 1 || host.starts != 1 {
					t.Fatal("commit did not retire only old")
				}
			} else if !hasOld || oldRec.Paused || hasNext || retirement.calls != 0 || host.starts != 2 {
				t.Fatal("rollback did not restore original")
			}
			if target.present[sibling.ID] == nil {
				t.Fatal("unrelated runtime removed")
			}
		})
	}
}

func TestReplacementFailedSwitchRetainsRecoveryAndRejectsUnknownTarget(t *testing.T) {
	ctx := context.Background()
	e, store, host, target, retirement, old, next := replacementFixture(t)
	preview, err := e.PreviewReplacement(ctx, old.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StageReplacement(ctx, old.ID, next, preview.Confirmation, false); err != nil {
		t.Fatal(err)
	}
	target.failVerifyOnce = true
	if _, err := e.AdvanceReplacement(ctx, old.ID, preview.Confirmation, "cutover", false); err == nil {
		t.Fatal("expected target verification failure")
	}
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, ok := s.FindReplacement(old.ID)
	original, exists := s.Find(old.ID)
	if !ok || op.Phase != state.ReplacementSwitching || !exists || !original.Paused || retirement.calls != 0 {
		t.Fatal("failed switch lost recovery intent")
	}
	// Unknown, uncommitted runtime must not be destroyed or adopted.
	target.present[next.ID] = preview.SuccessorClaims
	if _, err := e.AdvanceReplacement(ctx, old.ID, preview.Confirmation, "rollback", false); err == nil {
		t.Fatal("rollback proceeded without vacancy")
	}
	if target.present[next.ID] == nil || host.starts != 1 {
		t.Fatal("uncertain target removed or original resumed")
	}
	delete(target.present, next.ID) // isolated observation fixture, not runtime repair
	p, err := e.AdvanceReplacement(ctx, old.ID, preview.Confirmation, "continue", false)
	if err != nil || !p.Completed || host.starts != 2 || retirement.calls != 0 {
		t.Fatalf("resume recorded rollback: %+v %v", p, err)
	}
}

func TestReplacementRollbackRechecksOriginalAddressVacancy(t *testing.T) {
	ctx := context.Background()
	e, store, host, target, retire, old, next := replacementFixture(t)
	p, err := e.PreviewReplacement(ctx, old.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StageReplacement(ctx, old.ID, next, p.Confirmation, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "cutover", false); err != nil {
		t.Fatal(err)
	}
	host.replacementAddressError = errors.New("foreign address collision")
	if _, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "rollback", false); err == nil {
		t.Fatal("restored original over foreign address")
	}
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, ok := s.FindReplacement(old.ID)
	r, found := s.Find(old.ID)
	if !ok || op.Phase != state.ReplacementRollingBack || !found || !r.Paused || host.starts != 1 || retire.calls != 0 || target.present[next.ID] != nil {
		t.Fatal("failed rollback lost original or journal")
	}
	host.replacementAddressError = nil
	if out, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "continue", false); err != nil || !out.Completed || host.starts != 2 {
		t.Fatalf("resume after proven vacancy: %+v %v", out, err)
	}
}

func TestReplacementStagedDependencyChangeAndCancellation(t *testing.T) {
	ctx := context.Background()
	e, store, host, _, retire, old, next := replacementFixture(t)
	p, err := e.PreviewReplacement(ctx, old.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StageReplacement(ctx, old.ID, next, p.Confirmation, false); err != nil {
		t.Fatal(err)
	}
	dep := linkFor(t, "new dependent", "10.252.100.1/30", "10.252.100.2/30")
	dep.Underlay.Local, dep.Underlay.Peer = old.Addresses.Local.Addr(), old.Addresses.Peer.Addr()
	if _, err := e.Ensure(ctx, dep); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "cutover", false); err == nil || host.stops != 0 {
		t.Fatal("unconfirmed changed dependency allowed cutover")
	}
	if out, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "rollback", false); err != nil || !out.Completed {
		t.Fatalf("cancel: %+v %v", out, err)
	}
	s, err := store.Load(ctx)
	if err != nil || len(s.Replacements) != 0 || retire.calls != 0 || host.stops != 0 {
		t.Fatal("cancel affected original")
	}
}

func TestReplacementVisibleButUnconfirmedPublicationRequiresDurability(t *testing.T) {
	ctx := context.Background()
	e, store, host, target, _, old, next := replacementFixture(t)
	p, err := e.PreviewReplacement(ctx, old.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	w := &wssUncertainPublicationStore{Store: store, failures: 1}
	e.store = w
	if _, err := e.StageReplacement(ctx, old.ID, next, p.Confirmation, false); err == nil || host.stops != 0 || target.applyCount != 0 {
		t.Fatal("uncertain staged publication performed effects")
	}
	if _, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "continue", false); err == nil || host.stops != 0 {
		t.Fatal("staging did not require explicit cutover")
	}
	w.failures = 1
	if _, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "cutover", false); err == nil || host.stops != 0 || target.applyCount != 0 {
		t.Fatal("unconfirmed cutover phase performed effects")
	}
	s, err := store.Load(ctx)
	op, ok := s.FindReplacement(old.ID)
	if err != nil || !ok || op.Phase != state.ReplacementSwitching {
		t.Fatal("expected visible switching intent", err)
	}
	w.failures = 1
	if _, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "continue", false); err == nil || host.stops != 0 || target.applyCount != 0 {
		t.Fatal("retry trusted merely visible intent")
	}
	r, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "continue", false)
	if err != nil || r.Phase != state.ReplacementTrial || !r.LocalVerified {
		t.Fatalf("durable retry failed: %+v %v", r, err)
	}
}

func TestReplacementExpectedPhaseAdmission(t *testing.T) {
	ctx := context.Background()
	e, store, host, target, retire, old, next := replacementFixture(t)
	p, err := e.PreviewReplacement(ctx, old.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StageReplacement(ctx, old.ID, next, p.Confirmation, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AdvanceReplacementAtPhase(ctx, old.ID, p.Confirmation, "cutover", false, state.ReplacementStaged); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"rollback", "continue", "verify", "commit", "cutover"} {
		if _, err := e.AdvanceReplacementAtPhase(ctx, old.ID, p.Confirmation, action, true, state.ReplacementStaged); err == nil || stlerr.Public(err).ReasonCode != "replacement_confirmation_stale" {
			t.Fatalf("stale %s accepted: %v", action, err)
		}
	}
	after, err := store.Load(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || host.starts != 1 || host.stops != 1 || target.present[next.ID] == nil || retire.calls != 0 {
		t.Fatal("stale action changed trial")
	}
	if r, err := e.AdvanceReplacementAtPhase(ctx, old.ID, p.Confirmation, "rollback", false, state.ReplacementTrial); err != nil || !r.Completed || r.FromPhase != state.ReplacementTrial {
		t.Fatalf("fresh rollback: %+v %v", r, err)
	}
}

func TestReplacementPausedOriginalDoesNotNeedUnavailableUnderlay(t *testing.T) {
	ctx := context.Background()
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "rollback", true: "commit"}[commit], func(t *testing.T) {
			e, store, host, _, retire, old, next := replacementFixture(t)
			next.Underlay.Local = netip.MustParseAddr("192.0.2.11")
			host.replacementUnderlayError = errors.New("original physical address unavailable")
			if _, err := e.PreviewReplacement(ctx, old.ID, next); err == nil {
				t.Fatal("active-original restart preflight skipped")
			}
			if _, err := e.ActivateSaved(ctx, old.ID, ActivationRequest{Action: "pause"}); err != nil {
				t.Fatal(err)
			}
			host.replacementMaterialError = errors.New("original material unavailable")
			if _, err := e.PreviewReplacement(ctx, old.ID, next); err == nil {
				t.Fatal("paused original material not checked")
			}
			host.replacementMaterialError = nil
			p, err := e.PreviewReplacement(ctx, old.ID, next)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.StageReplacement(ctx, old.ID, next, p.Confirmation, false); err != nil {
				t.Fatal(err)
			}
			if r, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "cutover", false); err != nil || !r.LocalVerified {
				t.Fatalf("cutover: %+v %v", r, err)
			}
			action := "rollback"
			if commit {
				action = "commit"
			}
			if r, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, action, commit); err != nil || !r.Completed {
				t.Fatalf("terminal: %+v %v", r, err)
			}
			s, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			original, hasOld := s.Find(old.ID)
			_, hasNext := s.Find(next.ID)
			if host.starts != 1 || host.stops != 1 || len(s.Replacements) != 0 {
				t.Fatal("paused original activated or journal left")
			}
			if commit {
				receipt, ok := s.FindMASQUERemovalReceipt(old.ID)
				if hasOld || !hasNext || retire.calls != 1 || !ok || !receipt.Retired {
					t.Fatal("original retirement not confirmed")
				}
			} else if !hasOld || !original.Paused || original.Desired != old || hasNext || retire.calls != 0 {
				t.Fatal("paused original intent/material lost")
			}
		})
	}
}

func TestReplacementTerminalTypedPublicationUncertainty(t *testing.T) {
	ctx := context.Background()
	e, store, host, target, retire, old, next := replacementFixture(t)
	p, err := e.PreviewReplacement(ctx, old.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StageReplacement(ctx, old.ID, next, p.Confirmation, false); err != nil {
		t.Fatal(err)
	}
	w := &wssUncertainPublicationStore{Store: store, failures: 1}
	e.store = w
	r, err := e.AdvanceReplacement(ctx, old.ID, p.Confirmation, "rollback", false)
	var terminal *ReplacementTerminalPublicationError
	var publication *state.PublicationError
	if r.Completed || r.LocalVerified || !errors.As(err, &terminal) || !errors.As(err, &publication) || terminal.Terminal.Outcome != "cancelled" || terminal.Terminal.Publication != "unconfirmed" {
		t.Fatalf("lost typed terminal uncertainty: %+v %v", r, err)
	}
	token := terminal.Terminal.RecoveryToken
	w.failures = 1
	if tResult, err := e.ReattestReplacementTerminal(ctx, old.ID, token); !errors.As(err, &publication) || tResult.Publication != "unconfirmed" {
		t.Fatalf("reattest trusted uncertain publication: %+v %v", tResult, err)
	}
	if tResult, err := e.ReattestReplacementTerminal(ctx, old.ID, token); err != nil || tResult.Publication != "confirmed" {
		t.Fatalf("reattest failed: %+v %v", tResult, err)
	}
	if host.starts != 1 || host.stops != 0 || target.applyCount != 0 || retire.calls != 0 {
		t.Fatal("State-only terminal recovery performed host effects")
	}
	// A subsequent authorized lifecycle decision invalidates the old exact
	// terminal witness rather than silently attesting a different intent.
	if _, err := e.ActivateSaved(ctx, old.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ReattestReplacementTerminal(ctx, old.ID, token); err == nil {
		t.Fatal("changed original intent accepted by old recovery token")
	}
	if host.starts != 1 || host.stops != 1 || retire.calls != 0 {
		t.Fatal("stale witness changed host")
	}
}
