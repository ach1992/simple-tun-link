package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type activationHost struct {
	wssVacancyTestHost
	kernel                                      *fakeKernel
	guard, active, loaded, failStart, failGuard bool
	events                                      []string
}

func (h *activationHost) GuardPresent(context.Context, domain.Link) (bool, error) {
	return h.guard, nil
}
func (h *activationHost) HelperPresent(context.Context, domain.Link) (bool, error) {
	return h.active, nil
}
func (h *activationHost) HelperLoaded(context.Context, domain.Link) (bool, error) {
	return h.loaded, nil
}
func (h *activationHost) EnsureGuard(context.Context, domain.Link) (core.Rollback, error) {
	if h.failGuard {
		return nil, errors.New("synthetic guard admission denied")
	}
	h.guard = true
	h.events = append(h.events, "guard")
	return func(context.Context) error { return errors.New("retained guard must not be lifted") }, nil
}
func (h *activationHost) StopHelper(context.Context, domain.Link) (core.Rollback, error) {
	wasActive := h.active
	h.active, h.loaded = false, false
	h.events = append(h.events, "stop")
	return func(context.Context) error {
		if wasActive {
			if !h.guard || !h.kernel.target.Up {
				return errors.New("helper rollback before guarded WG activation")
			}
			h.active, h.loaded = true, true
			h.events = append(h.events, "start")
		}
		return nil
	}, nil
}
func (h *activationHost) StartHelper(context.Context, domain.Link) (core.Rollback, error) {
	if !h.guard || !h.kernel.target.Up {
		return nil, errors.New("helper before guarded WG activation")
	}
	h.active, h.loaded = true, true
	h.events = append(h.events, "start")
	if h.failStart {
		h.failStart = false
		return nil, core.ErrIndeterminateHostEffect
	}
	return func(context.Context) error {
		h.active, h.loaded = false, false
		h.events = append(h.events, "stop")
		return nil
	}, nil
}

type activationWSSFiles struct{}

func (activationWSSFiles) CaptureIdentity(context.Context, domain.Link) (state.WSSFileIdentity, error) {
	d := strings.Repeat("a", 64)
	return state.WSSFileIdentity{Certificate: d, TLSKey: d, TrustCA: d, Authorization: d, Restrictions: d}, nil
}
func (activationWSSFiles) RetireAfterRemove(context.Context, domain.Link, state.WSSFileIdentity) error {
	return nil
}
func (activationWSSFiles) VerifyAbsent(context.Context, domain.Link) error { return nil }

type activationPublicationStore struct {
	state.Store
	id           domain.LinkID
	fault        string
	prepareFault string
	readFault    bool
}

func (s *activationPublicationStore) Load(ctx context.Context) (state.Snapshot, error) {
	if s.readFault {
		s.readFault = false
		return state.Snapshot{}, errors.New("synthetic detached publication readback failure")
	}
	return s.Store.Load(ctx)
}

func (s *activationPublicationStore) Update(ctx context.Context, fn func(*state.Snapshot) error) error {
	published, readFault := false, false
	err := s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		_, had := snapshot.FindWSSCrashOperation(s.id)
		if err := fn(snapshot); err != nil {
			return err
		}
		_, has := snapshot.FindWSSCrashOperation(s.id)
		if !had && has && s.prepareFault != "" {
			fault := s.prepareFault
			s.prepareFault = ""
			if fault == "before" {
				return errors.New("synthetic journal failure before publication")
			}
			published = true
			readFault = fault == "unreadable"
		}
		if had && !has && s.fault != "" {
			fault := s.fault
			s.fault = ""
			if fault == "before" {
				return errors.New("synthetic commit failure before publication")
			}
			published = true
		}
		return nil
	})
	if err == nil && published {
		s.readFault = readFault
		return &state.PublicationError{Cause: errors.New("synthetic visible publication failure")}
	}
	return err
}

func managedActivationEngine(t *testing.T) (*app.Engine, *Backend, domain.Link, *fakeKernel, *activationHost, *activationPublicationStore, state.LinkRecord) {
	t.Helper()
	ctx := context.Background()
	b, l, k, _, originalCtx := ordinaryWSSFixture(t)
	h := &activationHost{kernel: k, guard: true, active: true, loaded: true}
	b.wssHost = h
	b.setAdmin = func(_ context.Context, index int, up bool) error {
		if index != k.target.IfIndex || h.loaded || (up && !h.guard) {
			return errors.New("unsafe managed activation order")
		}
		k.target.Up = up
		if up {
			h.events = append(h.events, "up")
		} else {
			h.events = append(h.events, "down")
		}
		return nil
	}
	obs, err := b.Inspect(originalCtx, l)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(originalCtx, core.Request{Operation: core.OperationEnsure, Link: l}, obs)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := (activationWSSFiles{}).CaptureIdentity(ctx, l)
	record := state.LinkRecord{Desired: l, OwnedResources: plan.Resources(), WSSFiles: files, WSSOrigin: core.WSSOrigin(originalCtx)}
	store := &activationPublicationStore{Store: state.NewFileStore(b.keys.stateRoot), id: l.ID}
	if err = store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(record); return nil }); err != nil {
		t.Fatal(err)
	}
	reg, err := core.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	e, err := app.New(reg, store, state.NewLockManager(b.keys.stateRoot))
	if err != nil {
		t.Fatal(err)
	}
	e.SetWSSRetirementStore(activationWSSFiles{})
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, _ = s.Find(l.ID)
	return e, b, l, k, h, store, record
}
func TestManagedWSSActivationAndRecovery(t *testing.T) {
	ctx := context.Background()
	e, _, l, k, h, store, original := managedActivationEngine(t)
	run := func(action string) (app.Result, error) {
		return e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: action})
	}
	read := func(paused, pending bool) {
		t.Helper()
		s, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := s.Find(l.ID)
		_, journal := s.FindWSSCrashOperation(l.ID)
		if !ok || r.Paused != paused || journal != pending || r.Desired != original.Desired || r.WSSOrigin != original.WSSOrigin || r.WSSFiles != original.WSSFiles || !slices.Equal(r.OwnedResources, original.OwnedResources) || !h.guard || k.target.IfIndex != 17 || k.deletedInterfaces != 0 {
			t.Fatalf("saved or live original changed: paused=%t journal=%t", r.Paused, journal)
		}
	}
	expect := func(action, stateWant string, events []string) {
		t.Helper()
		h.events = nil
		res, err := run(action)
		if err != nil || res.LocalActivation == nil || res.LocalActivation.State != stateWant || res.LocalActivation.IfIndex != 17 || !slices.Equal(h.events, events) {
			t.Fatalf("%s: %+v %v effects=%v", action, res, err, h.events)
		}
	}
	expect("pause", "down", []string{"stop", "down"})
	read(true, false)
	expect("pause", "down", nil)
	if _, err := e.RestoreAll(ctx); err != nil || h.active || k.target.Up {
		t.Fatalf("paused restore: %v", err)
	}
	if _, err := e.Ensure(ctx, l); stlerr.Public(err).ReasonCode != "link_paused" {
		t.Fatalf("Ensure bypass: %v", err)
	}
	if _, err := run("restart"); stlerr.Public(err).ReasonCode != "link_paused" {
		t.Fatalf("Restart bypass: %v", err)
	}
	// Lost helper start ACK after a real effect, then precise original recovery.
	h.failStart = true
	if _, err := run("resume"); err == nil || stlerr.Public(err).ReasonCode != "wss_activation_recovery_required" {
		t.Fatalf("uncertain helper start missing recovery direction: %v", err)
	}
	read(true, true)
	if !h.active || !k.target.Up {
		t.Fatal("injected post-effect failure was not represented")
	}
	if _, err := e.RestoreAll(ctx); err == nil {
		t.Fatal("paused unresolved journal concealed by restore")
	}
	if _, err := run("resume"); err == nil || stlerr.Public(err).ReasonCode != "wss_activation_recovery_required" {
		t.Fatal("pending journal did not block explicit replay")
	}
	k.target.IfIndex = 18
	h.events = nil
	if _, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err == nil || len(h.events) != 0 {
		t.Fatal("replacement interface accepted for recovery")
	}
	k.target.IfIndex = 17
	if recovered, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err != nil || !recovered || h.active || h.loaded || k.target.Up || !slices.Equal(h.events, []string{"stop", "down"}) {
		t.Fatalf("retained recovery: %t %v %v", recovered, err, h.events)
	}
	read(true, false)
	expect("resume", "up", []string{"up", "start"})
	read(false, false)
	expect("resume", "up", nil)
	expect("restart", "up", []string{"stop", "down", "up", "start"})
	read(false, false)
	// A definite final publication failure restores the original active
	// composition and retains a recoverable journal.
	store.fault = "before"
	if _, err := run("pause"); err == nil || !h.active || !k.target.Up {
		t.Fatalf("prior publication rollback: %v", err)
	}
	read(false, true)
	if recovered, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err != nil || !recovered {
		t.Fatalf("journal recovery: %v", err)
	}
	read(false, false)
	// A visible new paused intent is never undone on an ambiguous fsync.
	store.fault = "visible"
	if _, err := run("pause"); err == nil || h.active || h.loaded || k.target.Up {
		t.Fatalf("visible publication rollback: %v", err)
	}
	read(true, false)
}

func TestManagedWSSActivationRequiresExactGuardAndKernel(t *testing.T) {
	ctx := context.Background()
	e, b, l, k, h, _, _ := managedActivationEngine(t)
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	h.events = nil
	k.presharedDrift = true
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "resume"}); err == nil || len(h.events) != 0 {
		t.Fatal("drifted peer admitted")
	}
	k.presharedDrift = false
	b.routes = fakeRoute{source: netip.MustParseAddr("203.0.113.44")}
	original := k.target
	h.guard = false
	res, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "resume"})
	if err != nil || res.LocalActivation == nil || res.LocalActivation.State != "up" || !slices.Equal(h.events, []string{"guard", "up", "start"}) || k.target.IfIndex != original.IfIndex {
		t.Fatalf("guard before provider and helper: %+v %v %v", res, err, h.events)
	}
	_ = b
}

func TestManagedWSSSupersededActivationRecoveryStaysQuiescent(t *testing.T) {
	ctx := context.Background()
	e, _, l, k, h, store, _ := managedActivationEngine(t)
	h.failStart = true
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "restart"}); err == nil {
		t.Fatal("uncertain restart reported success")
	}
	successor := domain.LinkID("lnk_9876543210abcdef0123456789abcdef")
	if err := store.Update(ctx, func(s *state.Snapshot) error {
		r, _ := s.Find(l.ID)
		r.WSSSupersededBy = successor
		s.Upsert(r)
		return nil
	}); err != nil {
		t.Fatalf("journal stranded supersession: %v", err)
	}
	h.events = nil
	h.guard, h.failGuard = false, true
	if retained, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err == nil || !retained || k.target.Up || h.loaded || h.guard || !slices.Equal(h.events, []string{"stop", "down"}) {
		t.Fatalf("superseded recovery without guard falsely succeeded or reactivated: %t %v %v", retained, err, h.events)
	}
	blocked, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	originalJournal, ok := blocked.FindWSSCrashOperation(l.ID)
	if !ok || originalJournal.ActivationIfIndex != 17 {
		t.Fatal("missing exact superseded recovery journal")
	}
	h.events = nil
	h.failGuard = false
	if recovered, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err != nil || !recovered || k.target.Up || h.loaded || !h.guard || !slices.Equal(h.events, []string{"guard"}) {
		t.Fatalf("superseded guarded recovery: %t %v %v", recovered, err, h.events)
	}
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Find(l.ID)
	if r.WSSSupersededBy != successor {
		t.Fatal("supersession revoked")
	}
	if _, ok := s.FindWSSCrashOperation(l.ID); ok {
		t.Fatal("journal retained despite verified quiescence")
	}
}

func TestManagedWSSPauseRestoresMissingGuard(t *testing.T) {
	ctx := context.Background()
	for _, alreadyPaused := range []bool{false, true} {
		name := "active"
		if alreadyPaused {
			name = "paused"
		}
		t.Run(name, func(t *testing.T) {
			e, b, l, k, h, store, original := managedActivationEngine(t)
			if alreadyPaused {
				if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
					t.Fatal(err)
				}
			}
			h.guard = false
			h.events = nil
			ownerCtx, err := core.WithWSSOrigin(ctx, original.WSSOrigin)
			if err != nil {
				t.Fatal(err)
			}
			seen, err := b.ObserveLocalActivation(ownerCtx, l, original.OwnedResources)
			if err != nil || seen.State != "unknown" {
				t.Fatalf("unguarded original presented as verified: %+v %v", seen, err)
			}
			want := []string{"stop", "down", "guard"}
			if alreadyPaused {
				want = []string{"guard"}
			}
			res, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"})
			if err != nil || res.LocalActivation == nil || res.LocalActivation.State != "down" || !h.guard || k.target.Up || h.loaded || !slices.Equal(h.events, want) {
				t.Fatalf("guarded Pause: %+v %v %v", res, err, h.events)
			}
			got, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r, _ := got.Find(l.ID)
			if !r.Paused || r.Desired != original.Desired || r.WSSOrigin != original.WSSOrigin || r.WSSFiles != original.WSSFiles || !slices.Equal(r.OwnedResources, original.OwnedResources) || len(got.WSSCrashOperations) != 0 {
				t.Fatal("Pause changed original material or left journal")
			}
		})
	}
}

func TestManagedWSSGuardFailureRetainsPausedRecovery(t *testing.T) {
	ctx := context.Background()
	e, b, l, k, h, store, original := managedActivationEngine(t)
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	// Interrupted correction of an already-paused original with drift.
	h.guard, h.failGuard = false, true
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err == nil || stlerr.Public(err).ReasonCode != "wss_activation_recovery_required" {
		t.Fatalf("unrestored guard reported success or lacks recovery: %v", err)
	}
	blocked, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, ok := blocked.FindWSSCrashOperation(l.ID)
	if !ok || op.ActivationIfIndex != 17 || !op.PriorPaused {
		t.Fatal("missing exact interrupted Pause journal")
	}
	if _, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err == nil {
		t.Fatal("unprotected paused recovery cleared journal")
	}
	after, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	opAfter, ok := after.FindWSSCrashOperation(l.ID)
	if !ok || opAfter.Nonce != op.Nonce || opAfter.ActivationIfIndex != op.ActivationIfIndex || k.target.Up || h.loaded || h.guard {
		t.Fatal("failed recovery lost original or quarantine")
	}
	ownerCtx, err := core.WithWSSOrigin(ctx, original.WSSOrigin)
	if err != nil {
		t.Fatal(err)
	}
	seen, err := b.ObserveLocalActivation(ownerCtx, l, original.OwnedResources)
	if err != nil || seen.State != "unknown" {
		t.Fatalf("missing guard reported as verified: %+v %v", seen, err)
	}
	h.failGuard = false
	if retained, err := e.ReconcileWSSCrashOriginal(ctx, l.ID); err != nil || !retained || !h.guard || k.target.Up || h.loaded {
		t.Fatalf("guard restoration retry: %t %v", retained, err)
	}
	final, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := final.Find(l.ID)
	if len(final.WSSCrashOperations) != 0 || !r.Paused || r.Desired != original.Desired || r.WSSOrigin != original.WSSOrigin {
		t.Fatal("wrong final paused recovery state")
	}
}

func TestManagedWSSVerifiedColdBootPauseDoesNotRecreateGuard(t *testing.T) {
	_, b, l, k, h, _, original := managedActivationEngine(t)
	ctx, err := core.WithWSSOrigin(context.Background(), original.WSSOrigin)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = core.WithWSSColdBootExtinct(ctx, l.ID)
	if err != nil {
		t.Fatal(err)
	}
	k.target = observedLink{}
	h.guard, h.active, h.loaded = false, false, false
	req := core.Request{Operation: core.OperationPause, Link: l, Prior: &l, OwnedResources: original.OwnedResources}
	observed, err := b.Inspect(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.Plan(ctx, req, observed)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Empty() {
		t.Fatal("verified extinct original scheduled host effects")
	}
	if err := b.Validate(ctx, req, observed, p); err != nil {
		t.Fatal(err)
	}
	verified, err := b.Verify(ctx, req)
	if err != nil || verified.(observation).LocalActivation().State != "absent" || h.guard || len(h.events) != 0 {
		t.Fatalf("cold boot absence not preserved: %v", err)
	}
}

func TestManagedWSSInitialJournalPublicationEvidence(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		fault, reason string
		pending       bool
	}{
		{"before", "wss_activation_journal_not_published", false},
		{"visible", "wss_activation_recovery_required", true},
		{"unreadable", "wss_activation_journal_publication_unverified", true},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			e, _, l, k, h, store, original := managedActivationEngine(t)
			store.prepareFault = tc.fault
			_, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"})
			if err == nil || stlerr.Public(err).ReasonCode != tc.reason || stlerr.Public(err).NextStep == "" {
				t.Fatalf("incorrect publication classification: %+v", stlerr.Public(err))
			}
			ev := stlerr.EvidenceOf(err)
			if ev == nil || ev.Stage != "wss_prepare" || ev.HostMutation != "not_attempted" || ev.DesiredState != "no_commit_attempted" || ev.Rollback != "not_required" || len(h.events) != 0 || !k.target.Up || !h.loaded || !h.guard {
				t.Fatalf("initial journal failure attempted effects or misreported evidence: %+v %v", ev, h.events)
			}
			s, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r, _ := s.Find(l.ID)
			op, pending := s.FindWSSCrashOperation(l.ID)
			if pending != tc.pending || r.Paused || r.Desired != original.Desired || r.WSSFiles != original.WSSFiles || !slices.Equal(r.OwnedResources, original.OwnedResources) {
				t.Fatal("initial publication changed saved owner or lost journal")
			}
			if pending && (op.ActivationIfIndex != 17 || op.Nonce == "" || op.PriorPaused) {
				t.Fatal("missing exact attempted journal identity")
			}
		})
	}
}
