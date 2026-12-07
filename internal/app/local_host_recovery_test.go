package app

import (
	"context"
	"errors"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const localBootA = "12345678-abcd-4abc-8abc-0123456789ab"
const localBootB = "22345678-abcd-4abc-8abc-0123456789ab"

type localJournalBackend struct {
	*fakeBackend
	beforeEffect func(backend.Request)
	afterEffect  func(backend.Request)
	readFailure  bool
}

func (b *localJournalBackend) ObserveLocalRecovery(_ context.Context, link domain.Link) (backend.LocalRecoverySnapshot, error) {
	if b.readFailure {
		return backend.LocalRecoverySnapshot{}, errors.New("incomplete host observation")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	claims, present := b.present[link.ID]
	index := 0
	if present {
		index = 100
	}
	return backend.MakeLocalRecoverySnapshot(!present, index, claims)
}

func (b *localJournalBackend) Apply(ctx context.Context, req backend.Request, obs backend.Observation, p backend.Plan) (backend.Rollback, error) {
	if b.beforeEffect != nil {
		b.beforeEffect(req)
	}
	undo, err := b.fakeBackend.Apply(ctx, req, obs, p)
	if b.afterEffect != nil {
		b.afterEffect(req)
	}
	return undo, err
}

func localJournalEngine(t *testing.T, root string, b *localJournalBackend, boot string) (*Engine, *state.FileStore) {
	t.Helper()
	reg, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	engine, err := New(reg, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	engine.localHostBootID = func() (string, error) { return boot, nil }
	return engine, store
}

type localPreparedCrashStore struct{ state.Store }

func (s localPreparedCrashStore) Update(ctx context.Context, update func(*state.Snapshot) error) error {
	err := s.Store.Update(ctx, update)
	if err != nil {
		return err
	}
	snap, err := s.Store.Load(ctx)
	if err != nil {
		return err
	}
	if len(snap.LocalHostOperations) > 0 && snap.LocalHostOperations[0].Phase == state.LocalHostPrepared {
		panic("simulated process interruption after durable preparation")
	}
	return nil
}

func interruptLocalOperation(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected simulated process interruption")
		}
	}()
	f()
}

func TestLocalHostRecoveryPreparedBeforeDispatch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := &localJournalBackend{fakeBackend: newFakeBackend()}
	e, store := localJournalEngine(t, root, b, localBootA)
	l := linkFor(t, "prepared", "10.98.1.0/31", "10.98.1.1/31")
	e.store = localPreparedCrashStore{Store: store}
	interruptLocalOperation(t, func() { _, _ = e.Ensure(ctx, l) })
	snap := mustState(t, store)
	op, ok := snap.FindLocalHostOperation(l.ID)
	if !ok || op.Phase != state.LocalHostPrepared || len(snap.Links) != 0 || b.applyCount != 0 {
		t.Fatalf("pre-dispatch recovery boundary lost: %+v", snap)
	}
	// New Engine and FileStore, same host boot. No host mutation is needed
	// to release a reservation that never crossed its dispatch boundary.
	resumed, _ := localJournalEngine(t, root, b, localBootA)
	if _, err := resumed.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(mustState(t, store).LocalHostOperations) != 0 || b.applyCount != 0 {
		t.Fatal("undispatched intent was replayed")
	}
	if _, err := resumed.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
	snap = mustState(t, store)
	if len(snap.Links) != 1 || len(snap.LocalHostOperations) != 0 {
		t.Fatal("explicit retry did not commit exactly once")
	}
}

func TestLocalHostRecoveryIssuedCrashRequiresExtinctionAndVacancy(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := &localJournalBackend{fakeBackend: newFakeBackend()}
	e, store := localJournalEngine(t, root, b, localBootA)
	sibling := linkFor(t, "sibling", "10.98.2.0/31", "10.98.2.1/31")
	l := linkFor(t, "interrupted", "10.98.3.0/31", "10.98.3.1/31")
	if _, err := e.Ensure(ctx, sibling); err != nil {
		t.Fatal(err)
	}
	b.beforeEffect = func(req backend.Request) {
		op, ok := mustState(t, store).FindLocalHostOperation(req.Link.ID)
		if !ok || op.Phase != state.LocalHostIssuing || op.Intent != req.Link {
			t.Fatal("host dispatch without durable exact operation")
		}
	}
	b.afterEffect = func(req backend.Request) {
		if req.Link.ID == l.ID {
			panic("simulated process interruption after Apply")
		}
	}
	interruptLocalOperation(t, func() { _, _ = e.Ensure(ctx, l) })
	b.afterEffect = nil
	snap := mustState(t, store)
	op, ok := snap.FindLocalHostOperation(l.ID)
	if !ok || op.Phase != state.LocalHostIssuing || len(snap.Links) != 1 || len(op.Resources) == 0 {
		t.Fatal("issued operation lost")
	}
	same, _ := localJournalEngine(t, root, b, localBootA)
	before := b.applyCount
	if _, err := same.Ensure(ctx, l); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("unsafe same-boot replay: %v", err)
	}
	competing := linkFor(t, l.DisplayName, "10.98.4.0/31", "10.98.4.1/31")
	if _, err := same.Ensure(ctx, competing); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("pending resource reservation was not protected: %v", err)
	}
	if _, err := same.RestoreAll(ctx); err == nil {
		t.Fatal("unresolved uncommitted operation hidden")
	}
	if b.applyCount != before {
		t.Fatal("recovery attempted host effects without proof")
	}
	later, _ := localJournalEngine(t, root, b, localBootB)
	if _, err := later.RestoreAll(ctx); err == nil {
		t.Fatal("new boot alone cleared live/foreign host resources")
	}
	// Simulate the observed absence after a later host boot. The prior
	// committed sibling is restored, but the abandoned uncommitted
	// request is not implicitly published or retried.
	b.mu.Lock()
	b.present = make(map[domain.LinkID][]domain.ResourceClaim)
	b.mu.Unlock()
	b.readFailure = true
	if _, err := later.RestoreAll(ctx); err == nil {
		t.Fatal("failed inventory cleared the journal")
	}
	if _, ok := mustState(t, store).FindLocalHostOperation(l.ID); !ok {
		t.Fatal("journal lost on observation failure")
	}
	b.readFailure = false
	if _, err := later.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	snap = mustState(t, store)
	if _, ok := snap.Find(l.ID); ok || len(snap.LocalHostOperations) != 0 || len(snap.Links) != 1 {
		t.Fatal("recovery replayed uncommitted intent or lost sibling")
	}
	if _, err := later.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
}

func TestLocalHostRecoveryInterruptedRemovePreservesCommittedIntent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := &localJournalBackend{fakeBackend: newFakeBackend()}
	e, store := localJournalEngine(t, root, b, localBootA)
	l := linkFor(t, "interrupted-remove", "10.98.5.0/31", "10.98.5.1/31")
	if _, err := e.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
	original, _ := mustState(t, store).Find(l.ID)
	b.afterEffect = func(req backend.Request) {
		if req.Operation == backend.OperationRemove {
			panic("interrupted Remove")
		}
	}
	interruptLocalOperation(t, func() { _, _ = e.Remove(ctx, l.ID) })
	b.afterEffect = nil
	snap := mustState(t, store)
	op, ok := snap.FindLocalHostOperation(l.ID)
	if !ok || op.Operation != "remove" || !op.MatchesPrior(original, true) {
		t.Fatal("original committed owner not bound")
	}
	same, _ := localJournalEngine(t, root, b, localBootA)
	if _, err := same.RestoreAll(ctx); err == nil {
		t.Fatal("same-boot vacancy is not extinction proof")
	}
	later, _ := localJournalEngine(t, root, b, localBootB)
	if _, err := later.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	snap = mustState(t, store)
	restored, exists := snap.Find(l.ID)
	if !exists || restored.Desired != l || restored.ProviderIdentity != original.ProviderIdentity || len(snap.LocalHostOperations) != 0 {
		t.Fatal("interrupted Remove was finalized instead of retaining prior desired Link")
	}
	if _, present := b.present[l.ID]; !present {
		t.Fatal("prior committed Link not restored")
	}
}

func TestLocalHostRecoveryNormalVerifiedRollbackClearsJournal(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := &localJournalBackend{fakeBackend: newFakeBackend()}
	e, store := localJournalEngine(t, root, b, localBootA)
	l := linkFor(t, "normal-rollback", "10.98.6.0/31", "10.98.6.1/31")
	b.failVerifyOnce = true
	if _, err := e.Ensure(ctx, l); stlerr.CodeOf(err) != stlerr.CodeVerify {
		t.Fatalf("expected verification error: %v", err)
	}
	snap := mustState(t, store)
	if len(snap.Links) != 0 || len(snap.LocalHostOperations) != 0 || b.rollbackCount != 1 {
		t.Fatal("proven compensation did not settle original reservation")
	}
	if _, err := e.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
}

// The fake effect explicitly implements the same begin/ack protocol as
// production native commands. Existing unqualified fakes stay legacy.
type trackedLocalJournalBackend struct {
	*localJournalBackend
	interruption string
}

func (b *trackedLocalJournalBackend) Apply(ctx context.Context, req backend.Request, obs backend.Observation, p backend.Plan) (backend.Rollback, error) {
	if b.interruption == "before_dispatch" {
		panic("interrupted before effect")
	}
	finish, err := state.BeginLocalEffect(ctx, "interface_create")
	if err != nil {
		return nil, err
	}
	if b.interruption == "during_dispatch" {
		panic("interrupted during effect")
	}
	undo, err := b.localJournalBackend.Apply(ctx, req, obs, p)
	if err != nil {
		return undo, err
	}
	if err := finish(b.interruption != "ambiguous"); err != nil {
		return undo, err
	}
	if b.interruption != "" {
		panic("interrupted after effect receipt")
	}
	return undo, nil
}

func TestLocalHostSameKernelEffectSettlement(t *testing.T) {
	for _, mode := range []string{"before_dispatch", "during_dispatch", "acknowledged", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			b := &trackedLocalJournalBackend{localJournalBackend: &localJournalBackend{fakeBackend: newFakeBackend()}}
			registry, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			store := state.NewFileStore(root)
			newEngine := func() *Engine {
				e, err := New(registry, store, state.NewLockManager(root))
				if err != nil {
					t.Fatal(err)
				}
				e.localHostBootID = func() (string, error) { return localBootA, nil }
				e.EnableLocalEffectTracking()
				return e
			}
			original := linkFor(t, "same-kernel-original", "10.98.9.0/31", "10.98.9.1/31")
			sibling := linkFor(t, "same-kernel-sibling", "10.98.10.0/31", "10.98.10.1/31")
			engine := newEngine()
			if _, err := engine.Ensure(ctx, original); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			before, _ := mustState(t, store).Find(original.ID)
			b.interruption = mode
			interruptLocalOperation(t, func() { _, _ = engine.Remove(ctx, original.ID) })
			b.interruption = ""
			pending, ok := mustState(t, store).FindLocalHostOperation(original.ID)
			if !ok || pending.EffectProtocol != state.LocalNativeEffectsV1 || !pending.MatchesPrior(before, true) {
				t.Fatal("original transaction witness missing")
			}
			shouldRecover := mode == "before_dispatch" || mode == "acknowledged"
			resumed := newEngine()
			_, err = resumed.RestoreAll(ctx)
			if shouldRecover != (err == nil) {
				t.Fatalf("same-kernel recovery outcome: %v, journal=%+v", err, pending)
			}
			after := mustState(t, store)
			_, stillPending := after.FindLocalHostOperation(original.ID)
			if stillPending == shouldRecover {
				t.Fatal("incorrect journal disposition")
			}
			saved, ok := after.Find(original.ID)
			if !ok || saved.Desired != before.Desired || saved.ProviderIdentity.Incarnation != before.ProviderIdentity.Incarnation {
				t.Fatal("interrupted Remove changed prior intent")
			}
			if _, ok := b.present[sibling.ID]; !ok {
				t.Fatal("sibling changed")
			}
			if shouldRecover {
				if _, ok := b.present[original.ID]; !ok {
					t.Fatal("original was not restored")
				}
				if _, err := resumed.RestoreAll(ctx); err != nil {
					t.Fatal("repeat restore", err)
				}
			}
		})
	}
}

func TestLocalHostSettledCreationDoesNotAdoptLiveEffect(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := &trackedLocalJournalBackend{localJournalBackend: &localJournalBackend{fakeBackend: newFakeBackend()}}
	reg, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	makeEngine := func() *Engine {
		e, err := New(reg, store, state.NewLockManager(root))
		if err != nil {
			t.Fatal(err)
		}
		e.localHostBootID = func() (string, error) { return localBootA, nil }
		e.EnableLocalEffectTracking()
		return e
	}
	l := linkFor(t, "uncommitted-same-kernel", "10.98.11.0/31", "10.98.11.1/31")
	b.interruption = "acknowledged"
	interruptLocalOperation(t, func() { _, _ = makeEngine().Ensure(ctx, l) })
	b.interruption = ""
	if _, err := makeEngine().RestoreAll(ctx); err == nil {
		t.Fatal("settled dispatch adopted occupied uncommitted generation")
	}
	if _, present := mustState(t, store).Find(l.ID); present {
		t.Fatal("uncommitted intent published")
	}
	// The independent fixture owner removes the exact residual. Settlement
	// plus fresh vacancy now permits the original reservation to be released.
	b.mu.Lock()
	delete(b.present, l.ID)
	b.mu.Unlock()
	if _, err := makeEngine().RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(mustState(t, store).LocalHostOperations) != 0 {
		t.Fatal("verified vacancy did not release")
	}
	if _, err := makeEngine().Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
}

type retainedRecoveryObservation struct {
	fakeObservation
	index int
}

func (o retainedRecoveryObservation) NativeRemoveOwnedIndex(domain.Link) int { return o.index }

type retainedRecoveryBackend struct {
	*fakeBackend
	index      int
	activation string
	planClaims []domain.ResourceClaim
	invalid    bool
}

func (b *retainedRecoveryBackend) ObserveLocalActivation(context.Context, domain.Link, []domain.ResourceClaim) (backend.LocalActivation, error) {
	return backend.LocalActivation{State: b.activation, IfIndex: b.index}, nil
}
func (b *retainedRecoveryBackend) Inspect(context.Context, domain.Link) (backend.Observation, error) {
	return retainedRecoveryObservation{index: b.index}, nil
}
func (b *retainedRecoveryBackend) Plan(context.Context, backend.Request, backend.Observation) (backend.Plan, error) {
	return fakePlan{resources: b.planClaims}, nil
}
func (b *retainedRecoveryBackend) Validate(context.Context, backend.Request, backend.Observation, backend.Plan) error {
	if b.invalid {
		return errors.New("foreign or mismatched resource")
	}
	return nil
}

func TestRetainedLocalOriginalRequiresCommittedIdentityAndRestorablePolicy(t *testing.T) {
	ctx := context.Background()
	old := linkFor(t, "retained", "10.98.21.0/31", "10.98.21.1/31")
	claims := []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: old.DisplayName}}
	prior := state.LinkRecord{Desired: old, OwnedResources: claims}
	op := state.LocalHostOperation{PriorIfIndex: 100, Intent: old, RetainedOnly: true}
	for _, tc := range []struct {
		name   string
		change func(*state.LocalHostOperation, *state.LinkRecord, *retainedRecoveryBackend)
		want   bool
	}{
		{"active_original_down_after_pause", func(*state.LocalHostOperation, *state.LinkRecord, *retainedRecoveryBackend) {}, true},
		{"different_interface", func(_ *state.LocalHostOperation, _ *state.LinkRecord, b *retainedRecoveryBackend) { b.index = 101 }, false},
		{"foreign_resources", func(_ *state.LocalHostOperation, _ *state.LinkRecord, b *retainedRecoveryBackend) { b.invalid = true }, false},
		{"different_claims", func(_ *state.LocalHostOperation, _ *state.LinkRecord, b *retainedRecoveryBackend) {
			b.planClaims = []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: "different"}}
		}, false},
		{"paused_original", func(_ *state.LocalHostOperation, r *state.LinkRecord, _ *retainedRecoveryBackend) { r.Paused = true }, false},
		{"unmanaged_queue_prior", func(o *state.LocalHostOperation, _ *state.LinkRecord, _ *retainedRecoveryBackend) {
			o.Intent.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 200}
		}, false},
		{"managed_queue_prior", func(o *state.LocalHostOperation, r *state.LinkRecord, _ *retainedRecoveryBackend) {
			r.Desired.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 100}
			o.Intent.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 200}
		}, true},
		{"changed_topology", func(o *state.LocalHostOperation, _ *state.LinkRecord, _ *retainedRecoveryBackend) {
			o.Intent.DisplayName = "other"
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, r := op, prior
			b := &retainedRecoveryBackend{fakeBackend: newFakeBackend(), index: 100, activation: "down", planClaims: claims}
			tc.change(&o, &r, b)
			if got := retainedLocalOriginal(ctx, b, o, r); got != tc.want {
				t.Fatalf("got %t want %t", got, tc.want)
			}
		})
	}
}

// Receipts are accounting even when the original host boot cannot be
// authenticated. A complete receipt and current vacancy must not grant
// same-kernel or later-kernel authority without the original witness.
func TestLocalHostAcknowledgedReceiptWithoutBootCannotAuthorizeRecovery(t *testing.T) {
	for _, boot := range persistenceBootWitnesses() {
		if boot.name == "trusted" {
			continue
		}
		t.Run(boot.name, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			b := &trackedLocalJournalBackend{localJournalBackend: &localJournalBackend{fakeBackend: newFakeBackend()}}
			registry, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			store := state.NewFileStore(root)
			newEngine := func(witness func() (string, error)) *Engine {
				e, err := New(registry, store, state.NewLockManager(root))
				if err != nil {
					t.Fatal(err)
				}
				e.localHostBootID = witness
				e.EnableLocalEffectTracking()
				return e
			}
			l := linkFor(t, "unattested-receipt", "10.98.93.0/31", "10.98.93.1/31")
			b.interruption = "acknowledged"
			interruptLocalOperation(t, func() { _, _ = newEngine(boot.witness).Ensure(ctx, l) })
			b.interruption = ""
			op, ok := mustState(t, store).FindLocalHostOperation(l.ID)
			if !ok || op.HostBootID != "" || op.EffectProtocol != state.LocalNativeEffectsV1 ||
				op.EffectSequence != 1 || op.EffectActive || op.EffectUncertain || op.EffectsSettled() {
				t.Fatal("accounting lost or untrusted receipt granted recovery authority")
			}
			b.mu.Lock()
			delete(b.present, l.ID)
			b.mu.Unlock()
			for _, witness := range []func() (string, error){boot.witness, func() (string, error) { return localBootA, nil }, func() (string, error) { return localBootB, nil }} {
				if _, err := newEngine(witness).RestoreAll(ctx); err == nil {
					t.Fatal("unattested original birth incorrectly reconciled")
				}
				if _, ok := mustState(t, store).FindLocalHostOperation(l.ID); !ok {
					t.Fatal("reservation disappeared")
				}
			}
		})
	}
}
