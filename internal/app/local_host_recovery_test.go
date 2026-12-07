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
