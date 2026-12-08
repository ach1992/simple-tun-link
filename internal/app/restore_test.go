package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestRestoreAllReappliesPersistedLinksThroughEnsure(t *testing.T) {
	backend := newFakeBackend()
	engine, store := newEngine(t, backend)
	first := linkFor(t, "stl-restore-a", "10.80.70.0/31", "10.80.70.1/31")
	second := linkFor(t, "stl-restore-b", "10.80.71.0/31", "10.80.71.1/31")
	if err := store.Update(context.Background(), func(snapshot *state.Snapshot) error {
		snapshot.Upsert(state.LinkRecord{Desired: second})
		snapshot.Upsert(state.LinkRecord{Desired: first})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	results, err := engine.RestoreAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("len(results)=%d, want 2", len(results))
	}
	if backend.applyCount != 2 {
		t.Fatalf("applyCount=%d, want 2", backend.applyCount)
	}
	wantFirst, wantSecond := first.ID, second.ID
	if wantSecond < wantFirst {
		wantFirst, wantSecond = wantSecond, wantFirst
	}
	if results[0].LinkID != wantFirst || results[1].LinkID != wantSecond {
		t.Fatalf("restore order=%v,%v; want stable Link-ID order=%v,%v", results[0].LinkID, results[1].LinkID, wantFirst, wantSecond)
	}
}

func TestRestoreAllEmptyStateIsNoOp(t *testing.T) {
	backend := newFakeBackend()
	engine, _ := newEngine(t, backend)
	results, err := engine.RestoreAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 || backend.applyCount != 0 {
		t.Fatalf("results=%v applyCount=%d, want empty/0", results, backend.applyCount)
	}
}

// The initial iteration snapshot intentionally races with a normal lifecycle
// action. The next Load under the Link lock must always win as current intent.
type restoreSnapshotHookStore struct {
	state.Store
	onInitialSnapshot func()
	fired             atomic.Bool
}

func (s *restoreSnapshotHookStore) Load(ctx context.Context) (state.Snapshot, error) {
	snapshot, err := s.Store.Load(ctx)
	if err == nil && s.onInitialSnapshot != nil && s.fired.CompareAndSwap(false, true) {
		s.onInitialSnapshot()
	}
	return snapshot, err
}

func TestRestoreDoesNotResurrectLinkRemovedAfterSnapshot(t *testing.T) {
	b := newFakeBackend()
	engine, store := newEngine(t, b)
	first := linkFor(t, "removed-before-restore", "10.80.140.0/31", "10.80.140.1/31")
	sibling := linkFor(t, "independent-sibling", "10.80.141.0/31", "10.80.141.1/31")
	for _, link := range []domain.Link{first, sibling} {
		if _, err := engine.Ensure(context.Background(), link); err != nil {
			t.Fatal(err)
		}
	}
	hook := &restoreSnapshotHookStore{Store: store}
	hook.onInitialSnapshot = func() {
		if _, err := engine.Remove(context.Background(), first.ID); err != nil {
			t.Errorf("remove during snapshot: %v", err)
		}
	}
	engine.store = hook
	results, err := engine.RestoreAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := snapshot.Find(first.ID); exists {
		t.Fatal("stale restore recreated a removed Link")
	}
	if _, exists := snapshot.Find(sibling.ID); !exists {
		t.Fatal("unrelated sibling was disturbed")
	}
	if len(results) != 1 || results[0].LinkID != sibling.ID {
		t.Fatalf("expected only independent sibling restored, got %+v", results)
	}
	b.mu.Lock()
	_, observed := b.present[first.ID]
	b.mu.Unlock()
	if observed {
		t.Fatal("removed backend was re-created")
	}
}

func TestRestoreNeverOverwritesNewerDesiredState(t *testing.T) {
	b := newFakeBackend()
	engine, store := newEngine(t, b)
	previous := linkFor(t, "old-name", "10.80.142.0/31", "10.80.142.1/31")
	if _, err := engine.Ensure(context.Background(), previous); err != nil {
		t.Fatal(err)
	}
	newer := previous
	newer.DisplayName = "new-name"
	hook := &restoreSnapshotHookStore{Store: store}
	hook.onInitialSnapshot = func() {
		if _, err := engine.Ensure(context.Background(), newer); err != nil {
			t.Errorf("concurrent update: %v", err)
		}
	}
	engine.store = hook
	results, err := engine.RestoreAll(context.Background())
	if err != nil || len(results) != 1 {
		t.Fatalf("restore failed: %+v %v", results, err)
	}
	snapshot, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	record, ok := snapshot.Find(previous.ID)
	if !ok || record.Desired.DisplayName != newer.DisplayName || len(record.OwnedResources) != 1 || record.OwnedResources[0].Key != "new-name" {
		t.Fatalf("restore overwrote newer desired state: %+v", record)
	}
}

func TestRestoreContinuesThroughUnsupportedBackendInEitherOrder(t *testing.T) {
	for _, unsupportedFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("unsupportedFirst=%t", unsupportedFirst), func(t *testing.T) {
			b := newFakeBackend()
			engine, store := newEngine(t, b)
			supported := linkFor(t, "supported", "10.80.143.0/31", "10.80.143.1/31")
			unsupported := linkFor(t, "unsupported", "10.80.144.0/31", "10.80.144.1/31")
			unsupported.Backend = domain.BackendIPIP
			if unsupportedFirst {
				unsupported.ID = domain.LinkID("lnk_" + strings.Repeat("1", 32))
				supported.ID = domain.LinkID("lnk_" + strings.Repeat("2", 32))
			} else {
				supported.ID = domain.LinkID("lnk_" + strings.Repeat("1", 32))
				unsupported.ID = domain.LinkID("lnk_" + strings.Repeat("2", 32))
			}
			if err := store.Update(context.Background(), func(s *state.Snapshot) error {
				s.Upsert(state.LinkRecord{Desired: supported})
				s.Upsert(state.LinkRecord{Desired: unsupported})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			results, err := engine.RestoreAll(context.Background())
			if stlerr.CodeOf(err) != stlerr.CodeUnsupported {
				t.Fatalf("overall missing-backend failure invisible: %v", err)
			}
			if len(results) != 1 || results[0].LinkID != supported.ID || b.applyCount != 1 {
				t.Fatalf("independent supported Link was skipped: %+v applies=%d", results, b.applyCount)
			}
		})
	}
}

// The source snapshot can be sorted by Link ID with a nested child *before*
// its private-address underlay parent; restore must use the actual topology.
func TestRestoreDependencyOrderNestedParentBeforeChildren(t *testing.T) {
	parent := linkFor(t, "parent", "10.80.181.0/31", "10.80.181.1/31")
	parent.ID = domain.LinkID("lnk_ffffffffffffffffffffffffffffffff")
	parent.Backend, parent.Encapsulation = domain.BackendMASQUE, domain.EncapTLS
	child := linkFor(t, "child", "10.80.182.0/31", "10.80.182.1/31")
	child.ID = domain.LinkID("lnk_00000000000000000000000000000001")
	child.Underlay.Local = parent.Addresses.Local.Addr()
	child.Underlay.Peer = netip.MustParseAddr("198.18.88.88")
	grandchild := linkFor(t, "grandchild", "10.80.183.0/31", "10.80.183.1/31")
	grandchild.ID = domain.LinkID("lnk_00000000000000000000000000000002")
	grandchild.Underlay.Local = child.Addresses.Local.Addr()
	grandchild.Underlay.Peer = child.Addresses.Peer.Addr()
	independent := linkFor(t, "sibling", "10.80.184.0/31", "10.80.184.1/31")
	ordered := restoreDependencyOrder([]state.LinkRecord{
		{Desired: grandchild}, {Desired: child}, {Desired: independent}, {Desired: parent},
	})
	if len(ordered) != 4 ||
		ordered[0].Desired.ID != independent.ID ||
		ordered[1].Desired.ID != parent.ID ||
		ordered[2].Desired.ID != child.ID ||
		ordered[3].Desired.ID != grandchild.ID {
		t.Fatalf("restored descendants before producers or reordered independent sibling: %+v", ordered)
	}
}

func TestRestoreEachLinkGetsIndependentBudget(t *testing.T) {
	b := newFakeBackend()
	engine, store := newEngine(t, b)
	a, z := seedRestoreBudgetPair(t, store)
	var firstDeadline time.Time
	engine.SetRestoreModuleBootstrap(func(ctx context.Context, link domain.Link) error {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("missing per-Link deadline")
		}
		if link.ID == a.ID {
			firstDeadline = deadline
			<-ctx.Done()
			return ctx.Err()
		}
		if ctx.Err() != nil || !deadline.After(firstDeadline) {
			t.Fatal("second Link inherited exhausted first-Link budget")
		}
		return nil
	})
	results, err := engine.RestoreAllWithLinkTimeout(context.Background(), time.Second)
	if err == nil || len(results) != 1 || results[0].LinkID != z.ID || b.applyCount != 1 {
		t.Fatalf("expected first timeout and independent second success: results=%v err=%v applyCount=%d", results, err, b.applyCount)
	}
}

// Exercise the actual cross-process file lock, not a module-bootstrap
// failure that was already classified as independent.
func TestRestoreSelectedLinkLockDeadlineDoesNotExhaustCollection(t *testing.T) {
	for _, parentDeadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("parentDeadline=%t", parentDeadline), func(t *testing.T) {
			b := newFakeBackend()
			engine, store := newEngine(t, b)
			first, second := seedRestoreBudgetPair(t, store)
			before, err := store.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			firstRecord, _ := before.Find(first.ID)
			release, err := engine.locks.Acquire(context.Background(), []domain.ResourceClaim{linkLock(first.ID)})
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			ctx := context.Background()
			if parentDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			results, err := engine.RestoreAllWithLinkTimeout(ctx, time.Second)
			if err == nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected visible deadline failure: %+v %v", results, err)
			}
			if parentDeadline {
				if ctx.Err() != context.DeadlineExceeded || len(results) != 0 || b.applyCount != 0 {
					t.Fatalf("parent deadline failed to stop collection: %+v applies=%d", results, b.applyCount)
				}
			} else {
				if stlerr.CodeOf(err) != stlerr.CodeApply || len(results) != 1 || results[0].LinkID != second.ID || b.applyCount != 1 {
					t.Fatalf("independent sibling skipped or inaccurate failure: %+v applies=%d err=%v", results, b.applyCount, err)
				}
				joined, ok := errors.Unwrap(err).(interface{ Unwrap() []error })
				if !ok || len(joined.Unwrap()) != 1 {
					t.Fatal("missing selected Link failure")
				}
				failure := stlerr.Public(joined.Unwrap()[0])
				if failure.ObjectID != string(first.ID) || failure.Code != stlerr.CodeConflict ||
					failure.ReasonCode != "restore_link_lock_timeout" || failure.NextStep == "" {
					t.Fatalf("inaccurate selected Link failure: %+v", failure)
				}
				requireOperationEvidence(t, failure, "preflight", "not_attempted", "no_commit_attempted", "not_required")
				if _, ok := b.present[second.ID]; !ok {
					t.Fatal("independent sibling was not restored")
				}
			}
			if _, ok := b.present[first.ID]; ok {
				t.Fatal("busy Link received Apply")
			}
			after, err := store.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got, ok := after.Find(first.ID)
			if !ok || !reflect.DeepEqual(got, firstRecord) {
				t.Fatal("busy Link ownership or intent changed")
			}
			if parentDeadline && !reflect.DeepEqual(before, after) {
				t.Fatal("parent deadline changed persisted State")
			}
			if err := release(); err != nil {
				t.Fatal(err)
			}
			retryCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			retryRelease, err := engine.locks.Acquire(retryCtx, []domain.ResourceClaim{linkLock(first.ID), linkLock(second.ID)})
			if err != nil {
				t.Fatalf("Restore stranded Link locks: %v", err)
			}
			if err := retryRelease(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func seedRestoreBudgetPair(t *testing.T, store *state.FileStore) (domain.Link, domain.Link) {
	t.Helper()
	first := linkFor(t, "restore-lock-a", "10.80.74.0/31", "10.80.74.1/31")
	second := linkFor(t, "restore-lock-b", "10.80.75.0/31", "10.80.75.1/31")
	first.ID = "lnk_00000000000000000000000000000001"
	second.ID = "lnk_00000000000000000000000000000002"
	if err := store.Update(context.Background(), func(s *state.Snapshot) error {
		for _, link := range []domain.Link{first, second} {
			s.Upsert(state.LinkRecord{Desired: link, OwnedResources: []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: link.DisplayName}}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return first, second
}

type restoreLockFailure struct {
	err error
}

func (l restoreLockFailure) Acquire(context.Context, []domain.ResourceClaim) (func() error, error) {
	return nil, l.err
}

type restoreLoadFailure struct {
	state.Store
	calls int
}

func (s *restoreLoadFailure) Load(ctx context.Context) (state.Snapshot, error) {
	s.calls++
	if s.calls > 1 {
		return state.Snapshot{}, errors.New("injected shared State read failure")
	}
	return s.Store.Load(ctx)
}

func TestRestoreIndependentBudgetStillStopsSharedOrUncertainFailure(t *testing.T) {
	for _, mode := range []string{"lock_io", "unproven_deadline", "shared_state", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			b := newFakeBackend()
			engine, store := newEngine(t, b)
			first, second := seedRestoreBudgetPair(t, store)
			before, err := store.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "lock_io":
				engine.locks = restoreLockFailure{err: errors.New("injected lock I/O failure")}
			case "unproven_deadline":
				engine.locks = restoreLockFailure{err: context.DeadlineExceeded}
			case "shared_state":
				engine.store = &restoreLoadFailure{Store: store}
			case "rollback":
				engine.backends, err = backend.NewRegistry(&failingApplyBackend{fakeBackend: b, undoFails: true})
				if err != nil {
					t.Fatal(err)
				}
			}
			results, err := engine.RestoreAllWithLinkTimeout(context.Background(), time.Second)
			if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 {
				t.Fatalf("unrecoverable failure did not stop collection: %+v %v", results, err)
			}
			if _, ok := b.present[second.ID]; ok {
				t.Fatal("sibling applied despite shared or uncertain failure")
			}
			if mode == "rollback" {
				if _, ok := b.present[first.ID]; !ok || b.applyCount != 1 {
					t.Fatal("test did not exercise incomplete rollback")
				}
				joined, ok := errors.Unwrap(err).(interface{ Unwrap() []error })
				if !ok || len(joined.Unwrap()) == 0 || stlerr.CodeOf(joined.Unwrap()[len(joined.Unwrap())-1]) != stlerr.CodeRollback {
					t.Fatalf("rollback failure was not retained: %v", err)
				}
			} else if b.applyCount != 0 {
				t.Fatal("pre-effect failure unexpectedly applied backend")
			}
			after, err := store.Load(context.Background())
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("failed restore changed durable State: %v", err)
			}
		})
	}
}

func TestRestoreSpoofDependenciesFollowActualBindsNotAdvertisedNAT(t *testing.T) {
	primary := linkFor(t, "primary", "10.80.191.0/31", "10.80.191.1/31")
	alternate := linkFor(t, "alternate", "10.80.192.0/31", "10.80.192.1/31")
	advertised := linkFor(t, "unrelated", "10.80.193.0/31", "10.80.193.1/31")
	child := provisioningSpoofLink(t, "child", "10.80.194.1/32", "10.80.194.2/32")
	child.Underlay.Local = advertised.Addresses.Local.Addr()
	child.Spoof.BindIPv4 = primary.Addresses.Local.Addr()
	child.Spoof.BindAlternates = netip.AddrPortFrom(alternate.Addresses.Local.Addr(), 48003).String()
	if err := child.Validate(); err != nil {
		t.Fatal(err)
	}
	s := state.Snapshot{Links: []state.LinkRecord{{Desired: child}, {Desired: primary}, {Desired: alternate}, {Desired: advertised}}}
	order := restoreDependencyOrder(s.Links)
	want := []domain.LinkID{primary.ID, alternate.ID, child.ID, advertised.ID}
	for i, r := range order {
		if r.Desired.ID != want[i] {
			t.Fatalf("incorrect dependency order: %+v", order)
		}
	}
	for _, parent := range []domain.Link{primary, alternate} {
		if got := KnownLocalDependents(s, parent.ID); !reflect.DeepEqual(got, []domain.LinkID{child.ID}) {
			t.Fatalf("real receiver dependency lost: %v", got)
		}
	}
	if got := KnownLocalDependents(s, advertised.ID); len(got) != 0 {
		t.Fatalf("advertised NAT coincidence became false dependency: %v", got)
	}
}
