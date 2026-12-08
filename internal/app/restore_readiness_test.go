package app

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostaddress"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type readinessBackend struct {
	*fakeBackend
	selected, sibling domain.LinkID
	available         atomic.Bool
	ambiguous         bool
	siblingApplied    chan struct{}
	selectedPlans     int
}

func (b *readinessBackend) Plan(ctx context.Context, req backend.Request, o backend.Observation) (backend.Plan, error) {
	if req.Link.ID == b.selected {
		b.selectedPlans++
		if !b.available.Load() {
			if b.ambiguous {
				return nil, hostaddress.ErrAmbiguous
			}
			return nil, &hostaddress.MissingAddress{Address: req.Link.Underlay.Local}
		}
	}
	return b.fakeBackend.Plan(ctx, req, o)
}
func (b *readinessBackend) Apply(ctx context.Context, req backend.Request, o backend.Observation, p backend.Plan) (backend.Rollback, error) {
	undo, err := b.fakeBackend.Apply(ctx, req, o, p)
	if req.Link.ID == b.sibling {
		close(b.siblingApplied)
	}
	return undo, err
}

func TestRestoreDefersOnlyConfirmedMissingLocalAddress(t *testing.T) {
	for _, mode := range []string{"delayed", "absent", "ambiguous", "raced_observation"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			b := &readinessBackend{fakeBackend: newFakeBackend(), siblingApplied: make(chan struct{}), ambiguous: mode == "ambiguous"}
			root := t.TempDir()
			store := state.NewFileStore(root)
			first, second := seedRestoreBudgetPair(t, store)
			b.selected, b.sibling = first.ID, second.ID
			reg, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			e, err := New(reg, store, state.NewLockManager(root))
			if err != nil {
				t.Fatal(err)
			}
			var waits atomic.Int32
			e.SetRestoreAddressWait(func(ctx context.Context, ip netip.Addr) error {
				waits.Add(1)
				if ip != first.Underlay.Local {
					return errors.New("incorrect local address")
				}
				select {
				case <-b.siblingApplied:
				case <-ctx.Done():
					return ctx.Err()
				}
				if mode == "absent" {
					return context.DeadlineExceeded
				}
				if mode == "delayed" {
					b.available.Store(true)
				}
				return nil
			})
			results, err := e.RestoreAllWithLinkTimeout(ctx, 2*time.Second)
			if mode == "delayed" {
				if err != nil || len(results) != 2 || results[0].LinkID != second.ID || results[1].LinkID != first.ID || waits.Load() != 1 {
					t.Fatalf("delayed endpoint was not restored after ready sibling: %v %v waits=%d", results, err, waits.Load())
				}
			} else {
				if err == nil || len(results) != 1 || results[0].LinkID != second.ID || b.applyCount != 1 {
					t.Fatalf("unavailable source blocked sibling or attempted mutation: %v %v", results, err)
				}
				want := int32(1)
				if mode == "ambiguous" {
					want = 0
				}
				if waits.Load() != want {
					t.Fatalf("unjustified wait/replay: %d want %d", waits.Load(), want)
				}
				if mode == "raced_observation" && b.selectedPlans != 2 {
					t.Fatalf("repeated contradictory readiness observation: %d", b.selectedPlans)
				}
			}
			after := mustState(t, store)
			for _, original := range []domain.Link{first, second} {
				got, ok := after.Find(original.ID)
				if !ok || got.Desired != original {
					t.Fatal("committed endpoint changed")
				}
			}
		})
	}
}

func TestRestoreIsolationCannotOverrideSharedFailure(t *testing.T) {
	local := &isolatedRestoreFailure{cause: stlerr.New(stlerr.CodeRollback, "restore", "", "", "incomplete owned rollback")}
	if !canContinueRestore(local) {
		t.Fatal("qualified isolation lost")
	}
	for _, err := range []error{
		stlerr.Wrap(stlerr.CodeState, "restore", "", "", "lock release failed", local),
		&sharedRestoreFailure{cause: local},
		stlerr.WithEvidence(stlerr.New(stlerr.CodeVerify, "restore", "", "", "uncertain effect"), stlerr.OperationEvidence{Stage: "verify", HostMutation: "attempted", DesiredState: "no_commit_attempted", Rollback: "unavailable"}),
	} {
		if canContinueRestore(err) {
			t.Fatalf("shared/unknown failure was treated as isolated: %v", err)
		}
	}
}

func TestRestoreDoesNotWaitAfterEffect(t *testing.T) {
	cause := &hostaddress.MissingAddress{Address: netip.MustParseAddr("192.0.2.1")}
	for _, ev := range []stlerr.OperationEvidence{
		{Stage: "apply", HostMutation: "attempted", DesiredState: "no_commit_attempted", Rollback: "incomplete"},
		{Stage: "validate", HostMutation: "not_attempted", DesiredState: "visible_unconfirmed"},
	} {
		err := stlerr.WithEvidence(stlerr.Wrap(stlerr.CodeApply, "restore", "", "", "failure", cause), ev)
		if _, wait := missingRestoreAddress(err); wait {
			t.Fatal("post-effect or unconfirmed publication admitted to retry")
		}
	}
}

// Uses the actual owning MTU preflight interface. The backend cannot
// dispatch while the required local network observation remains unavailable.
type restoreRouteManager struct {
	selected domain.LinkID
	phase    atomic.Int32
}

func (m *restoreRouteManager) Apply(context.Context, backend.Request, bool, []domain.ResourceClaim, int) (backend.Rollback, bool, error) {
	return nil, false, nil
}
func (m *restoreRouteManager) ValidateRestoreReadiness(_ context.Context, link domain.Link) error {
	if link.ID != m.selected {
		return nil
	}
	switch m.phase.Load() {
	case 0:
		return &hostaddress.MissingAddress{Address: link.Underlay.Local}
	case 1:
		return &hostaddress.MissingSourceRoute{Source: link.Underlay.Local, Peer: link.Underlay.Peer}
	case 2:
		return nil
	default:
		return errors.New("invalid route observation")
	}
}

func TestRestoreDeferredRouteReadinessKeepsReadySiblingIndependent(t *testing.T) {
	for _, mode := range []string{"route_only", "address_then_route", "permanently_missing", "unclassified", "contradictory_wakeup"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			b := &readinessBackend{fakeBackend: newFakeBackend(), siblingApplied: make(chan struct{})}
			store := state.NewFileStore(t.TempDir())
			first, second := seedRestoreBudgetPair(t, store)
			first.MTU = domain.MTUPolicy{Mode: domain.MTUAuto}
			if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(state.LinkRecord{Desired: first}); return nil }); err != nil {
				t.Fatal(err)
			}
			b.sibling = second.ID
			reg, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			e, err := New(reg, store, state.NewLockManager(store.RootDir()))
			if err != nil {
				t.Fatal(err)
			}
			manager := &restoreRouteManager{selected: first.ID}
			manager.phase.Store(1)
			if mode == "address_then_route" {
				manager.phase.Store(0)
			}
			if mode == "unclassified" {
				manager.phase.Store(3)
			}
			e.SetMTUManager(manager)
			var addresses, routes atomic.Int32
			e.SetRestoreAddressWait(func(c context.Context, address netip.Addr) error {
				addresses.Add(1)
				if address != first.Underlay.Local {
					return errors.New("wrong local address")
				}
				select {
				case <-b.siblingApplied:
					manager.phase.Store(1)
					return nil
				case <-c.Done():
					return c.Err()
				}
			})
			e.SetRestoreRouteWait(func(c context.Context, route hostaddress.MissingSourceRoute) error {
				routes.Add(1)
				if route.Source != first.Underlay.Local || route.Peer != first.Underlay.Peer {
					return errors.New("wrong exact route")
				}
				select {
				case <-b.siblingApplied:
				case <-c.Done():
					return c.Err()
				}
				if mode == "permanently_missing" {
					return context.DeadlineExceeded
				}
				if mode != "contradictory_wakeup" {
					manager.phase.Store(2)
				}
				return nil
			})
			results, err := e.RestoreAllWithLinkTimeout(ctx, 2*time.Second)
			success := mode == "route_only" || mode == "address_then_route"
			if success {
				if err != nil || len(results) != 2 || results[0].LinkID != second.ID || results[1].LinkID != first.ID || b.applyCount != 2 {
					t.Fatalf("route recovery failed: %+v err=%v apply=%d", results, err, b.applyCount)
				}
			} else if err == nil || len(results) != 1 || results[0].LinkID != second.ID || b.applyCount != 1 {
				t.Fatalf("unready selected Link affected sibling or dispatched: %+v err=%v apply=%d", results, err, b.applyCount)
			}
			wantAddress, wantRoute := int32(0), int32(1)
			if mode == "address_then_route" {
				wantAddress = 1
			}
			if mode == "unclassified" {
				wantRoute = 0
			}
			if addresses.Load() != wantAddress || routes.Load() != wantRoute {
				t.Fatalf("unexpected wait counts: %d %d", addresses.Load(), routes.Load())
			}
			got, found := mustState(t, store).Find(first.ID)
			if !found || got.Desired != first {
				t.Fatal("committed intent changed")
			}
		})
	}
}
