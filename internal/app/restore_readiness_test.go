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
