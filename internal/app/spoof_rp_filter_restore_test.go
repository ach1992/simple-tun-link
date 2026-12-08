package app

import (
	"context"
	"errors"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type failingRPFRestore struct{ failure error }

func (failingRPFRestore) Preview(context.Context, state.Snapshot, domain.LinkID, string, string) (SpoofRPFilterPlan, error) {
	return SpoofRPFilterPlan{}, nil
}
func (failingRPFRestore) Apply(context.Context, state.Store, domain.LinkID, string, string) (SpoofRPFilterPlan, error) {
	return SpoofRPFilterPlan{}, nil
}
func (failingRPFRestore) Release(context.Context, state.Store, domain.LinkID) error { return nil }
func (f failingRPFRestore) Reconcile(context.Context, state.Store) error {
	if f.failure != nil {
		return f.failure
	}
	return stlerr.New(stlerr.CodeConflict, "spoof_rp_filter_reconcile", "", "spoof", "fake before-values no longer match")
}

func TestRPFilterReconcileFailureKeepsUnrelatedSavedLinksRestorable(t *testing.T) {
	b := newFakeBackend()
	engine, store := newEngine(t, b)
	link := linkFor(t, "restorable-independent-gre", "10.80.220.0/31", "10.80.220.1/31")
	if err := store.Update(context.Background(), func(s *state.Snapshot) error { s.Upsert(state.LinkRecord{Desired: link}); return nil }); err != nil {
		t.Fatal(err)
	}
	engine.SetSpoofRPFilterManager(failingRPFRestore{})
	results, err := engine.RestoreAll(context.Background())
	if err == nil || len(results) != 1 || results[0].LinkID != link.ID || b.applyCount != 1 {
		t.Fatalf("unrelated native Link was unnecessarily blocked: restored=%+v applies=%d err=%v", results, b.applyCount, err)
	}
}

func TestRPFilterReconcileFailurePreventsDroppingLastRecoveryUnit(t *testing.T) {
	b := newFakeBackend()
	engine, _ := newEngine(t, b)
	engine.SetSpoofRPFilterManager(failingRPFRestore{})
	results, err := engine.RestoreAll(context.Background())
	if err == nil || len(results) != 0 {
		t.Fatalf("unresolved host rp_filter policy treated as clean empty State: %+v %v", results, err)
	}
}

func TestRPFilterSharedFailureHaltsRestoreDespiteReadableState(t *testing.T) {
	for _, failure := range []error{
		errors.New("unclassified shared error"),
		errors.Join(stlerr.New(stlerr.CodeConflict, "policy", "", "", "selected conflict"), errors.New("unclassified parallel failure")),
		&state.PublicationError{Cause: errors.New("post-rename durability")},
		stlerr.New(stlerr.CodeState, "policy", "", "", "shared lock unavailable"),
		errors.Join(stlerr.New(stlerr.CodeConflict, "policy", "", "", "selected conflict"), stlerr.New(stlerr.CodeState, "policy", "", "", "shared unlock failed")),
	} {
		t.Run(failure.Error(), func(t *testing.T) {
			b := newFakeBackend()
			e, store := newEngine(t, b)
			link := linkFor(t, "restorable-independent", "10.80.221.0/31", "10.80.221.1/31")
			if err := store.Update(context.Background(), func(s *state.Snapshot) error { s.Upsert(state.LinkRecord{Desired: link}); return nil }); err != nil {
				t.Fatal(err)
			}
			e.SetSpoofRPFilterManager(failingRPFRestore{failure: failure})
			results, err := e.RestoreAll(context.Background())
			if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || b.applyCount != 0 {
				t.Fatalf("shared failure hidden: results=%v applies=%d err=%v", results, b.applyCount, err)
			}
		})
	}
}
