package app

import (
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestRepairSavedOnlyRestoresSelectedCommittedIntent(t *testing.T) {
	ctx := t.Context()
	b := newFakeBackend()
	e, store := newEngine(t, b)
	a := linkFor(t, "repair-a", "10.80.201.0/31", "10.80.201.1/31")
	sibling := linkFor(t, "repair-b", "10.80.202.0/31", "10.80.202.1/31")
	if _, err := e.Repair(ctx, a.ID, nil); stlerr.Public(err).ReasonCode != "saved_link_not_committed" || b.applyCount != 0 {
		t.Fatalf("missing repair was not rejected: %v", err)
	}
	for _, l := range []domain.Link{a, sibling} {
		if _, err := e.Ensure(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	delete(b.present, a.ID)
	r, err := e.Repair(ctx, a.ID, &a)
	if err != nil || !r.Changed || r.DesiredChanged || r.LinkID != a.ID || b.applyCount != 3 {
		t.Fatalf("repair result %+v err=%v calls=%d", r, err, b.applyCount)
	}
	if _, ok := b.present[sibling.ID]; !ok {
		t.Fatal("repair affected sibling")
	}
	r, err = e.Repair(ctx, a.ID, nil)
	if err != nil || r.Changed || b.applyCount != 3 {
		t.Fatalf("repair not idempotent: %+v %v", r, err)
	}
	if _, err := e.Remove(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Repair(ctx, a.ID, &a); stlerr.Public(err).ReasonCode != "saved_link_not_committed" {
		t.Fatalf("removed intent resurrected: %v", err)
	}
	s, err := store.Load(ctx)
	if err != nil || len(s.Links) != 1 || s.Links[0].Desired != sibling {
		t.Fatalf("unexpected final state: %v", err)
	}
}

func TestSavedMTUUsesCurrentIntentAndRollsBack(t *testing.T) {
	ctx := t.Context()
	b := newFakeBackend()
	e, store := newEngine(t, b)
	m := &engineMTUStub{current: 1500}
	e.SetMTUManager(m)
	l := linkFor(t, "edit-mtu", "10.80.203.0/31", "10.80.203.1/31")
	if _, err := e.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
	mtu := domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1360}
	r, err := e.SetMTU(ctx, l.ID, &l, mtu)
	if err != nil || !r.Changed || !r.DesiredChanged || m.current != 1360 || b.applyCount != 1 {
		t.Fatalf("edit did not use MTU-only transaction: %+v %v", r, err)
	}
	// A stale menu preview cannot revert the latest committed MTU.
	if _, err := e.Repair(ctx, l.ID, &l); stlerr.Public(err).ReasonCode != "saved_link_preview_changed" {
		t.Fatalf("stale repair accepted: %v", err)
	}
	if _, err := e.SetMTU(ctx, l.ID, &l, domain.MTUPolicy{Mode: domain.MTUAuto}); stlerr.Public(err).ReasonCode != "saved_link_preview_changed" {
		t.Fatalf("stale edit accepted: %v", err)
	}
	l.MTU = mtu
	b.failVerifyOnce = true
	if _, err := e.SetMTU(ctx, l.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300}); err == nil || m.current != 1360 || m.undos != 1 {
		t.Fatalf("failed edit did not roll back: %v current=%d", err, m.current)
	}
	s, err := store.Load(ctx)
	rec, ok := s.Find(l.ID)
	if err != nil || !ok || rec.Desired != l {
		t.Fatalf("failed edit overwrote current intent: %v", err)
	}
	optout := domain.MTUPolicy{Mode: domain.MTUUnmanagedExplicit}
	r, err = e.SetMTU(ctx, l.ID, nil, optout)
	if err != nil || r.Changed || !r.DesiredChanged || m.current != 1360 {
		t.Fatalf("state-only opt-out misreported: %+v %v", r, err)
	}
	r, err = e.SetMTU(ctx, l.ID, nil, optout)
	if err != nil || r.Changed || r.DesiredChanged {
		t.Fatalf("idempotent edit misreported: %+v %v", r, err)
	}
}

func TestSavedMTUEditRejectsImmutableCarrierBeforeApply(t *testing.T) {
	host := &managedMASQUEFakeHost{}
	e, store := testMASQUEEngine(t, t.TempDir(), host, &managedMASQUERetirer{})
	l := testMASQUEDesired()
	if _, err := e.EnsureWithMASQUEProvision(t.Context(), l, func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	_, err := e.SetMTU(t.Context(), l.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1400})
	if stlerr.Public(err).ReasonCode != "local_mtu_edit_unsupported" || host.starts != 1 || host.stops != 0 {
		t.Fatalf("unsupported carrier mutation admitted: %v", err)
	}
	s, err := store.Load(t.Context())
	rec, ok := s.Find(l.ID)
	if err != nil || !ok || rec.Desired != l {
		t.Fatalf("carrier generation changed: %v", err)
	}
}
