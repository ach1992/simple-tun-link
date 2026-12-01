package app

import (
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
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

func TestSavedMTUEditDoesNotReplaceSpoofAdaptiveOwner(t *testing.T) {
	ctx := t.Context()
	b := &provisioningSpoofFake{fakeBackend: newFakeBackend()}
	registry, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	e, err := New(registry, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	l := provisioningSpoofLink(t, "spoof-mtu", "10.88.4.1/32", "10.88.4.2/32")
	l.Spoof.PrivateMTU = domain.MTUPolicy{Mode: domain.MTUAuto}
	if _, err := e.EnsureWithSpoofProvision(ctx, l, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	before := b.applyCount
	_, err = e.SetMTU(ctx, l.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1400})
	if stlerr.Public(err).ReasonCode != "local_mtu_edit_unsupported" || b.applyCount != before {
		t.Fatalf("generic MTU writer replaced Spoof adaptive owner: %v", err)
	}
	s, err := store.Load(ctx)
	rec, ok := s.Find(l.ID)
	if err != nil || !ok || rec.Desired != l {
		t.Fatalf("Spoof original intent changed: %v", err)
	}
}
