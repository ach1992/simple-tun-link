package app

import (
	"context"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestProviderIdentityAndGuardedLifecycle(t *testing.T) {
	ctx := context.Background()
	b := newFakeBackend()
	e, s := newEngine(t, b)
	l := linkFor(t, "selected", "10.80.21.0/31", "10.80.21.1/31")
	other := linkFor(t, "independent", "10.80.22.0/31", "10.80.22.1/31")
	absent := WithSavedPrecondition(ctx, SavedPrecondition{LinkID: l.ID, Absent: true})
	first, err := e.Ensure(absent, l)
	if err != nil || first.ProviderIdentity.Validate() != nil || first.ProviderIdentity == (state.ProviderIdentity{}) {
		t.Fatalf("first ensure: %+v %v", first, err)
	}
	pin := func(r Result) context.Context {
		return WithSavedPrecondition(ctx, SavedPrecondition{LinkID: l.ID, Revision: r.ProviderIdentity.Revision, Incarnation: r.ProviderIdentity.Incarnation})
	}
	reject := func(c context.Context, op func(context.Context) (Result, error)) {
		t.Helper()
		count := b.applyCount
		_, err := op(c)
		pub := stlerr.Public(err)
		if err == nil || pub.Code != stlerr.CodeConflict || pub.ReasonCode != "saved_link_precondition_failed" ||
			pub.Evidence == nil || pub.Evidence.HostMutation != "not_attempted" || b.applyCount != count {
			t.Fatalf("guard did not reject before effect: %+v", pub)
		}
	}
	reject(absent, func(c context.Context) (Result, error) { return e.Ensure(c, l) })
	if _, err := e.Ensure(ctx, other); err != nil {
		t.Fatal(err)
	}
	repeat, err := e.Repair(pin(first), l.ID, nil)
	if err != nil || repeat.ProviderIdentity != first.ProviderIdentity {
		t.Fatalf("no-op changed identity: %+v %v", repeat, err)
	}
	edited := l
	edited.DisplayName = "changed saved intent"
	second, err := e.Ensure(pin(first), edited)
	if err != nil || second.ProviderIdentity.Incarnation != first.ProviderIdentity.Incarnation || second.ProviderIdentity.Revision == first.ProviderIdentity.Revision {
		t.Fatalf("edit: %+v %v", second, err)
	}
	reject(pin(first), func(c context.Context) (Result, error) { return e.Remove(c, l.ID) })
	back, err := e.Ensure(pin(second), l)
	if err != nil || back.ProviderIdentity.Revision == first.ProviderIdentity.Revision || back.ProviderIdentity.Revision == second.ProviderIdentity.Revision {
		t.Fatalf("A-B-A reused revision: %+v %v", back, err)
	}
	if _, err := e.Remove(pin(back), l.ID); err != nil {
		t.Fatal(err)
	}
	recreated, err := e.Ensure(absent, l)
	if err != nil || recreated.ProviderIdentity.Incarnation == first.ProviderIdentity.Incarnation {
		t.Fatalf("recreate reused incarnation: %+v %v", recreated, err)
	}
	reject(pin(back), func(c context.Context) (Result, error) { return e.Repair(c, l.ID, nil) })
	snap, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := snap.Find(other.ID); !ok || r.Desired != other {
		t.Fatal("independent Link changed")
	}
	// No global ownership requirement: unguarded standalone removal remains valid.
	if _, err := e.Remove(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
}

func TestExpectedAbsenceDoesNotIgnorePendingReservation(t *testing.T) {
	id := domain.LinkID("lnk_11111111111111111111111111111111")
	s := state.EmptySnapshot()
	s.PendingSenders = []state.PendingSender{{Link: domain.Link{ID: id}}}
	ctx := WithSavedPrecondition(context.Background(), SavedPrecondition{LinkID: id, Absent: true})
	if err := checkSavedPrecondition(ctx, s, id, "ensure"); err == nil || stlerr.Public(err).ReasonCode != "saved_link_precondition_failed" {
		t.Fatalf("pending reservation treated as absence: %v", err)
	}
}
