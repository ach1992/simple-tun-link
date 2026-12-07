package app

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestRestoreReportsUncommittedQUICAlongsideIndependentLink(t *testing.T) {
	ctx := context.Background()
	b := newFakeBackend()
	e, store := newEngine(t, b)
	link := linkFor(t, "independent", "10.86.30.0/31", "10.86.30.1/31")
	if _, err := e.Ensure(ctx, link); err != nil {
		t.Fatal(err)
	}
	op, err := e.PrepareQUICCrash(ctx, quicCrashIntentFixture(), &quicVacancyProbe{})
	if err != nil {
		t.Fatal(err)
	}
	b.present = make(map[domain.LinkID][]domain.ResourceClaim)
	results, err := e.RestoreAll(ctx)
	if err == nil || len(results) != 1 || results[0].LinkID != link.ID {
		t.Fatalf("restore progress or unresolved journal lost: %v %v", results, err)
	}
	fresh, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := fresh.FindQUICCrashOperation(op.Plan.Local.LinkID); !ok || !reflect.DeepEqual(op, got) {
		t.Fatal("restore changed unresolved original journal")
	}
	if _, ok := fresh.Find(op.Plan.Local.LinkID); ok {
		t.Fatal("uncommitted journal adopted as Link")
	}
}

func TestRestoreReportsUncommittedWSSAlongsideIndependentLink(t *testing.T) {
	ctx := context.Background()
	wss := &crashWSSBackend{fakeBackend: newFakeBackend(), crashAfterHost: true}
	gre := newFakeBackend()
	reg, err := backend.NewRegistry(wss, gre)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	e, err := New(reg, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	e.SetWSSRetirementStore(fakeWSSIssuance{})
	wss.store = store
	link := linkFor(t, "independent", "10.86.31.0/31", "10.86.31.1/31")
	if _, err := e.Ensure(ctx, link); err != nil {
		t.Fatal(err)
	}
	original := journalTestLink(t)
	causeCrash(t, func() { _, _ = e.Ensure(ctx, original) })
	before := mustLoadCrashSnapshot(t, store)
	gre.present = make(map[domain.LinkID][]domain.ResourceClaim)
	results, err := e.RestoreAll(ctx)
	if err == nil || len(results) != 1 || results[0].LinkID != link.ID || wss.applyCount != 1 {
		t.Fatalf("unexpected restore outcome: %v %v", results, err)
	}
	after := mustLoadCrashSnapshot(t, store)
	if !reflect.DeepEqual(before.WSSCrashOperations, after.WSSCrashOperations) {
		t.Fatal("restore changed unresolved WSS journal")
	}
}

func TestRestoreReportsUncommittedIPsecAndMASQUEJournalIdentities(t *testing.T) {
	e, store, _, link, _, _ := stagedPreparedVICI(t)
	ctx := context.Background()
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if outstandingRestoreObligations(snapshot) == 0 {
		t.Fatal("IPsec journal is not a restore obligation")
	}
	if _, err := e.RestoreAll(ctx); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("unfinished IPsec journal hidden: %v", err)
	}
	masque := testMASQUEDesired()
	snapshot.MASQUEOperations = append(snapshot.MASQUEOperations, state.MASQUEOperation{Intent: masque})
	snapshot.IPsecXFRMOperations = append(snapshot.IPsecXFRMOperations, state.IPsecXFRMOperation{Intent: link})
	failures := uncommittedRecoveryFailures(snapshot)
	if len(failures) != 2 {
		t.Fatalf("expected one recovery error per original Link, got %v", failures)
	}
	for i, id := range []domain.LinkID{masque.ID, link.ID} {
		var typed *stlerr.Error
		if !errors.As(failures[i], &typed) || typed.ObjectID != string(id) || typed.NextStep == "" {
			t.Fatalf("missing original recovery guidance: %v", failures[i])
		}
	}
}
