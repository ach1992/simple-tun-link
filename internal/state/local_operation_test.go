package state

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestLocalHostJournalDispatchAndPublicationTransitions(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	id, _ := domain.NewLinkID()
	link := testLink(t, id, "10.98.7.0/31", "10.98.7.1/31")
	claims := []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: "stl-local-journal"}}
	op := LocalHostOperation{Phase: LocalHostPrepared, Intent: link, Operation: "ensure", Nonce: strings.Repeat("a", 32), BaselineDigest: strings.Repeat("b", 64), Resources: claims}
	add := func(s *Snapshot) error { s.LocalHostOperations = append(s.LocalHostOperations, op); return nil }
	if err := store.Update(ctx, add); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(ctx, func(s *Snapshot) error { s.LocalHostOperations[0].Nonce = strings.Repeat("c", 32); return nil }); err == nil {
		t.Fatal("mutable original recovery identity accepted")
	}
	publish := func(s *Snapshot) error {
		s.DeleteLocalHostOperation(id)
		s.Upsert(LinkRecord{Desired: link, OwnedResources: claims})
		return nil
	}
	if err := store.Update(ctx, publish); err == nil {
		t.Fatal("undispatched journal authorized committed host intent")
	}
	if err := store.Update(ctx, func(s *Snapshot) error { s.LocalHostOperations[0].Phase = LocalHostIssuing; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(ctx, func(s *Snapshot) error { s.LocalHostOperations[0].Phase = LocalHostPrepared; return nil }); err == nil {
		t.Fatal("issued operation reverted to undispatched phase")
	}
	if err := store.Update(ctx, publish); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Load(ctx)
	if err != nil || len(snapshot.LocalHostOperations) != 0 || len(snapshot.Links) != 1 {
		t.Fatalf("publication outcome: %v %+v", err, snapshot)
	}
}

func TestPreLocalRecoveryStateCannotIntroduceJournalAuthority(t *testing.T) {
	for _, raw := range []string{
		`{"schema_version":12,"links":[],"local_host_operations":[]}`,
		`{"schema_version":12,"links":[],"LOCAL_HOST_OPERATIONS":[]}`,
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "state.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileStore(root).Load(context.Background()); err == nil {
			t.Fatal("pre-v13 State accepted local recovery field")
		}
	}
	root := t.TempDir()
	path := filepath.Join(root, "state.json")
	raw := []byte(`{"schema_version":12,"links":[]}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	snap, err := NewFileStore(root).Load(context.Background())
	if err != nil || snap.SchemaVersion != SchemaVersion {
		t.Fatalf("legacy State read failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(raw) {
		t.Fatal("read-only migration rewrote State")
	}
}
