package state

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestReplacementJournalMigrationAndPhaseIntegrity(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store := NewFileStore(root)
	path := filepath.Join(root, "state.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":9,"links":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := store.Load(ctx); err != nil || s.SchemaVersion != SchemaVersion {
		t.Fatalf("migration: %+v %v", s, err)
	}
	if err := os.WriteFile(path, []byte(`{"schema_version":9,"links":[],"replacement_operations":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(ctx); err == nil {
		t.Fatal("legacy State gained replacement authority")
	}
	if err := os.WriteFile(path, []byte(`{"schema_version":9,"links":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	old := testLink(t, "lnk_00000000000000000000000000000001", "10.80.20.0/31", "10.80.20.1/31")
	next := testLink(t, "lnk_00000000000000000000000000000002", "10.80.20.0/31", "10.80.20.1/31")
	claims := []domain.ResourceClaim{{Kind: domain.ResourceLinkAddress, Key: "10.80.20.0"}}
	rec := LinkRecord{Desired: old, OwnedResources: claims}
	if err := store.Update(ctx, func(s *Snapshot) error { s.Upsert(rec); return nil }); err != nil {
		t.Fatal(err)
	}
	op := ReplacementOperation{Original: rec, Successor: next, SuccessorClaims: claims, ReleasedAddresses: claims, Confirmation: strings.Repeat("a", 64), Phase: ReplacementSwitching}
	if err := store.Update(ctx, func(s *Snapshot) error { s.UpdateReplacement(op); return nil }); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Snapshot)
	}{
		{"erase unfinished journal", func(s *Snapshot) { s.DeleteReplacement(old.ID) }},
		{"change confirmation", func(s *Snapshot) { s.Replacements[0].Confirmation = strings.Repeat("b", 64) }},
		{"skip trial", func(s *Snapshot) { s.Replacements[0].Phase = ReplacementCommitting }},
		{"two active participants", func(s *Snapshot) { s.Upsert(LinkRecord{Desired: next, OwnedResources: claims}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := store.Update(ctx, func(s *Snapshot) error { tc.edit(s); return nil }); err == nil {
				t.Fatal("invalid journal update accepted")
			}
		})
	}
	s, err := store.Load(ctx)
	if err != nil || len(s.Replacements) != 1 || s.Replacements[0].Phase != ReplacementSwitching {
		t.Fatalf("journal lost: %v", err)
	}
}
