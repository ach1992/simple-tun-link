package state

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestLoadCommittedDistinguishesMissingFromPublishedEmpty(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	if _, err := store.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadCommitted(ctx); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing State classified as committed: %v", err)
	}
	if err := store.Update(ctx, func(*Snapshot) error { return nil }); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.LoadCommitted(ctx)
	if err != nil || len(snapshot.Links) != 0 {
		t.Fatalf("durable empty State: %+v %v", snapshot, err)
	}
}
