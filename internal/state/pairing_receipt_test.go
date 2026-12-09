package state

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPairingReceiptHistoricalStateAndImmutablePublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "state.json")
	pending := validPendingForLifecycleTest(t)
	historical := EmptySnapshot()
	historical.SchemaVersion = prePairingReceiptSchemaVersion
	historical.Upsert(LinkRecord{Desired: pending.Link})
	original, err := json.Marshal(historical)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	store := NewFileStore(root)
	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := loaded.Find(pending.Link.ID)
	if !ok || record.PairingReceipt != (PairingReceipt{}) || loaded.SchemaVersion != SchemaVersion {
		t.Fatal("historical State invented original receipt or failed migration")
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, unchanged) {
		t.Fatal("read rewrote historical State")
	}
	if err = store.Update(ctx, func(s *Snapshot) error {
		r, _ := s.Find(pending.Link.ID)
		r.PairingReceipt = PairingReceipt{Origin: "sender", HandoffSHA256: pending.HandoffSHA256}
		s.Upsert(r)
		return nil
	}); err == nil {
		t.Fatal("historical record acquired an invented issuance receipt")
	}
	unchanged, err = os.ReadFile(path)
	if err != nil || !bytes.Equal(original, unchanged) {
		t.Fatal("rejected mutation changed historical State")
	}
	if err = store.Update(ctx, func(s *Snapshot) error { return nil }); err != nil {
		t.Fatal(err)
	}
	published, err := os.ReadFile(path)
	if err != nil || bytes.Equal(original, published) {
		t.Fatal("new writer did not publish upgraded schema")
	}
	var disk Snapshot
	if err = json.Unmarshal(published, &disk); err != nil || disk.SchemaVersion != SchemaVersion {
		t.Fatal("new publication has wrong schema", err)
	}
}

func TestPairingReceiptOriginalCommitSurvivesIntentRevision(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	pending := validPendingForLifecycleTest(t)
	receipt := PairingReceipt{Origin: "sender", HandoffSHA256: pending.HandoffSHA256}
	if err := store.Update(ctx, func(s *Snapshot) error {
		s.PendingSenders = append(s.PendingSenders, pending)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(ctx, func(s *Snapshot) error {
		s.DeletePendingSender(pending.Link.ID)
		r, err := (LinkRecord{Desired: pending.Link, PairingReceipt: receipt}).WithProviderIdentity(LinkRecord{}, true)
		if err != nil {
			return err
		}
		s.Upsert(r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := before.Find(pending.Link.ID)
	if err = store.Update(ctx, func(s *Snapshot) error {
		current, _ := s.Find(pending.Link.ID)
		next := current
		next.Paused = true
		next, err := next.WithProviderIdentity(current, false)
		if err != nil {
			return err
		}
		s.Upsert(next)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current, _ := after.Find(pending.Link.ID)
	if !current.Paused || current.PairingReceipt != receipt ||
		current.ProviderIdentity.Incarnation != prior.ProviderIdentity.Incarnation ||
		current.ProviderIdentity.Revision == prior.ProviderIdentity.Revision {
		t.Fatal("intent change did not preserve original issuance evidence")
	}
	for _, bad := range []PairingReceipt{{}, {Origin: "recipient"}, {Origin: "sender", HandoffSHA256: strings.Repeat("b", 64)}} {
		if err = store.Update(ctx, func(s *Snapshot) error {
			r, _ := s.Find(pending.Link.ID)
			r.PairingReceipt = bad
			s.Upsert(r)
			return nil
		}); err == nil {
			t.Fatal("committed original receipt was changed")
		}
	}
}

func TestPairingReceiptCannotBeGraftedIntoHistoricalSchema(t *testing.T) {
	root := t.TempDir()
	s := EmptySnapshot()
	s.SchemaVersion = prePairingReceiptSchemaVersion
	pending := validPendingForLifecycleTest(t)
	s.Upsert(LinkRecord{Desired: pending.Link, PairingReceipt: PairingReceipt{Origin: "sender", HandoffSHA256: pending.HandoffSHA256}})
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "state.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(root).Load(context.Background()); err == nil || !strings.Contains(err.Error(), "pre-pairing-receipt") {
		t.Fatal("historical State admitted new issuance authority")
	}
}
