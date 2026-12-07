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

func TestLocalEffectJournalCannotInventSettlement(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	id, _ := domain.NewLinkID()
	op := LocalHostOperation{
		Phase: LocalHostPrepared, Intent: testLink(t, id, "10.98.8.0/31", "10.98.8.1/31"),
		Operation: "ensure", Nonce: strings.Repeat("a", 32), BaselineDigest: strings.Repeat("b", 64),
		Resources:  []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: "stl-effect"}},
		HostBootID: "12345678-abcd-4abc-8abc-0123456789ab", EffectProtocol: LocalNativeEffectsV1,
	}
	update := func(next LocalHostOperation) error {
		return store.Update(ctx, func(s *Snapshot) error {
			if len(s.LocalHostOperations) == 0 {
				s.LocalHostOperations = append(s.LocalHostOperations, next)
			} else {
				s.LocalHostOperations[0] = next
			}
			return nil
		})
	}
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.Phase = LocalHostIssuing
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	fabricated := op
	fabricated.EffectSequence = 1
	fabricated.EffectStage = "interface_create"
	if err := update(fabricated); err == nil {
		t.Fatal("settled effect without durable dispatch")
	}
	op.EffectSequence = 1
	op.EffectStage = "interface_create"
	op.EffectActive = true
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	if op.EffectsSettled() {
		t.Fatal("active effect treated as settled")
	}
	op.EffectActive = false
	op.EffectUncertain = true
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	fabricated = op
	fabricated.EffectUncertain = false
	if err := update(fabricated); err == nil {
		t.Fatal("ambiguous acknowledgement erased")
	}
	op.EffectSequence = 2
	op.EffectStage = "firewall"
	op.EffectActive = true
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.EffectActive = false
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	if op.EffectsSettled() {
		t.Fatal("later acknowledgement erased earlier uncertainty")
	}
	fabricated = op
	fabricated.HostBootID = "22345678-abcd-4abc-8abc-0123456789ab"
	if err := update(fabricated); err == nil {
		t.Fatal("birth witness rewritten")
	}
}

func TestRetainedNativeReceiptCannotRegainGenerationAuthority(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	id, _ := domain.NewLinkID()
	link := testLink(t, id, "10.98.12.0/31", "10.98.12.1/31")
	claims := []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: "stl-retained"}}
	if err := store.Update(ctx, func(s *Snapshot) error { s.Upsert(LinkRecord{Desired: link, OwnedResources: claims}); return nil }); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := saved.Find(id)
	op := LocalHostOperation{Phase: LocalHostPrepared, Intent: link, Operation: "ensure", Nonce: strings.Repeat("a", 32),
		BaselineDigest: strings.Repeat("b", 64), PriorDigest: LocalOwnerDigest(prior, true), PriorIfIndex: 100, Resources: claims,
		HostBootID: "12345678-abcd-4abc-8abc-0123456789ab", EffectProtocol: LocalNativeEffectsV1, RetainedOnly: true}
	update := func(next LocalHostOperation) error {
		return store.Update(ctx, func(s *Snapshot) error {
			if len(s.LocalHostOperations) == 0 {
				s.LocalHostOperations = append(s.LocalHostOperations, next)
			} else {
				s.LocalHostOperations[0] = next
			}
			return nil
		})
	}
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.Phase = LocalHostIssuing
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.EffectSequence = 1
	op.EffectStage = "local_admin"
	op.EffectActive = true
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.EffectActive = false
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.EffectSequence++
	op.EffectStage = "interface_create"
	op.EffectActive = true
	if err := update(op); err == nil {
		t.Fatal("potential recreation preserved retained authority")
	}
	op.RetainedOnly = false
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.EffectActive = false
	if err := update(op); err != nil {
		t.Fatal(err)
	}
	op.EffectSequence++
	op.EffectStage = "local_mtu"
	op.EffectActive = true
	op.RetainedOnly = true
	if err := update(op); err == nil {
		t.Fatal("later tuning revived lost generation authority")
	}
}
