package state

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

func masqueStateTestLink() domain.Link {
	return domain.Link{
		ID:      "lnk_0123456789abcdef0123456789abcdef",
		Backend: domain.BackendMASQUE, Encapsulation: domain.EncapTLS,
		Underlay: domain.Underlay{
			Local: mustAddrMASQUE("2a10:ed40::1"), Peer: mustAddrMASQUE("2a01:4f8::2")},
		Addresses: domain.LinkAddresses{
			Local: mustPrefixMASQUE("10.252.99.2/32"), Peer: mustPrefixMASQUE("10.252.99.1/32")},
		MASQUE: domain.MASQUEOptions{
			Role: "dial", TCPPort: 443, TLSServerName: "masque-test.example",
			MaterialSHA256: strings.Repeat("a", 64),
		},
	}
}

func mustAddrMASQUE(s string) netip.Addr     { return netip.MustParseAddr(s) }
func mustPrefixMASQUE(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func masqueStateClaims(link domain.Link) []domain.ResourceClaim {
	return []domain.ResourceClaim{
		{Kind: domain.ResourceBackendID, Key: "masque/material/" + string(link.ID) + "/" + link.MASQUE.MaterialSHA256},
		{Kind: domain.ResourceBackendID, Key: "masque/unit/" + string(link.ID)},
		{Kind: domain.ResourceInterface, Key: "stlm" + string(link.ID)[4:15]},
		{Kind: domain.ResourceLinkAddress, Key: link.Addresses.Local.Addr().String()},
		{Kind: domain.ResourceLinkSubnet, Key: link.Addresses.Local.Masked().String()},
		{Kind: domain.ResourceRoute, Key: "masque/peer/" + link.Addresses.Peer.String()},
	}
}
func TestMASQUEStateJournalAtomicCompletionAndRetirement(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s := NewFileStore(root)
	link := masqueStateTestLink()
	claims := masqueStateClaims(link)
	// Normalize claim order prior to operation, just as Engine does.
	sort.Slice(claims, func(i, j int) bool { return claims[i].Canonical() < claims[j].Canonical() })
	op := MASQUEOperation{Intent: link, Operation: "ensure", Nonce: strings.Repeat("b", 64), Resources: claims}
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.MASQUEOperations = append(doc.MASQUEOperations, op); return nil }); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.Load(ctx)
	if err != nil || len(loaded.Links) != 0 || len(loaded.MASQUEOperations) != 1 {
		t.Fatalf("pending state missing %v", err)
	}
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.DeleteMASQUEOperation(link.ID); return nil }); err == nil {
		t.Fatal("dropped pre-effect journal without exact committed Link")
	}
	if err := s.Update(ctx, func(doc *Snapshot) error {
		doc.Upsert(LinkRecord{Desired: link, OwnedResources: claims, MASQUELastEffectNonce: op.Nonce})
		doc.DeleteMASQUEOperation(link.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err = s.Load(ctx)
	if err != nil || len(loaded.MASQUEOperations) != 0 || len(loaded.Links) != 1 {
		t.Fatalf("expected committed Link %v", err)
	}
	op = MASQUEOperation{Intent: link, Operation: "remove", Nonce: strings.Repeat("c", 64), HadCommittedLink: true, PriorEffectNonce: op.Nonce, Resources: claims}
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.MASQUEOperations = append(doc.MASQUEOperations, op); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(doc *Snapshot) error {
		doc.Delete(link.ID)
		doc.MASQUERemovalReceipts = append(doc.MASQUERemovalReceipts, MASQUERemovalReceipt{Link: link, MaterialSHA256: link.MASQUE.MaterialSHA256, Purpose: "removed"})
		doc.DeleteMASQUEOperation(link.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err = s.Load(ctx)
	receipt, ok := loaded.FindMASQUERemovalReceipt(link.ID)
	if err != nil || len(loaded.Links) != 0 || len(loaded.MASQUEOperations) != 0 || !ok || receipt.Retired {
		t.Fatalf("removed Link lost original protected receipt: %v", err)
	}
	if err := s.Update(ctx, func(doc *Snapshot) error {
		for i := range doc.MASQUERemovalReceipts {
			doc.MASQUERemovalReceipts[i].Retired = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.DeleteMASQUERemovalReceipt(link.ID); return nil }); err == nil {
		t.Fatal("erased original material retirement receipt")
	}
}

func TestMASQUEStateRejectsLegacyGraftedCarrier(t *testing.T) {
	for _, version := range []int{1, 3, 4, 5, 6} {
		for _, graft := range []string{
			`"masque_operations":[]`,
			`"links":[{"desired":{"masque":{"role":"listen"}}}]`,
			`"masque_removal_receipts":null`,
		} {
			root := t.TempDir()
			raw := []byte(`{"schema_version":` + strconv.Itoa(version) + `,` + graft + `}`)
			if err := os.WriteFile(filepath.Join(root, "state.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewFileStore(root).Load(context.Background()); err == nil {
				t.Fatalf("legacy State %d accepted MASQUE graft %s", version, graft)
			}
		}
	}
}

func TestMASQUEStateRoundtripNoSecretAndStableOwners(t *testing.T) {
	link := masqueStateTestLink()
	s := EmptySnapshot()
	s.Upsert(LinkRecord{Desired: link, OwnedResources: masqueStateClaims(link), MASQUELastEffectNonce: strings.Repeat("c", 64)})
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), "password") {
		t.Fatal("State should never include credential material")
	}
	var restored Snapshot
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.Links, s.Links) {
		t.Fatal("MASQUE nonsecret Link model changed during State roundtrip")
	}
}

func TestMASQUERecoveryReceiptReplacementRequiresExactNewJournal(t *testing.T) {
	ctx := context.Background()
	s := NewFileStore(t.TempDir())
	link := masqueStateTestLink()
	claims := normalizeClaims(masqueStateClaims(link))
	priorNonce := strings.Repeat("b", 64)
	if err := s.Update(ctx, func(doc *Snapshot) error {
		doc.Upsert(LinkRecord{Desired: link, OwnedResources: claims, MASQUELastEffectNonce: priorNonce})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, ch := range []string{"c", "d", "e"} {
		op := MASQUEOperation{Intent: link, Operation: "ensure", Nonce: strings.Repeat(ch, 64),
			HadCommittedLink: true, PriorEffectNonce: priorNonce, Resources: claims}
		receipt := MASQUERecoveryReceipt{LinkID: link.ID, OriginalNonce: op.Nonce, Outcome: "ensure_host_absent", MaterialSHA256: link.MASQUE.MaterialSHA256}
		if err := s.Update(ctx, func(doc *Snapshot) error {
			doc.MASQUEOperations = append(doc.MASQUEOperations, op)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for name, mutate := range map[string]func(*Snapshot){
			"change-prior-nonce": func(doc *Snapshot) {
				rec, _ := doc.Find(link.ID)
				rec.MASQUELastEffectNonce = strings.Repeat("f", 64)
				doc.Upsert(rec)
			},
			"change-prior-claims": func(doc *Snapshot) {
				rec, _ := doc.Find(link.ID)
				rec.OwnedResources = rec.OwnedResources[1:]
				doc.Upsert(rec)
			},
			"consume-without-matching-receipt": func(doc *Snapshot) {
				doc.DeleteMASQUEOperation(link.ID)
			},
			"consume-with-wrong-receipt": func(doc *Snapshot) {
				bad := receipt
				bad.OriginalNonce = strings.Repeat("f", 64)
				doc.UpsertMASQUERecoveryReceipt(bad)
				doc.DeleteMASQUEOperation(link.ID)
			},
			"consume-with-mutated-prior": func(doc *Snapshot) {
				rec, _ := doc.Find(link.ID)
				rec.MASQUELastEffectNonce = strings.Repeat("f", 64)
				doc.Upsert(rec)
				doc.UpsertMASQUERecoveryReceipt(receipt)
				doc.DeleteMASQUEOperation(link.ID)
			},
		} {
			if err := s.Update(ctx, func(doc *Snapshot) error { mutate(doc); return nil }); err == nil {
				t.Fatalf("cycle %d admitted %s", i, name)
			}
		}
		if i > 0 {
			if err := s.Update(ctx, func(doc *Snapshot) error {
				doc.UpsertMASQUERecoveryReceipt(receipt)
				return nil
			}); err == nil {
				t.Fatal("replaced receipt without consuming new journal")
			}
		}
		if err := s.Update(ctx, func(doc *Snapshot) error {
			doc.UpsertMASQUERecoveryReceipt(receipt)
			doc.DeleteMASQUEOperation(link.ID)
			return nil
		}); err != nil {
			t.Fatalf("valid cycle %d: %v", i, err)
		}
		doc, err := s.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rec, exists := doc.FindMASQUERecoveryReceipt(link.ID)
		if !exists || rec != receipt || len(doc.MASQUERecoveryReceipts) != 1 || len(doc.MASQUEOperations) != 0 {
			t.Fatalf("receipt did not converge on latest verified recovery: %+v", doc)
		}
		if err := s.Update(ctx, func(doc *Snapshot) error {
			doc.MASQUEOperations = append(doc.MASQUEOperations, op)
			return nil
		}); err == nil {
			t.Fatal("reused completed recovery nonce as new effect")
		}
	}
	if err := s.Update(ctx, func(doc *Snapshot) error {
		rec, _ := doc.FindMASQUERecoveryReceipt(link.ID)
		rec.OriginalNonce = strings.Repeat("f", 64)
		doc.UpsertMASQUERecoveryReceipt(rec)
		return nil
	}); err == nil {
		t.Fatal("rewrote latest receipt without a pending effect")
	}
}

// A Store callback must not be able to manufacture its own original owner
// while reserving a new effect. Only already persisted journals may lack
// the prior generation field.
func TestMASQUENewJournalBindsPersistedOwner(t *testing.T) {
	ctx := context.Background()
	link := masqueStateTestLink()
	prior := LinkRecord{Desired: link, OwnedResources: normalizeClaims(masqueStateClaims(link)), MASQUELastEffectNonce: strings.Repeat("b", 64)}
	for _, tc := range []struct {
		name   string
		change func(*Snapshot, *MASQUEOperation)
	}{
		{"unbound-ensure", func(_ *Snapshot, op *MASQUEOperation) { op.PriorEffectNonce = "" }},
		{"unbound-remove", func(_ *Snapshot, op *MASQUEOperation) { op.Operation = "remove"; op.PriorEffectNonce = "" }},
		{"reuse-committed-nonce", func(_ *Snapshot, op *MASQUEOperation) {
			op.PriorEffectNonce = ""
			op.Nonce = prior.MASQUELastEffectNonce
		}},
		{"reuse-bound-committed-nonce", func(_ *Snapshot, op *MASQUEOperation) { op.Nonce = prior.MASQUELastEffectNonce }},
		{"replace-owner-generation", func(doc *Snapshot, op *MASQUEOperation) {
			rec, _ := doc.Find(link.ID)
			rec.MASQUELastEffectNonce = strings.Repeat("d", 64)
			doc.Upsert(rec)
			op.PriorEffectNonce = rec.MASQUELastEffectNonce
		}},
		{"replace-owner-claims", func(doc *Snapshot, op *MASQUEOperation) {
			rec, _ := doc.Find(link.ID)
			rec.OwnedResources[0].Key += "-changed"
			doc.Upsert(rec)
			op.Resources = normalizeClaims(rec.OwnedResources)
		}},
		{"replace-owner-intent", func(doc *Snapshot, op *MASQUEOperation) {
			rec, _ := doc.Find(link.ID)
			rec.Desired.MASQUE.TCPPort++
			doc.Upsert(rec)
			op.Intent = rec.Desired
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewFileStore(t.TempDir())
			if err := s.Update(ctx, func(doc *Snapshot) error { doc.Upsert(prior); return nil }); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(s.statePath)
			if err != nil {
				t.Fatal(err)
			}
			err = s.Update(ctx, func(doc *Snapshot) error {
				op := MASQUEOperation{Intent: link, Operation: "ensure", Nonce: strings.Repeat("c", 64), HadCommittedLink: true, PriorEffectNonce: prior.MASQUELastEffectNonce, Resources: normalizeClaims(prior.OwnedResources)}
				tc.change(doc, &op)
				doc.MASQUEOperations = append(doc.MASQUEOperations, op)
				return nil
			})
			if err == nil {
				t.Fatal("accepted new journal without exact persisted original generation")
			}
			after, err := os.ReadFile(s.statePath)
			if err != nil || string(before) != string(after) {
				t.Fatalf("rejected journal changed durable State: %v", err)
			}
		})
	}
	s := NewFileStore(t.TempDir())
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.Upsert(prior); return nil }); err != nil {
		t.Fatal(err)
	}
	op := MASQUEOperation{Intent: link, Operation: "ensure", Nonce: strings.Repeat("c", 64), HadCommittedLink: true, PriorEffectNonce: prior.MASQUELastEffectNonce, Resources: prior.OwnedResources}
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.MASQUEOperations = append(doc.MASQUEOperations, op); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(doc *Snapshot) error {
		rec := prior
		rec.MASQUELastEffectNonce = op.Nonce
		doc.Upsert(rec)
		doc.DeleteMASQUEOperation(link.ID)
		return nil
	}); err != nil {
		t.Fatalf("valid committed Ensure failed: %v", err)
	}
	doc, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec, present := doc.Find(link.ID)
	if !present || rec.MASQUELastEffectNonce != op.Nonce || len(doc.MASQUEOperations) != 0 {
		t.Fatal("valid Ensure did not publish new generation")
	}
}

func TestMASQUEPersistedLegacyJournalRecovery(t *testing.T) {
	ctx := context.Background()
	link := masqueStateTestLink()
	prior := LinkRecord{Desired: link, OwnedResources: normalizeClaims(masqueStateClaims(link)), MASQUELastEffectNonce: strings.Repeat("b", 64)}
	for _, nonce := range []string{strings.Repeat("c", 64), prior.MASQUELastEffectNonce} {
		t.Run("legacy-"+nonce[:1], func(t *testing.T) {
			root := t.TempDir()
			s := NewFileStore(root)
			op := MASQUEOperation{Intent: link, Operation: "ensure", Nonce: nonce, HadCommittedLink: true, Resources: prior.OwnedResources}
			fixture := EmptySnapshot()
			fixture.Upsert(prior)
			fixture.MASQUEOperations = []MASQUEOperation{op}
			raw, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "prior_effect_nonce") {
				t.Fatal("fixture is not a legacy v8 journal")
			}
			// Model pre-upgrade durable state, not an authorized new insertion.
			if err := os.WriteFile(s.statePath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			doc, err := s.Load(ctx)
			if err != nil || !reflect.DeepEqual(doc.MASQUEOperations, fixture.MASQUEOperations) {
				t.Fatalf("legacy journal unreadable: %v", err)
			}
			if err := s.Update(ctx, func(doc *Snapshot) error { return nil }); err != nil {
				t.Fatalf("unchanged legacy journal not retained: %v", err)
			}
			receipt := MASQUERecoveryReceipt{LinkID: link.ID, OriginalNonce: nonce, Outcome: "ensure_host_absent", MaterialSHA256: link.MASQUE.MaterialSHA256}
			if err := s.Update(ctx, func(doc *Snapshot) error { doc.DeleteMASQUEOperation(link.ID); return nil }); err == nil {
				t.Fatal("unchanged prior record mistaken for a new effect")
			}
			for _, consume := range []bool{false, true} {
				if err := s.Update(ctx, func(doc *Snapshot) error {
					rec, _ := doc.Find(link.ID)
					rec.MASQUELastEffectNonce = strings.Repeat("e", 64)
					doc.Upsert(rec)
					if consume {
						doc.UpsertMASQUERecoveryReceipt(receipt)
						doc.DeleteMASQUEOperation(link.ID)
					}
					return nil
				}); err == nil {
					t.Errorf("legacy journal allowed original generation rewrite (consume=%v)", consume)
				}
			}
			if err := s.Update(ctx, func(doc *Snapshot) error {
				doc.UpsertMASQUERecoveryReceipt(receipt)
				doc.DeleteMASQUEOperation(link.ID)
				return nil
			}); err != nil {
				t.Fatalf("legacy verified-absence recovery failed: %v", err)
			}
			doc, err = s.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			rec, present := doc.Find(link.ID)
			got, received := doc.FindMASQUERecoveryReceipt(link.ID)
			if !present || !reflect.DeepEqual(rec, prior) || !received || got != receipt || len(doc.MASQUEOperations) != 0 {
				t.Fatal("legacy recovery failed to retain original owner and exact receipt")
			}
		})
	}
}

func TestMASQUELocalActivationJournalBindsPriorAndPublishedIntent(t *testing.T) {
	ctx := context.Background()
	s := NewFileStore(t.TempDir())
	link := masqueStateTestLink()
	claims := normalizeClaims(masqueStateClaims(link))
	rec := LinkRecord{Desired: link, OwnedResources: claims, MASQUELastEffectNonce: strings.Repeat("b", 64)}
	if err := s.Update(ctx, func(doc *Snapshot) error { doc.Upsert(rec); return nil }); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"pause", "ensure"} {
		pending := MASQUEOperation{Intent: link, Operation: action, HadCommittedLink: true, PriorPaused: rec.Paused,
			PriorEffectNonce: rec.MASQUELastEffectNonce, Resources: claims, Nonce: strings.Repeat("c", 64)}
		if action == "ensure" {
			pending.Nonce = strings.Repeat("d", 64)
		}
		wrong := pending
		wrong.PriorPaused = !rec.Paused
		if err := s.Update(ctx, func(doc *Snapshot) error {
			doc.MASQUEOperations = append(doc.MASQUEOperations, wrong)
			return nil
		}); err == nil {
			t.Fatal("new journal accepted incorrect prior activation intent")
		}
		if err := s.Update(ctx, func(doc *Snapshot) error {
			doc.MASQUEOperations = append(doc.MASQUEOperations, pending)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(ctx, func(doc *Snapshot) error {
			changed := rec
			changed.Paused = !rec.Paused
			doc.Upsert(changed)
			return nil
		}); err == nil {
			t.Fatal("pending journal allowed prior intent rewrite")
		}
		publish := func(paused bool) error {
			return s.Update(ctx, func(doc *Snapshot) error {
				changed := rec
				changed.Paused = paused
				changed.MASQUELastEffectNonce = pending.Nonce
				doc.Upsert(changed)
				doc.DeleteMASQUEOperation(link.ID)
				return nil
			})
		}
		want := action == "pause"
		if err := publish(!want); err == nil {
			t.Fatal("journal consumed with wrong published activation intent")
		}
		if err := publish(want); err != nil {
			t.Fatal(err)
		}
		rec.Paused, rec.MASQUELastEffectNonce = want, pending.Nonce
	}
}

func TestMASQUEMTUTuningSchemaUpgradeAndJournalAuthority(t *testing.T) {
	ctx := context.Background()
	l := masqueStateTestLink()
	original := LinkRecord{Desired: l, OwnedResources: masqueStateClaims(l), MASQUELastEffectNonce: strings.Repeat("a", 64)}
	snap := EmptySnapshot()
	snap.Upsert(original)
	snap.SchemaVersion = 10
	root := t.TempDir()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "state.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	store := NewFileStore(root)
	loaded, err := store.Load(ctx)
	if err != nil || loaded.SchemaVersion != SchemaVersion || loaded.Links[0].Desired != l {
		t.Fatalf("legacy migration failed: %v", err)
	}
	edited, err := l.WithLocalMTU(domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1400})
	if err != nil {
		t.Fatal(err)
	}
	snap.Links[0].Desired = edited
	raw, err = json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "state.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(ctx); err == nil {
		t.Fatal("v10 acquired new local tuning authority")
	}
	op := MASQUEOperation{Intent: edited, HadCommittedLink: true, Operation: "ensure", Nonce: strings.Repeat("b", 64), PriorEffectNonce: original.MASQUELastEffectNonce, Resources: loaded.Links[0].OwnedResources, MTUEdit: true}
	if !op.MatchesPrior(loaded.Links[0], true) {
		t.Fatal("valid local edit journal lost prior")
	}
	op.Intent.MASQUE.MTUTuning.MaterialBytes++
	if op.MatchesPrior(loaded.Links[0], true) {
		t.Fatal("forged initial MTU acquired journal authority")
	}
}

// Upgrade the released State shapes without activating paused Links,
// inventing local tuning authority, or clearing an unfinished transaction.
func TestSharedTuningUpgradePreservesExistingObligations(t *testing.T) {
	ctx := context.Background()
	for _, version := range []int{7, 8, 9, 10} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			fixture := EmptySnapshot()
			fixture.SchemaVersion = version
			l := masqueStateTestLink()
			l.MTU = domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1350}
			if version >= 9 {
				l.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 0}
			}
			owner := LinkRecord{Desired: l, OwnedResources: normalizeClaims(masqueStateClaims(l)), MASQUELastEffectNonce: strings.Repeat("a", 64)}
			if version >= 8 {
				owner.Paused = true
			}
			fixture.Upsert(owner)
			// A committed paused original or an ordinary active original
			// can already have an interrupted Ensure. Do not drop it on load.
			pending := MASQUEOperation{Intent: l, Operation: "ensure", Nonce: strings.Repeat("b", 64), HadCommittedLink: true, PriorEffectNonce: owner.MASQUELastEffectNonce, PriorPaused: owner.Paused, Resources: owner.OwnedResources}
			fixture.MASQUEOperations = []MASQUEOperation{pending}
			other := testLink(t, "lnk_00000000000000000000000000000001", "10.80.20.0/31", "10.80.20.1/31")
			other.MTU = domain.MTUPolicy{Mode: domain.MTUAuto}
			claims := []domain.ResourceClaim{{Kind: domain.ResourceLinkAddress, Key: "10.80.20.0"}}
			rec := LinkRecord{Desired: other, OwnedResources: claims}
			fixture.Upsert(rec)
			if version >= 10 {
				next := other
				next.ID = "lnk_00000000000000000000000000000002"
				fixture.Replacements = []ReplacementOperation{{Original: rec, Successor: next, SuccessorClaims: claims, ReleasedAddresses: claims, Confirmation: strings.Repeat("c", 64), Phase: ReplacementStaged}}
			}
			fixture.normalize()
			store := NewFileStore(t.TempDir())
			raw, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(store.statePath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			want := fixture
			want.SchemaVersion = SchemaVersion
			got, err := store.Load(ctx)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("v%d upgrade changed intent or obligations: %v", version, err)
			}
			if still, err := os.ReadFile(store.statePath); err != nil || string(still) != string(raw) {
				t.Fatal("read-only upgrade published State")
			}
			if err := store.Update(ctx, func(*Snapshot) error { return nil }); err != nil {
				t.Fatalf("cannot retain pending obligations across publication: %v", err)
			}
			got, err = store.Load(ctx)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("v%d publication changed pre-existing obligations: %v", version, err)
			}
			if err := store.Update(ctx, func(doc *Snapshot) error { doc.DeleteMASQUEOperation(l.ID); return nil }); err == nil {
				t.Fatal("upgrade permitted dropping an unfinished journal")
			}
			got, err = store.Load(ctx)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("failed mutation lost upgraded prior State")
			}
		})
	}
}
