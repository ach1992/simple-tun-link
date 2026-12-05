package app

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Use the real protected store and canonical Engine transaction, but no
// system daemon. The healthy committed plan has no kernel effects.
type ipsecReplayBackend struct {
	*fakeBackend
}

func (b *ipsecReplayBackend) Kind() domain.Backend { return domain.BackendIPsec }
func (b *ipsecReplayBackend) Plan(_ context.Context, req backend.Request, observed backend.Observation) (backend.Plan, error) {
	profile, err := ipsec.NewProfile(req.Link)
	if err != nil {
		return nil, err
	}
	return fakePlan{empty: observed.(fakeObservation).present, resources: profile.ResourceClaims()}, nil
}

func TestIPsecCommittedImportReplay(t *testing.T) {
	for _, encap := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		t.Run(string(encap), func(t *testing.T) {
			ctx := context.Background()
			link := stagedIPsecLink("lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "10.84.2.0/31")
			link.Encapsulation = encap
			key := bytes.Repeat([]byte{0x53}, 32)
			offer := offerForStage(t, link, key)
			url, err := offer.EncodeSetupLink()
			if err != nil {
				t.Fatal(err)
			}
			desired := offer.ReceiverLink()
			profile, err := ipsec.NewProfile(desired)
			if err != nil {
				t.Fatal(err)
			}
			b := &ipsecReplayBackend{newFakeBackend()}
			reg, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(t.TempDir(), "stl")
			store := state.NewFileStore(root)
			keys, err := ipsec.NewPSKStore(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := keys.PutNew(desired.ID, key); err != nil {
				t.Fatal(err)
			}
			rec := state.LinkRecord{Desired: desired, OwnedResources: profile.ResourceClaims()}
			if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(rec); return nil }); err != nil {
				t.Fatal(err)
			}
			b.present[desired.ID] = rec.OwnedResources
			e, err := New(reg, store, state.NewLockManager(root))
			if err != nil {
				t.Fatal(err)
			}
			admitted := 0
			admission := func(_ context.Context, l domain.Link) error {
				admitted++
				if l != desired {
					return errors.New("wrong receiver")
				}
				return nil
			}
			legacy, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				result, err := e.ImportIPsecRecipientAdmitted(ctx, url, confirmIPsecURL(url), keys, admission)
				if err != nil || result.LinkID != desired.ID || result.Changed {
					t.Fatalf("exact committed replay: %+v %v", result, err)
				}
			}
			before, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			rec, _ = before.Find(desired.ID)
			if rec.ProviderIdentity == (state.ProviderIdentity{}) {
				t.Fatal("verified committed replay did not establish identity")
			}
			original, _ := legacy.Find(desired.ID)
			original.ProviderIdentity = rec.ProviderIdentity
			if !reflect.DeepEqual(original, rec) {
				t.Fatal("replay changed committed intent or claims")
			}
			if admitted != 2 || b.applyCount != 0 {
				t.Fatal("replay skipped admission or applied host changes")
			}
			other := offerForStage(t, link, bytes.Repeat([]byte{0x54}, 32))
			otherURL, err := other.EncodeSetupLink()
			if err != nil {
				t.Fatal(err)
			}
			different := link
			different.DisplayName = "different intent"
			changedOffer := offerForStage(t, different, key)
			changedURL, err := changedOffer.EncodeSetupLink()
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct{ url, confirmation string }{
				{url, strings.Repeat("0", 64)}, {otherURL, confirmIPsecURL(otherURL)}, {changedURL, confirmIPsecURL(changedURL)},
			} {
				if _, err := e.ImportIPsecRecipientAdmitted(ctx, test.url, test.confirmation, keys, admission); err == nil {
					t.Fatal("invalid replay admitted")
				}
			}
			if _, err := e.ImportIPsecRecipientAdmitted(ctx, url, confirmIPsecURL(url), keys, func(context.Context, domain.Link) error { return errors.New("receiver no longer assigned") }); err == nil {
				t.Fatal("failed receiver admission ignored")
			}
			after, err := store.Load(ctx)
			if err != nil || !reflect.DeepEqual(before, after) || b.applyCount != 0 || admitted != 2 {
				t.Fatal("rejected replay changed State or host")
			}
			if err := keys.RequireExistingExact(desired.ID, key); err != nil {
				t.Fatal("original PSK changed")
			}
			prior := rec
			rec.Paused = true
			rec, err = rec.WithProviderIdentity(prior, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(rec); return nil }); err != nil {
				t.Fatal(err)
			}
			if _, err := e.ImportIPsecRecipientAdmitted(ctx, url, confirmIPsecURL(url), keys, admission); stlerr.Public(err).ReasonCode != "link_paused" {
				t.Fatalf("paused replay: %v", err)
			}
			if b.applyCount != 0 {
				t.Fatal("paused replay reactivated link")
			}
		})
	}
}
