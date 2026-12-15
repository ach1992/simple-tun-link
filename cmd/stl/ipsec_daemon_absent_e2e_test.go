package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	ipsec "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Opt-in on the disposable native systemd test VM with no active IPsec
// service. The test only publishes synthetic Link intent in a temporary
// protected root and reads real manager/kernel inventories. No service is
// started/stopped, no XFRM resource is created, and no global State is used.
func TestIPsecDaemonAbsentNativeRemoveE2E(t *testing.T) {
	if os.Getenv("STL_IPSEC_DAEMON_ABSENT_E2E") != "approved" {
		t.Skip("requires explicit disposable native lab")
	}
	ctx := context.Background()
	if err := ipsec.NewNativeRuntimeAdmission().VerifyDaemonAbsent(ctx); err != nil {
		t.Fatalf("native absence prerequisite: %v", err)
	}
	root := filepath.Join(t.TempDir(), "state")
	keys, err := ipsec.NewPSKStore(root)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	a := domain.Link{ID: "lnk_11223344556677889900aabbccddeeff", Backend: domain.BackendIPsec, Encapsulation: domain.EncapESP,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.10"), Peer: netip.MustParseAddr("192.0.2.11")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.99.0.0/31"), Peer: netip.MustParsePrefix("10.99.0.1/31")}}
	b := a
	b.ID = "lnk_223344556677889900aabbccddeeff11"
	b.Encapsulation = domain.EncapNATT
	b.Addresses = domain.LinkAddresses{Local: netip.MustParsePrefix("10.99.0.2/31"), Peer: netip.MustParsePrefix("10.99.0.3/31")}
	if err = keys.PutNew(a.ID, bytes.Repeat([]byte{0x41}, 32)); err != nil {
		t.Fatal(err)
	}
	if err = store.Update(ctx, func(s *state.Snapshot) error {
		for _, link := range []domain.Link{a, b} {
			p, err := ipsec.NewProfile(link)
			if err != nil {
				return err
			}
			s.Upsert(state.LinkRecord{Desired: link, OwnedResources: p.ResourceClaims()})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	opts, err := assembleRuntimeBackendOptionsMode(root, true, domain.BackendIPsec)
	if err != nil {
		t.Fatal(err)
	}
	for i, link := range []domain.Link{b, a} {
		id := string(link.ID)
		var out, diag bytes.Buffer
		code := runWithRuntime([]string{"link", "remove", id, "--confirm", id, "--json"}, &out, &diag, opts)
		var result lifecycleResultResponse
		if code != 0 || json.Unmarshal(out.Bytes(), &result) != nil || !result.Removed {
			t.Fatalf("%s removal: exit=%d, %s %s", link.Encapsulation, code, out.String(), diag.String())
		}
		snap, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := snap.Find(link.ID); ok {
			t.Fatal("removed Link still committed")
		}
		if _, ok := snap.FindIPsecRemoveOperation(link.ID); ok {
			t.Fatal("journal not consumed")
		}
		receipt, ok := snap.FindIPsecRemovalReceipt(link.ID)
		if !ok || receipt.VerifiedAbsent != (i == 0) {
			t.Fatal("invalid removal receipt")
		}
		if i == 0 {
			if _, ok := snap.Find(a.ID); !ok {
				t.Fatal("unrelated Link removed")
			}
			if _, err = keys.Digest(a.ID); err != nil {
				t.Fatal("unrelated key removed")
			}
		}
		out.Reset()
		diag.Reset()
		if code = runWithRuntime([]string{"link", "retire-ipsec", id, "--confirm", id, "--json"}, &out, &diag, opts); code != 0 {
			t.Fatalf("retire: %d %s %s", code, out.String(), diag.String())
		}
		if err = keys.VerifyAbsent(link.ID); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		diag.Reset()
		code = runWithRuntime([]string{"link", "remove", id, "--confirm", id, "--json"}, &out, &diag, opts)
		var failure lifecycleFailureResponse
		if code == 0 || json.Unmarshal(out.Bytes(), &failure) != nil || failure.Error == nil || failure.Error.ReasonCode != "saved_link_not_committed" {
			t.Fatalf("repeat: %d %s", code, out.String())
		}
	}
	if err = ipsec.NewNativeRuntimeAdmission().VerifyDaemonAbsent(ctx); err != nil {
		t.Fatalf("native final absence: %v", err)
	}
}
