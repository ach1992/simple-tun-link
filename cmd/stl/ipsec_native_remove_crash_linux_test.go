package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Only the native disposable VM driver may crash the test process after the
// canonical journal has durably observed device absence. No State is forged.
type ipsecNativeRemoveCrashStore struct {
	state.Store
	id domain.LinkID
}

func (s ipsecNativeRemoveCrashStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	if err := s.Store.Update(ctx, mutate); err != nil {
		return err
	}
	snapshot, err := s.Store.Load(ctx)
	if err != nil {
		return err
	}
	if op, found := snapshot.FindIPsecRemoveOperation(s.id); found && op.Phase == state.IPsecRemoveDeviceAbsent {
		crashExactProcess()
	}
	return nil
}

func TestIPsecNativeInterruptedRemoveE2E(t *testing.T) {
	if os.Getenv("STL_IPSEC_NATIVE_FAULT_LAB") != "approved" || os.Getenv("STL_E2E_DISPOSABLE_HOST") != "approved" {
		t.Skip("requires explicitly approved native fault VM")
	}
	if os.Geteuid() != 0 || exec.Command("systemd-detect-virt", "--vm", "--quiet").Run() != nil {
		t.Fatal("requires independent root-owned disposable VM")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	initNS, initErr := os.Readlink("/proc/1/ns/net")
	if err != nil || initErr != nil || self != initNS {
		t.Fatal("requires local system manager namespace")
	}
	id := domain.LinkID(os.Getenv("STL_IPSEC_NATIVE_CRASH_ID"))
	if id != "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && id != "lnk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatal("requires an exact native IPsec fixture Link")
	}
	const root = "/var/lib/simple-tun-link"
	ctx := context.Background()
	store := state.NewFileStore(root)
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec, found := snapshot.Find(id)
	if !found || rec.Desired.Backend != domain.BackendIPsec || rec.Desired.Underlay.Local.String() != "192.0.2.1" ||
		rec.Desired.Underlay.Peer.String() != "192.0.2.2" {
		t.Fatal("requires original isolated committed fixture")
	}
	if _, found := snapshot.FindIPsecRemoveOperation(id); found {
		t.Fatal("unexpected existing Remove journal")
	}
	opts, err := assembleRuntimeBackendOptionsMode(root, true, domain.BackendIPsec)
	if err != nil {
		t.Fatal(err)
	}
	opts.stateStore = ipsecNativeRemoveCrashStore{Store: store, id: id}
	var out, diag bytes.Buffer
	code := runWithRuntime([]string{"link", "remove", string(id), "--confirm", string(id), "--json"}, &out, &diag, opts)
	t.Fatalf("expected process death at durable device-absent boundary, exit=%d: %s %s", code, out.String(), diag.String())
}
