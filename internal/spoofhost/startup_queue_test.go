//go:build linux

package spoofhost

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestSpoofQueueStartupUsesCommittedLocalPolicyOnly(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	link := ingressFixture(t, "udp")
	_, pub, err := carrier.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	link.Spoof.Role = "creator"
	link.Spoof.SourceFile = "/synthetic/sources.txt"
	link.Spoof.LocalPublicKey = base64.RawURLEncoding.EncodeToString(pub[:])
	link.Spoof.MaterialSHA256 = strings.Repeat("a", 64)
	link.Spoof.PrivateMTU = domain.MTUPolicy{Mode: domain.MTUAuto}
	if err := StageConfig(root, link); err != nil {
		t.Fatal(err)
	}
	conf, err := ReadConfig(root, link.ID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := ConfigPath(root, link.ID)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	read := func(want domain.TXQueuePolicy) {
		t.Helper()
		got, err := loadStartupQueue(ctx, store, conf)
		if err != nil || got.TXQueue != want || !got.SameExceptTXQueue(conf.Link) {
			t.Fatalf("startup policy or original configuration changed: %+v %v", got.TXQueue, err)
		}
	}
	read(domain.TXQueuePolicy{})
	set := func(policy domain.TXQueuePolicy) {
		t.Helper()
		saved := link
		saved.TXQueue = policy
		if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(state.LinkRecord{Desired: saved}); return nil }); err != nil {
			t.Fatal(err)
		}
		if err := StageConfig(root, saved); err != nil {
			t.Fatal(err)
		}
	}
	managedZero := domain.TXQueuePolicy{Managed: true}
	set(managedZero)
	read(managedZero)
	// Manager-driven recreation waits for the same local publication lock.
	locks := state.NewLockManager(root)
	release, err := locks.Acquire(ctx, []domain.ResourceClaim{state.SpoofQueueStartupClaim(link.ID)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if release != nil {
			_ = release()
		}
	}()
	wait, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if premature, err := state.NewLockManager(root).Acquire(wait, []domain.ResourceClaim{state.SpoofQueueStartupClaim(link.ID)}); err == nil {
		_ = premature()
		t.Fatal("helper startup bypassed pending queue publication")
	}
	requested := domain.TXQueuePolicy{Managed: true, Packets: 321}
	set(requested)
	if err := release(); err != nil {
		t.Fatal(err)
	}
	release = nil
	startup, err := state.NewLockManager(root).Acquire(ctx, []domain.ResourceClaim{state.SpoofQueueStartupClaim(link.ID)})
	if err != nil {
		t.Fatal(err)
	}
	read(requested)
	if err := startup(); err != nil {
		t.Fatal(err)
	}
	set(domain.TXQueuePolicy{})
	read(domain.TXQueuePolicy{})
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != string(original) {
		t.Fatal("queue editing rewrote protected original config")
	}
	// An unrelated topology cannot be used as authority for a managed queue.
	changed := link
	changed.Spoof.PeerPort++
	changed.TXQueue = requested
	if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(state.LinkRecord{Desired: changed}); return nil }); err != nil {
		t.Fatal(err)
	}
	if got, err := loadStartupQueue(ctx, store, conf); err == nil || got != conf.Link {
		t.Fatal("queue startup accepted different original topology")
	}
	// Loss of readable State must not create a second prerequisite for
	// original carrier availability or an inferred managed queue value.
	if err := os.WriteFile(filepath.Join(root, "state.json"), []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadStartupQueue(ctx, store, conf); err == nil || got != conf.Link || got.TXQueue.Managed {
		t.Fatal("unreadable State did not retain the verified original config without a queue write")
	}
}
