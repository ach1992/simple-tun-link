package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type setupBackend struct{ *lifecycleFakeBackend }

func (*setupBackend) Kind() domain.Backend { return domain.BackendSpoof }

func TestSpoofSetupReviewLifecycle(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "state")
	b := &setupBackend{newLifecycleFake()}
	opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}}
	src, path := filepath.Join(dir, "secret-source"), filepath.Join(dir, "secret-code")
	if err := os.WriteFile(src, []byte("192.0.2.53\n"), 0600); err != nil {
		t.Fatal(err)
	}

	run := func(ok bool, args ...string) setupReport {
		t.Helper()
		var out, diag bytes.Buffer
		if args[0] != "review-spoof" {
			args = append(args, "--bind-ipv4", "127.0.0.1")
		}
		rc := runWithRuntimeInput(append([]string{"link"}, args...), strings.NewReader(""), &out, &diag, opts)
		var r setupReport
		if (rc == 0) != ok || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &r) != nil || strings.Contains(out.String(), dir) || strings.Contains(out.String(), "VERY_SECRET") || strings.Contains(out.String(), "192.0.2.53") || r.PeerVerified {
			t.Fatalf("command %s rc=%d out=%s err=%s", args[0], rc, out.String(), diag.String())
		}
		return r
	}
	candidate := run(true, "review-spoof", "--allocate-id", "--json")
	id := candidate.ID
	if candidate.Phase != "candidate" || id.Validate() != nil {
		t.Fatal(candidate)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("allocation changed State")
	}
	create := []string{"create-spoof", "--json", "--creator", "198.51.100.8:48001", "--recipient", "203.0.113.6:48002", "--creator-private", "10.245.80.1", "--recipient-private", "10.245.80.2", "--sources", src, "--link-id", string(id), "--output", path}
	create[len(create)-3] = ""
	run(false, create...)
	create[len(create)-3] = string(id)
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	run(false, create...)
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
		t.Fatal("overwrote private file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	b.failApply = true
	if r := run(false, create...); r.Phase != "published" || !r.Retain || r.Evidence == nil {
		t.Fatalf("partial %+v", r)
	}
	review := []string{"review-spoof", "--setup", path, "--json"}
	if r := run(true, review...); r.ID != id || r.Phase != "preview" || r.Proof != "none" {
		t.Fatal(r)
	}
	review = append(review, "--role", "creator")
	for range 2 {
		if r := run(true, review...); r.Phase != "pending" || r.Proof != "original_digest" {
			t.Fatal(r)
		}
	}
	create[len(create)-1] = path + ".new"
	run(false, create...)
	if _, err := os.Stat(path + ".new"); !os.IsNotExist(err) {
		t.Fatal("duplicate publication")
	}
	run(false, append(review, "--recipient", "203.0.113.7:48002")...)
	run(false, append(review, "--role", "recipient")...)
	b.failApply = false
	run(true, "resume-spoof", "--setup", path, "--sources", src, "--json")
	r := run(true, review...)
	if r.Phase != "committed" || r.Revision == "" || r.Incarnation == "" || r.Proof != "original_digest" {
		t.Fatal(r)
	}
	run(true, append(review, "--revision", r.Revision, "--incarnation", r.Incarnation, "--phase", "committed")...)
	run(false, append(review, "--revision", "r1:"+strings.Repeat("a", 32))...)
	run(false, append(review, "--phase", "pending")...)
	filename, _ := spoofhost.MaterialFile(root, id)
	if err := os.WriteFile(filename, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if run(false, review...).Phase != "reconciliation_required" {
		t.Fatal("damaged identity accepted")
	}
	if err := state.NewFileStore(root).Update(context.Background(), func(s *state.Snapshot) error {
		rec, _ := s.Find(id)
		s.Delete(id)
		s.SpoofRemovalReceipts = append(s.SpoofRemovalReceipts, state.SpoofRemovalReceipt{Link: rec.Desired, Retired: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if run(false, review...).Phase != "retired" {
		t.Fatal("retired identity accepted")
	}
	opts.stateRoot = filepath.Join(dir, "recipient")
	run(true, "import-spoof", "--setup", path, "--sources", src, "--json")
	if run(true, append(review, "--role", "recipient")...).Proof != "recipient_equivalent" {
		t.Fatal("recipient claimed sender proof")
	}
	recipientFile, _ := spoofhost.MaterialFile(opts.stateRoot, id)
	if err := os.Remove(recipientFile); err != nil {
		t.Fatal(err)
	}
	if err := state.NewFileStore(opts.stateRoot).Update(context.Background(), func(s *state.Snapshot) error { s.Delete(id); return nil }); err != nil {
		t.Fatal(err)
	}
	run(false, "import-spoof", "--setup", path, "--sources", src, "--json")
	if _, err := os.Stat(recipientFile); !os.IsNotExist(err) {
		t.Fatal("orphaned recipient silently rekeyed")
	}
	if err := os.Symlink(path, path+".sym"); err != nil {
		t.Fatal(err)
	}
	run(false, "review-spoof", "--setup", path+".sym", "--json")
	for _, arg := range []string{"--json", "--json=T", "-json=True", "--json=1"} {
		run(false, "import-spoof", "--sources", src+".missing", arg)
	}
	run(false, "import-spoof", "--json", "--json=false", "--sources", src, "--setup", path)
}

func TestProtectedPublicationBoundaries(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "offer")
	if err := writeProtectedOffer(path, "private", func() error { return context.Canceled }); err == nil {
		t.Fatal("interrupted staging reported success")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("incomplete file remains")
	}
	if err := writeProtectedOffer(path, "private", func() error { return os.WriteFile(path, []byte("foreign"), 0600) }); err == nil {
		t.Fatal("racing file overwritten")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "foreign" {
		t.Fatal("foreign data lost")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("staging copy remains")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := writeProtectedOffer(path, "private", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("extra copy of private offer")
	}
}
