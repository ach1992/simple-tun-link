package ipsec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestNativeExecutableTrustRejectsNonRootOwnedMode0755(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unprivileged unit test; positive root-owned admission exercised in isolated PID1 systemd E2E")
	}
	dir := t.TempDir()
	executable := filepath.Join(dir, "charon-systemd")
	if err := os.WriteFile(executable, []byte("fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(executable, 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(executable)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatal("test precondition: 0755 mode missing")
	}
	if rootControlledExecutableMetadata(info, false) {
		t.Fatal("non-root-owned executable accepted")
	}
	if err := verifyTrustedNativeExecutable(executable, executable); err == nil {
		t.Fatal("non-root process file admitted as privileged strongSwan executable")
	}
}

func TestNativeExecutableTrustRejectsWritableParentsAndInvalidTypes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rootControlledExecutableMetadata(info, true) {
		t.Fatal("world-writable executable ancestor trusted")
	}
	f := filepath.Join(dir, "program")
	if err := os.WriteFile(f, []byte("test"), 0755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(f)
	if err != nil {
		t.Fatal(err)
	}
	if rootControlledExecutableMetadata(fi, true) {
		t.Fatal("regular file trusted as directory")
	}
	err = verifyTrustedNativeExecutable(f, f)
	if err == nil || (!strings.Contains(err.Error(), "ancestry") && !strings.Contains(err.Error(), "origin")) {
		t.Fatalf("unsafe ancestry accepted: %v", err)
	}
}

type executableObservation struct {
	os.FileInfo
	meta syscall.Stat_t
}

func (f executableObservation) Sys() any { return &f.meta }

// Synthetic root metadata tests are deliberately unprivileged: no daemon,
// package, executable or systemd unit on the host is changed.
func TestStaleNativeExecutableRequiresExactDeletedOriginal(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Stat(filepath.Dir(f))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0777); err != nil {
		t.Fatal(err)
	}
	writable, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, target string
		info         os.FileInfo
		uid          uint32
		links        uint64
		want         bool
	}{
		{"exact deleted original", nativeStrongSwanExecutable + " (deleted)", info, 0, 0, true},
		{"still linked", nativeStrongSwanExecutable + " (deleted)", info, 0, 1, false},
		{"different executable", "/foreign/charon-systemd (deleted)", info, 0, 0, false},
		{"not deleted", nativeStrongSwanExecutable, info, 0, 0, false},
		{"non-root original", nativeStrongSwanExecutable + " (deleted)", info, 1000, 0, false},
		{"writable original", nativeStrongSwanExecutable + " (deleted)", writable, 0, 0, false},
		{"not regular executable", nativeStrongSwanExecutable + " (deleted)", dir, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := executableObservation{FileInfo: tc.info, meta: syscall.Stat_t{Uid: tc.uid}}
			// Link counts are represented differently by Linux architectures.
			if tc.links != 0 {
				observation.meta.Nlink = 1
			}
			if got := staleNativeExecutable(observation, tc.target, nativeStrongSwanExecutable); got != tc.want {
				t.Fatalf("stale=%v, want %v", got, tc.want)
			}
		})
	}
}

// Called only by the existing approved disconnected native systemd fixture.
// A benign disposable child proves the actual procfs deleted-inode boundary,
// not a mocked os.SameFile or a real strongSwan package replacement.
func verifyNativeExecutableReplacementFixture(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("/usr/local/bin", ".stl-native-executable-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	raw, err := os.ReadFile("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fixture-program")
	if err := os.WriteFile(path, raw, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(path, "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	process := fmt.Sprintf("/proc/%d/exe", child.Process.Pid)
	if err := verifyTrustedNativeExecutable(process, path); err != nil {
		t.Fatalf("original root-controlled process not verified: %v", err)
	}
	other := filepath.Join(dir, "replacement")
	if err := os.WriteFile(other, raw, 0700); err != nil {
		t.Fatal(err)
	}
	if err := verifyTrustedNativeExecutable(process, other); err == nil || errors.Is(err, ErrNativeExecutableStale) {
		t.Fatal("different linked executable incorrectly classified")
	}
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	if err := verifyTrustedNativeExecutable(process, path); !errors.Is(err, ErrNativeExecutableStale) {
		t.Fatalf("actual deleted original executable was not specifically classified: %v", err)
	}
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	if err := verifyTrustedNativeExecutable(process, path); err == nil || errors.Is(err, ErrNativeExecutableStale) {
		t.Fatal("unsafe replacement received stale-executable classification")
	}
	t.Log("NATIVE_STALE_EXECUTABLE_IDENTITY_CLASSIFICATION=PASS")
}
