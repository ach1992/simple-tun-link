//go:build linux

package spoofhost

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHelperExecutableGeneration(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got := helperExecutableGeneration(exe, os.Getpid()); got != "current" {
		t.Fatal(got)
	}
	other := filepath.Join(t.TempDir(), "stl")
	if err := os.WriteFile(other, []byte("different inode"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := helperExecutableGeneration(other, os.Getpid()); got != "stale" {
		t.Fatal(got)
	}
	if got := helperExecutableGeneration(other+".absent", os.Getpid()); got != "unknown" {
		t.Fatal(got)
	}
	if err := os.Symlink(exe, other+".link"); err != nil {
		t.Fatal(err)
	}
	if got := helperExecutableGeneration(other+".link", os.Getpid()); got != "unknown" {
		t.Fatal(got)
	}
}
