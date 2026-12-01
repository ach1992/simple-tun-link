package systemdunit

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestExactExecutableAcrossAtomicUpdate(t *testing.T) {
	const path = "/usr/local/bin/stl"
	installed := unix.Stat_t{Mode: unix.S_IFREG | 0755, Uid: 0, Dev: 1, Ino: 2, Nlink: 1}
	old := installed
	old.Ino, old.Nlink = 1, 0
	if !MatchesRunningExecutable(path, path, installed, installed) ||
		!MatchesRunningExecutable(path, path+" (deleted)", old, installed) {
		t.Fatal("canonical current or atomically replaced running binary rejected")
	}
	for _, name := range []string{path, "/tmp/stl (deleted)", path + "-other (deleted)"} {
		if MatchesRunningExecutable(path, name, old, installed) {
			t.Fatalf("unrelated inode or path %q accepted", name)
		}
	}
	old.Nlink = 1
	if MatchesRunningExecutable(path, path+" (deleted)", old, installed) {
		t.Fatal("linked replacement masqueraded as unlinked original")
	}
	old.Nlink, old.Uid = 0, 1000
	if MatchesRunningExecutable(path, path+" (deleted)", old, installed) {
		t.Fatal("untrusted original executable accepted")
	}
}
