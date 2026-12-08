package systemdunit

import (
	"errors"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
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

// Model an actually interrupted zero-timeout ppoll without relying on
// nondeterministic signal timing in CI. The successful observation must
// still come from the original fd and fresh kernel revents.
func TestProcessPinInterruptedPoll(t *testing.T) {
	for _, tc := range []struct {
		name   string
		n      int
		events int16
		err    error
		exited bool
		reason string
	}{
		{name: "still alive"},
		{name: "exited", n: 1, events: unix.POLLIN, exited: true},
		{name: "invalid fd", n: 1, events: unix.POLLNVAL, reason: "unexpected_poll_result"},
		{name: "failed", err: unix.EBADF, reason: "errno_9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			exited, err := pollProcessExited(7, func(fds []unix.PollFd, timeout int) (int, error) {
				calls++
				if len(fds) != 1 || fds[0].Fd != 7 || fds[0].Events != unix.POLLIN || fds[0].Revents != 0 || timeout != 0 {
					t.Fatal("pidfd observation changed or reused stale events")
				}
				if calls == 1 {
					fds[0].Revents = unix.POLLNVAL
					return -1, unix.EINTR
				}
				fds[0].Revents = tc.events
				return tc.n, tc.err
			})
			if calls != 2 || exited != tc.exited || (err != nil) != (tc.reason != "") {
				t.Fatalf("poll: calls=%d exited=%v err=%v", calls, exited, err)
			}
			if tc.reason != "" {
				evidence := stlerr.EvidenceOf(stlerr.WithEvidence(err, stlerr.OperationEvidence{}))
				if evidence.InitiatingStage != "helper_pidfd_poll" || evidence.InitiatingReason != tc.reason || tc.err != nil && !errors.Is(err, tc.err) {
					t.Fatalf("lost poll evidence: %+v", evidence)
				}
			}
		})
	}
}
