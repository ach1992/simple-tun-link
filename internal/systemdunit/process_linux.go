//go:build linux

package systemdunit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"golang.org/x/sys/unix"
)

// Runtime observation is scoped to one manager invocation and its live
// process. The pin stays open across the selected Stop dispatch. The kernel
// releases a nonpersistent TUN when its last queue descriptor closes.
type ProcessPin struct{ fd int }

func (p *ProcessPin) Close() {
	if p != nil && p.fd >= 0 {
		_ = unix.Close(p.fd)
		p.fd = -1
	}
}

func (p *ProcessPin) Exited() (bool, error) {
	if p == nil || p.fd < 0 {
		return false, errors.New("original helper process pin unavailable")
	}
	return pollProcessExited(p.fd, unix.Poll)
}

// A signal can interrupt ppoll even with a zero timeout and a live pidfd.
// Repeat only that interrupted read-only syscall, not a failed identity
// check or a lifecycle operation. Each call starts with fresh revents.
func pollProcessExited(fd int, poll func([]unix.PollFd, int) (int, error)) (bool, error) {
	for {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			reason := "poll_failed"
			var errno unix.Errno
			if errors.As(err, &errno) {
				reason = "errno_" + strconv.FormatUint(uint64(errno), 10)
			}
			return false, stlerr.WithInitiatingFailure(fmt.Errorf("helper process lifetime unverified: %w", err), "helper_pidfd_poll", reason)
		}
		if n > 1 || fds[0].Revents & ^int16(unix.POLLIN|unix.POLLHUP) != 0 {
			return false, stlerr.WithInitiatingFailure(errors.New("helper process lifetime unverified"), "helper_pidfd_poll", "unexpected_poll_result")
		}
		return n == 1 && fds[0].Revents&int16(unix.POLLIN|unix.POLLHUP) != 0, nil
	}
}

func (p *ProcessPin) Alive() bool {
	exited, err := p.Exited()
	return err == nil && !exited
}

// The canonical installer atomically replaces stl. A still-running original
// invocation can hold the now-unlinked inode of that exact root-owned path.
// Do not strand such a Link after Update. Its unit, argv, cgroup, invocation
// and TUN ownership must still independently agree; a different live path or
// a linked foreign executable is never accepted.
func MatchesRunningExecutable(path, livePath string, live, installed unix.Stat_t) bool {
	trusted := func(s unix.Stat_t) bool {
		return s.Uid == 0 && s.Mode&unix.S_IFMT == unix.S_IFREG &&
			s.Mode&0o022 == 0 && s.Mode&0o111 != 0
	}
	if !trusted(live) || !trusted(installed) {
		return false
	}
	if livePath == path {
		return live.Dev == installed.Dev && live.Ino == installed.Ino
	}
	return livePath == path+" (deleted)" && live.Nlink == 0
}

func PinHelperProcess(pid int, executable string, args []string, cgroup string) (*ProcessPin, error) {
	if pid <= 1 || executable == "" || cgroup == "" {
		return nil, errors.New("helper process identity unavailable")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, errors.New("live helper process cannot be pinned")
	}
	pin := &ProcessPin{fd: fd}
	ok := false
	defer func() {
		if !ok {
			pin.Close()
		}
	}()
	prefix := filepath.Join("/proc", strconv.Itoa(pid))
	raw, err := os.ReadFile(prefix + "/cmdline")
	if err != nil || len(raw) == 0 || raw[len(raw)-1] != 0 ||
		!slices.Equal(strings.Split(string(raw[:len(raw)-1]), "\x00"), append([]string{executable}, args...)) {
		return nil, errors.New("live helper process command differs")
	}
	var exe, expected, proc unix.Stat_t
	exePath, pathErr := os.Readlink(prefix + "/exe")
	if pathErr != nil || unix.Stat(prefix+"/exe", &exe) != nil || unix.Stat(executable, &expected) != nil ||
		unix.Stat(prefix, &proc) != nil || proc.Uid != 0 ||
		!MatchesRunningExecutable(executable, exePath, exe, expected) {
		return nil, errors.New("original helper executable identity unverified")
	}
	netns, err := os.Readlink(prefix + "/ns/net")
	local, localErr := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || localErr != nil || netns != local {
		return nil, errors.New("helper process network namespace differs")
	}
	cgroups, err := os.ReadFile(prefix + "/cgroup")
	if err != nil {
		return nil, errors.New("helper process cgroup unavailable")
	}
	matches := 0
	for _, line := range strings.Split(strings.TrimSpace(string(cgroups)), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			return nil, errors.New("helper process cgroup report invalid")
		}
		if fields[0] == "0" && fields[1] == "" || fields[1] == "name=systemd" {
			if fields[2] != cgroup {
				return nil, errors.New("helper process cgroup differs")
			}
			matches++
		}
	}
	if matches != 1 {
		return nil, errors.New("helper process generation changed")
	}
	if exited, err := pin.Exited(); err != nil || exited {
		return nil, errors.Join(errors.New("helper process generation changed"), err)
	}
	ok = true
	return pin, nil
}
