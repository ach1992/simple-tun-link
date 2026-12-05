//go:build linux

package linux

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func TUNFDInfoMatches(raw []byte, name string) bool {
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key != "iff" {
			continue
		}
		if strings.TrimSpace(value) != name {
			return false
		}
		count++
	}
	return count == 1
}

// The alias and interface name are labels. Require the original pinned
// helper to hold a /dev/net/tun descriptor for this nonpersistent TUN.
func ProcessOwnsExclusiveTUN(pid int, name string, index int) (bool, error) {
	owned, _, err := ObserveProcessExclusiveTUN(pid, name, index)
	return owned, err
}

// ObserveProcessExclusiveTUN reports the same ownership proof and error
// classification, plus a fixed, nonsecret predicate name for diagnostics.
// An absent or incomplete observation is never positive ownership.
func ObserveProcessExclusiveTUN(pid int, name string, index int) (bool, string, error) {
	var device unix.Stat_t
	if unix.Stat("/dev/net/tun", &device) != nil || device.Mode&unix.S_IFMT != unix.S_IFCHR {
		return false, "device_identity_unavailable", errors.New("TUN device identity unavailable")
	}
	base := filepath.Join("/proc", strconv.Itoa(pid))
	entries, err := os.ReadDir(base + "/fd")
	if err != nil {
		return false, "descriptor_inventory_unavailable", err
	}
	found := 0
	for _, entry := range entries {
		var fd unix.Stat_t
		err := unix.Stat(filepath.Join(base, "fd", entry.Name()), &fd)
		if errors.Is(err, unix.ENOENT) {
			continue // unrelated descriptor closed during observation
		}
		if err != nil {
			return false, "descriptor_stat_failed", err
		}
		if fd.Mode&unix.S_IFMT != unix.S_IFCHR || fd.Rdev != device.Rdev {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(base, "fdinfo", entry.Name()))
		if err != nil {
			return false, "descriptor_info_unavailable", err
		}
		if TUNFDInfoMatches(raw, name) {
			found++
		}
	}
	flagsRaw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "tun_flags"))
	if err != nil {
		return false, "tun_flags_unavailable", nil // not a Linux TUN/TAP object
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(string(flagsRaw)), 0, 32)
	if err != nil {
		return false, "tun_flags_invalid", nil
	}
	if flags&unix.IFF_TUN == 0 || flags&unix.IFF_TAP != 0 || flags&(unix.IFF_PERSIST|unix.IFF_MULTI_QUEUE) != 0 {
		return false, "tun_flags_incompatible", nil
	}
	if reason, err := verifyTUNInterfaceGeneration(name, index); err != nil {
		return false, reason, err
	}
	if found == 0 {
		return false, "matching_descriptor_absent", nil
	}
	return true, "", nil
}

func verifyTUNInterfaceGeneration(name string, index int) (string, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return "interface_lookup_unavailable", errors.New("TUN interface generation unverified during observation")
	}
	if iface.Index != index {
		return "interface_generation_changed", errors.New("TUN generation changed during observation")
	}
	return "", nil
}
