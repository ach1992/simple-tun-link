package linux

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// WireGuardUserspaceEndpointsAbsent checks the distribution WireGuard
// tools' standard userspace UAPI directories. A missing kernel module alone
// cannot establish public-key vacancy: wireguard-go and other userspace
// implementations can retain a UAPI socket without a kernel WG interface.
// A socket entry (including a stale one) or an unverified directory requires
// the ordinary inventory. This does not claim global absence of arbitrary
// nonstandard applications/protocols in other namespaces.
func (ExecRunner) WireGuardUserspaceEndpointsAbsent(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	varFD, err := unix.Open("/var", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	trusted := trustedWGUAPIDirectory(varFD)
	_ = unix.Close(varFD)
	if !trusted {
		return false
	}
	// /var/run is normally a root-owned compatibility symlink to /run.
	// Resolve only that known alias, not arbitrary credential/socket paths.
	alias, err := os.Lstat("/var/run")
	switch {
	case errors.Is(err, os.ErrNotExist):
		return wgUAPIDirectoryVacant("/run") && ctx.Err() == nil
	case err != nil:
		return false
	case alias.Mode()&os.ModeSymlink != 0:
		var st unix.Stat_t
		target, err := os.Readlink("/var/run")
		if err != nil || unix.Lstat("/var/run", &st) != nil || st.Uid != 0 || (target != "/run" && target != "../run") {
			return false
		}
		return wgUAPIDirectoryVacant("/run") && ctx.Err() == nil
	default:
		return wgUAPIDirectoryVacant("/run") && wgUAPIDirectoryVacant("/var/run") && ctx.Err() == nil
	}
}

func wgUAPIDirectoryVacant(base string) bool {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	for _, part := range append(strings.Split(strings.TrimPrefix(base, "/"), "/"), "wireguard") {
		if !trustedWGUAPIDirectory(fd) {
			return false
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			return true
		}
		if err != nil {
			return false
		}
		_ = unix.Close(fd)
		fd = next
	}
	if !trustedWGUAPIDirectory(fd) {
		return false
	}
	file := os.NewFile(uintptr(fd), "wg-uapi-dir")
	fd = -1
	defer file.Close()
	for {
		names, err := file.Readdirnames(128)
		for _, name := range names {
			if strings.HasSuffix(name, ".sock") {
				return false
			}
		}
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil || len(names) == 0 {
			return false
		}
	}
}

func trustedWGUAPIDirectory(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Uid == 0 && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0022 == 0
}

// LocalWireGuardImplementationsInactive requires positive kernel AND
// userspace evidence from the same local execution capability. An injected
// runner cannot inherit the inspecting process's host evidence.
func LocalWireGuardImplementationsInactive(ctx context.Context, runner Runner) bool {
	observer, ok := runner.(interface{ WireGuardUserspaceEndpointsAbsent(context.Context) bool })
	return ok && LocalKernelFamilyInactive(ctx, runner, "wireguard") && observer.WireGuardUserspaceEndpointsAbsent(ctx) && LocalKernelFamilyInactive(ctx, runner, "wireguard")
}
