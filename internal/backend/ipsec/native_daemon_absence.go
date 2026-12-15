package ipsec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"golang.org/x/sys/unix"
)

// VerifyDaemonAbsent is a separate, read-only negative observation. It is
// NOT admission to use VICI, start a daemon, adopt an existing service, or
// delete a kernel object. It is used only for journalled no-effect Remove
// after the selected Link's complete XFRM inventory has also been checked.
func (a NativeRuntimeAdmission) VerifyDaemonAbsent(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || a.Runner == nil {
		return errors.New("IPsec daemon absence observation unavailable")
	}
	// The system manager and /proc observations must describe the same
	// network namespace in which the scoped XFRM resources are inspected.
	self, err := os.Readlink("/proc/self/ns/net")
	init, initErr := os.Readlink("/proc/1/ns/net")
	if err != nil || initErr != nil || self == "" || self != init {
		return errors.New("IPsec daemon absence requires its local manager namespace")
	}
	if err := a.attestSystemdManagerIdentity(ctx); err != nil {
		return err
	}
	read := func() error {
		out, err := a.Runner.RunBounded(ctx, CaptureLimits{Stdout: 8192, Stderr: 1024},
			nativeSystemctlBinary, "--system", "--no-pager", "show", nativeServiceName,
			"--property=Id,LoadState,ActiveState,SubState,MainPID,ControlPID,Job,ControlGroup,FragmentPath")
		defer clear(out.Stdout)
		defer clear(out.Stderr)
		if err != nil || ctx.Err() != nil || len(out.Stderr) != 0 || !nativeDaemonUnitAbsent(out.Stdout) {
			return errors.New("private IPsec unit is active, transitioning, or unverified")
		}
		return nil
	}
	if err := read(); err != nil {
		return err
	}
	if !nativeRuntimeSocketPathAbsent() {
		return errors.New("private VICI socket absence is unverified")
	}
	if err := verifyNoForeignStrongSwanProcess(0); err != nil {
		return err
	}
	// A renamed or otherwise unclassified IKE owner is not evidence that
	// the former native daemon is gone. This read-only check never binds
	// ports or interferes with another service.
	if err := nativeIKEPortsVacant(); err != nil {
		return err
	}
	if err := read(); err != nil {
		return err
	}
	if !nativeRuntimeSocketPathAbsent() {
		return errors.New("private VICI socket reappeared during observation")
	}
	return ctx.Err()
}

// An actual stopped/failed unit may be loaded from a file, while an
// uninstalled unit is reported as an inactive not-found placeholder.
// Neither a failed command nor a missing field is a vacancy witness.
func nativeDaemonUnitAbsent(raw []byte) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || len(raw) > 8192 {
		return false
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.ContainsAny(value, "\r\x00") {
			return false
		}
		if _, exists := values[key]; exists {
			return false
		}
		values[key] = value
	}
	for _, key := range []string{"Id", "LoadState", "ActiveState", "SubState", "MainPID", "ControlPID", "Job", "ControlGroup", "FragmentPath"} {
		if _, ok := values[key]; !ok {
			return false
		}
	}
	if values["Id"] != nativeServiceName || values["MainPID"] != "0" ||
		values["ControlPID"] != "0" || values["Job"] != "" || values["ControlGroup"] != "" {
		return false
	}
	dead := values["ActiveState"] == "inactive" && values["SubState"] == "dead"
	if values["LoadState"] == "not-found" {
		return dead && values["FragmentPath"] == ""
	}
	// Do not use an inactive foreign definition as evidence of ownership.
	// No definition is executed or modified, even on this exact path.
	return values["LoadState"] == "loaded" && values["FragmentPath"] == NativeExclusiveServiceUnitPath &&
		(dead || values["ActiveState"] == "failed" && values["SubState"] == "failed")
}

// Walk the fixed runtime path without following symlinks. A missing entry
// under a verified root-controlled directory proves absence; an unsafe
// ancestor, dangling symlink or inaccessible socket does not.
func nativeRuntimeSocketPathAbsent() bool {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	for _, part := range []string{"run", "simple-tun-link", "ipsec"} {
		if !trustedNativeDirectory(fd, 0, false) {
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
	if !trustedNativeDirectory(fd, 0, false) {
		return false
	}
	var st unix.Stat_t
	return errors.Is(unix.Fstatat(fd, "charon.vici", &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
}

// A backend may have a live admission implementation without an absence
// witness (for example an injected test/runtime). Failed admission alone
// never becomes vacancy. Only the exact Link's canonical Remove may use it.
func (b *OperationalBackend) inspectVacantDaemon(ctx context.Context, p Profile) error {
	witness, ok := b.Admission.(interface{ VerifyDaemonAbsent(context.Context) error })
	if !ok || !core.IsRemovalObservation(ctx, p.Link.ID) {
		return fmt.Errorf("private IPsec daemon absence observation unavailable")
	}
	if err := witness.VerifyDaemonAbsent(ctx); err != nil {
		return err
	}
	if err := b.XFRM.RequireVacant(ctx, p); err != nil {
		return fmt.Errorf("IPsec kernel resources remain or vacancy is unverified")
	}
	// Recheck the daemon after the independent kernel inventory. This is
	// read-only and cannot be substituted for an active VICI admission.
	return witness.VerifyDaemonAbsent(ctx)
}
