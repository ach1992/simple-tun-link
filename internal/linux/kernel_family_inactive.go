package linux

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// KernelResourceFamilyInactive is a positive, read-only witness that a kernel
// resource family cannot currently contain objects. Missing modinfo output,
// a failed inventory, and an absent module artifact alone are NOT evidence.
// L2TP and FOU use their core modules, not a particular device/helper module.
// The running kernel's configuration must exclude built-in support, and both
// live module inventories must prove that the corresponding module is absent.
// No module is loaded/unloaded and no package is required for this check.
func (ExecRunner) KernelResourceFamilyInactive(ctx context.Context, module string) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	var configKey string
	switch module {
	case "l2tp_core":
		configKey = "CONFIG_L2TP"
	case "fou":
		configKey = "CONFIG_NET_FOU"
	case "ip_gre":
		configKey = "CONFIG_NET_IPGRE"
	case "ipip":
		configKey = "CONFIG_NET_IPIP"
	case "wireguard":
		configKey = "CONFIG_WIREGUARD"
	default:
		return false
	}
	config, err := readRunningKernelConfig()
	if err != nil || !nonBuiltinKernelFeature(config, configKey) {
		return false
	}
	return liveModuleAbsent(module) && ctx.Err() == nil
}

// Prefer the configuration exported by the running kernel itself. On kernels
// without IKCONFIG_PROC, use only a root-controlled, exact uname-release
// configuration installed by the OS; never another installed kernel's file.
func readRunningKernelConfig() ([]byte, error) {
	if filesystemIs("/proc/config.gz", unix.PROC_SUPER_MAGIC) {
		file, err := os.Open("/proc/config.gz")
		if err != nil {
			return nil, err
		}
		defer file.Close()
		z, err := gzip.NewReader(file)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		return io.ReadAll(z)
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return nil, err
	}
	release := unix.ByteSliceToString(uts.Release[:])
	if release == "" || filepath.Base(release) != release || strings.ContainsAny(release, "/\\\r\n\x00") {
		return nil, os.ErrInvalid
	}
	path := filepath.Join("/boot", "config-"+release)
	if !trustedRootControlledPath(path, false) {
		return nil, os.ErrInvalid
	}
	return os.ReadFile(path)
}

func filesystemIs(path string, magic int64) bool {
	var st unix.Statfs_t
	return unix.Statfs(path, &st) == nil && int64(st.Type) == magic
}

// Require one unambiguous exact config declaration. Unknown, contradictory,
// or built-in features must be inspected through their ordinary inventory.
func nonBuiltinKernelFeature(config []byte, key string) bool {
	count := 0
	inactive := false
	for _, line := range bytes.Split(config, []byte("\n")) {
		row := strings.TrimSpace(string(line))
		if strings.HasPrefix(row, key+"=") || row == "# "+key+" is not set" {
			count++
			inactive = row == key+"=m" || row == "# "+key+" is not set"
		}
	}
	return count == 1 && inactive
}

func liveModuleAbsent(module string) bool {
	if !filesystemIs("/proc/modules", unix.PROC_SUPER_MAGIC) ||
		!filesystemIs("/sys/module", unix.SYSFS_MAGIC) {
		return false
	}
	raw, err := os.ReadFile("/proc/modules")
	if err != nil || !moduleAbsentFromProc(raw, module) {
		return false
	}
	root, err := os.Stat("/sys/module")
	if err != nil || !root.IsDir() {
		return false
	}
	_, err = os.Stat(filepath.Join("/sys/module", module))
	return os.IsNotExist(err)
}

func moduleAbsentFromProc(raw []byte, module string) bool {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		fields := strings.Fields(string(line))
		if len(fields) == 0 {
			continue
		}
		// /proc/modules: name, size, refcount, dependencies, state,
		// address (and optional taint flags). Malformed output is unknown.
		if len(fields) < 6 || fields[0] == module {
			return false
		}
	}
	return true
}

// The observation must come from the same local execution capability as the
// inventory. An arbitrary injected/remote Runner cannot inherit local proof.
func LocalKernelFamilyInactive(ctx context.Context, runner Runner, module string) bool {
	observer, ok := runner.(interface {
		KernelResourceFamilyInactive(context.Context, string) bool
	})
	return ok && ctx != nil && ctx.Err() == nil && observer.KernelResourceFamilyInactive(ctx, module)
}

// Recheck family vacancy around the unfiltered local interface inventory.
func InactiveKernelFamilyInterfaceVacant(ctx context.Context, runner Runner, ipBinary, name string, owner domain.LinkID, module string) bool {
	return LocalKernelFamilyInactive(ctx, runner, module) &&
		VerifyLocalInterfaceVacancy(ctx, runner, ipBinary, name, owner, 0) == nil &&
		LocalKernelFamilyInactive(ctx, runner, module)
}
