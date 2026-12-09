package linux

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Runs only in an explicitly disposable real-PID1 CI/test guest. No tunnel
// is started, no existing unit is adopted, and normal Go tests skip this
// fixture. The caller supplies the installed candidate executable.
func TestDisposableRestoreMissingWithManagerReloadFlag(t *testing.T) {
	if os.Getenv("STL_RESTORE_SYSTEMD_DISPOSABLE") != "approved" {
		t.Skip("requires separately approved disposable real-systemd environment")
	}
	container, _ := os.ReadFile("/run/systemd/container")
	gha := os.Getenv("GITHUB_ACTIONS") == "true" && os.Getenv("GITHUB_RUN_ID") != ""
	vm := os.Getenv("STL_RESTORE_SYSTEMD_DISPOSABLE_VM") == "approved" && exec.Command("/usr/bin/systemd-detect-virt", "--vm", "--quiet").Run() == nil
	if os.Geteuid() != 0 || (!gha && !vm && len(strings.TrimSpace(string(container))) == 0) {
		t.Fatal("requires root in the disposable test environment")
	}
	pid1, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(pid1)) != "systemd" {
		t.Fatal("requires real PID1 systemd")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	p := SystemdPersistence{Runner: ExecRunner{}}
	const ctl = "systemctl"
	const exe = "/usr/local/bin/stl"
	if err := VerifyTrustedSTLExecutable(exe); err != nil {
		t.Fatalf("candidate installation not available: %v", err)
	}
	mainPath := filepath.Join("/etc/systemd/system", restoreSystemdUnitName)
	if _, err := os.Lstat(mainPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusing existing canonical restore unit in disposable fixture")
	}
	if installed, err := p.IsRestoreInstalled(ctx); err != nil || installed {
		t.Fatalf("fixture is not initially vacant: %t %v", installed, err)
	}
	const fixture = "stl-disposable-restore-vacancy-probe.service"
	fixturePath := filepath.Join("/run/systemd/system", fixture)
	file, err := os.OpenFile(fixturePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		t.Fatalf("refusing existing unrelated fixture identity: %v", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		_, _ = p.Runner.Run(cleanup, ctl, "disable", "--runtime", fixture)
		_ = os.Remove(fixturePath)
		_, _ = p.Runner.Run(cleanup, ctl, "daemon-reload")
	})
	_, writeErr := file.WriteString("[Unit]\nDescription=Disposable unrelated restore-vacancy probe\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n[Install]\nWantedBy=multi-user.target\n")
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatal("cannot create disposable unrelated fixture")
	}
	if result, err := p.Runner.Run(ctx, ctl, "enable", "--runtime", "--no-reload", fixture); err != nil {
		t.Fatalf("cannot set real manager unit-file-change flag: %v %s", err, result.Stderr)
	}
	props, err := p.readSystemdEffectiveProperties(ctx, ctl, "LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload")
	if err != nil || props["LoadState"] != "not-found" || props["FragmentPath"] != "" || props["DropInPaths"] != "" {
		t.Fatalf("missing fixture manager identity not established: %v %v", props, err)
	}
	flag := props["NeedDaemonReload"]
	if want := os.Getenv("STL_RESTORE_EXPECT_RELOAD_FLAG"); want != "" && flag != want {
		t.Fatalf("expected real reload flag %q, got %q", want, flag)
	}
	if flag != "yes" && flag != "no" {
		t.Fatalf("unrecognized real manager flag: %q", flag)
	}
	t.Logf("REAL_SYSTEMD_MISSING_RESTORE_RELOAD_FLAG=%s", flag)
	if flag == "yes" {
		dropDir := "/run/systemd/system/" + restoreSystemdUnitName + ".d"
		if err := os.Mkdir(dropDir, 0755); err != nil {
			t.Fatalf("refusing existing drop-in fixture: %v", err)
		}
		dropFile := filepath.Join(dropDir, "stl-disposable-foreign.conf")
		t.Cleanup(func() { _ = os.Remove(dropFile); _ = os.Remove(dropDir) })
		if err := os.WriteFile(dropFile, []byte("[Service]\nEnvironment=STL_DISPOSABLE_PROBE=1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if installed, err := p.IsRestoreInstalled(ctx); err == nil || installed {
			t.Fatalf("dormant foreign configuration admitted as absent: %t %v", installed, err)
		}
		if err := os.Remove(dropFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(dropDir); err != nil {
			t.Fatal(err)
		}
		t.Log("REAL_SYSTEMD_DORMANT_DROPIN_REFUSED=PASS")
	}
	if digest, err := p.ObserveRestorePersistence(ctx); err != nil || digest == "" {
		t.Fatalf("real absent baseline rejected: %q %v", digest, err)
	}
	if installed, err := p.IsRestoreInstalled(ctx); err != nil || installed {
		t.Fatalf("real absent readback rejected: %t %v", installed, err)
	}
	still, err := p.readSystemdEffectiveProperties(ctx, ctl, "NeedDaemonReload")
	if err != nil || still["NeedDaemonReload"] != flag {
		t.Fatalf("read-only vacancy inspection unexpectedly reloaded manager: %v %v", still, err)
	}
	undo, changed, err := p.EnsureRestore(ctx, exe)
	if err != nil || !changed || undo == nil {
		t.Fatalf("real first restore publication failed: changed=%t err=%v", changed, err)
	}
	undone := false
	t.Cleanup(func() {
		if !undone {
			cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			if err := undo(cleanup); err != nil {
				t.Errorf("owned cleanup failed: %v", err)
			}
		}
	})
	if installed, err := p.IsRestoreInstalled(ctx); err != nil || !installed {
		t.Fatalf("real canonical restore identity was not admitted: %t %v", installed, err)
	}
	if enabled, err := p.isEnabled(ctx, ctl, restoreSystemdUnitName); err != nil || !enabled {
		t.Fatalf("real restore unit not durably enabled: %t %v", enabled, err)
	}
	active, err := p.readSystemdEffectiveProperties(ctx, ctl, "ActiveState")
	if err != nil || active["ActiveState"] != "inactive" {
		t.Fatalf("restore publication started a service: %v %v", active, err)
	}
	if err := undo(ctx); err != nil {
		t.Fatalf("real owned rollback failed: %v", err)
	}
	undone = true
	if installed, err := p.IsRestoreInstalled(ctx); err != nil || installed {
		t.Fatalf("real owned rollback did not restore vacancy: %t %v", installed, err)
	}
	other, err := p.Runner.Run(ctx, ctl, "is-enabled", fixture)
	if err != nil || strings.TrimSpace(string(other.Stdout)) != "enabled-runtime" {
		t.Fatalf("unrelated fixture enablement was changed: %q %v", other.Stdout, err)
	}
	t.Log("REAL_SYSTEMD_RESTORE_CREATE_ENABLE_ROLLBACK=PASS")
}
