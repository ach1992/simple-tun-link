package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Only isolated root-ownership fixtures use VerifyUnitPath. Production always
// requires a bounded manager proof, including when a custom Runner is supplied.
// Dedicated fake-systemctl tests opt in through the private force flag.
func (p SystemdPersistence) skipEffectiveInspectionForTest() bool {
	return p.VerifyUnitPath != nil && !p.forceEffectiveInspectionForTest
}

// readSystemdEffectiveProperties reads the *manager-loaded* unit, including
// service-specific, prefix and type-wide drop-ins that a main-file-only check
// cannot see. The strict property inventory denies partial, duplicate,
// unexpected, stale or failed systemd inspection. No subprocess text is
// reflected into privileged diagnostics.
func (p SystemdPersistence) readSystemdEffectiveProperties(ctx context.Context, systemctl string, keys ...string) (map[string]string, error) {
	if p.Runner == nil {
		return nil, errors.New("systemd effective-unit inspector is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.New("systemd effective-unit inspection canceled")
	}
	args := []string{"show", restoreSystemdUnitName, "--no-pager", "--all"}
	expected := make(map[string]bool, len(keys))
	for _, key := range keys {
		if expected[key] {
			return nil, errors.New("duplicate requested systemd property")
		}
		expected[key] = true
		args = append(args, "-p", key)
	}
	result, err := p.runSystemdIdentityQuery(ctx, systemctl, args...)
	if err != nil || len(result.Stdout) == 0 {
		return nil, errors.New("cannot prove complete manager-loaded restore-unit identity")
	}
	props := make(map[string]string, len(keys))
	for _, line := range strings.Split(strings.TrimSuffix(string(result.Stdout), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !expected[key] {
			return nil, errors.New("manager-loaded restore unit returned unrequested or incomplete metadata")
		}
		if _, duplicate := props[key]; duplicate {
			return nil, errors.New("manager-loaded restore unit returned duplicate metadata")
		}
		props[key] = value
	}
	if len(props) != len(expected) {
		return nil, errors.New("manager-loaded restore unit returned incomplete metadata")
	}
	return props, nil
}

// Keep every identity query bounded and separate from mutating systemctl calls.
func (p SystemdPersistence) runSystemdIdentityQuery(ctx context.Context, systemctl string, args ...string) (CommandResult, error) {
	const stdoutLimit = 4096
	const stderrLimit = 1024
	var result CommandResult
	var err error
	if bounded, ok := p.Runner.(BoundedRunner); ok {
		result, err = bounded.RunBounded(ctx, CaptureLimits{Stdout: stdoutLimit, Stderr: stderrLimit}, systemctl, args...)
	} else if p.forceEffectiveInspectionForTest {
		result, err = p.Runner.Run(ctx, systemctl, args...)
	} else {
		return CommandResult{}, errors.New("bounded systemd effective-unit inspector unavailable")
	}
	if ctx.Err() != nil || len(result.Stderr) != 0 || len(result.Stdout) > stdoutLimit {
		return CommandResult{}, errors.New("cannot prove complete systemd unit identity")
	}
	return result, err
}

// verifyEffectiveRestoreUnit admits the complete canonical *loaded* service.
// The public STL marker, exact main-file bytes and trusted inode alone do
// not authorize disabling, replacing, adopting or deleting systemd resources.
func (p SystemdPersistence) verifyEffectiveRestoreUnit(ctx context.Context, systemctl, path string) error {
	if p.skipEffectiveInspectionForTest() {
		return nil
	}
	props, err := p.readSystemdEffectiveProperties(ctx, systemctl,
		"LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "ExecStart")
	if err != nil {
		return err
	}
	if props["LoadState"] != "loaded" ||
		props["FragmentPath"] != filepath.Clean(path) ||
		props["DropInPaths"] != "" ||
		props["NeedDaemonReload"] != "no" {
		return fmt.Errorf("systemd restore unit effective identity mismatch: load_state=%q fragment=%q expected_fragment=%q dropins=%q need_daemon_reload=%q",
			props["LoadState"], props["FragmentPath"], filepath.Clean(path), props["DropInPaths"], props["NeedDaemonReload"])
	}
	// The manager's normalized ExecStart has dynamic last-run metadata.
	// Its single command, arguments and error handling must be canonical.
	if !canonicalEffectiveRestoreExecStart(props["ExecStart"]) {
		return errors.New("systemd effective restore command is not the canonical STL command")
	}
	return nil
}

// canonicalEffectiveRestoreExecStart recognizes the single normalized
// systemd command; dynamic runtime metadata is permitted only after the
// exact executable/argv/error-policy prefix.
func canonicalEffectiveRestoreExecStart(effective string) bool {
	const command = "/usr/local/bin/stl"
	want := "{ path=" + command + " ; argv[]=" + command + " link restore --all ; ignore_errors=no ; "
	return strings.HasPrefix(effective, want) && strings.HasSuffix(effective, " }") &&
		strings.Count(effective, "argv[]=") == 1 && strings.Count(effective, "{ path=") == 1
}

// verifyCompensationReloadSafe is read-only authorization for daemon-reload
// AFTER an operation has positively pinned and restored/retired ONLY its own
// unit inode. During that file transition, the manager may still report the
// old canonical service or not-found, and NeedDaemonReload may temporarily
// be yes. Neither state confers authority to enable/disable a service:
// verifyEffectiveRestoreUnit must run AGAIN after the reload before that.
// Reject observed drop-ins, foreign fragments or commands BEFORE reload;
// never use reload to normalize an already untrusted manager identity.
func (p SystemdPersistence) verifyCompensationReloadSafe(ctx context.Context, systemctl, path string, ownFileChanged bool) error {
	if p.skipEffectiveInspectionForTest() {
		return nil
	}
	props, err := p.readSystemdEffectiveProperties(ctx, systemctl,
		"LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload")
	if err != nil {
		return err
	}
	if props["DropInPaths"] != "" || (props["NeedDaemonReload"] != "no" &&
		!(ownFileChanged && props["NeedDaemonReload"] == "yes")) {
		return errors.New("systemd compensation reload refused: foreign drop-ins or unexplained stale manager state")
	}
	switch props["LoadState"] {
	case "not-found":
		if props["FragmentPath"] != "" {
			return errors.New("systemd compensation reload refused: foreign missing-unit fragment")
		}
	case "loaded":
		if props["FragmentPath"] != filepath.Clean(path) {
			return errors.New("systemd compensation reload refused: foreign loaded fragment")
		}
		// The absent-unit 4-property query has no ExecStart on some
		// supported systemd versions. Query ExecStart separately only
		// when LoadState=loaded, and require a coherent second snapshot.
		loaded, err := p.readSystemdEffectiveProperties(ctx, systemctl,
			"LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "ExecStart")
		if err != nil {
			return err
		}
		for _, key := range []string{"LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload"} {
			if props[key] != loaded[key] {
				return errors.New("systemd compensation reload refused: manager identity changed during inspection")
			}
		}
		if !canonicalEffectiveRestoreExecStart(loaded["ExecStart"]) {
			return errors.New("systemd compensation reload refused: foreign loaded executable")
		}
	default:
		return errors.New("systemd compensation reload refused: unknown loaded-unit state")
	}
	return nil
}

// verifyAbsentEffectiveRestoreUnit also refuses a leftover standalone
// drop-in/manager identity when no main STL unit file exists. A disabled or
// not-found enablement check alone cannot prove the entire unit is absent.
func (p SystemdPersistence) verifyAbsentEffectiveRestoreUnit(ctx context.Context, systemctl string) error {
	if p.skipEffectiveInspectionForTest() {
		return nil
	}
	props, err := p.readSystemdEffectiveProperties(ctx, systemctl,
		"LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload")
	if err != nil {
		return err
	}
	if props["LoadState"] != "not-found" || props["FragmentPath"] != "" || props["DropInPaths"] != "" {
		return errors.New("systemd missing restore unit has a foreign drop-in or fragment")
	}
	switch props["NeedDaemonReload"] {
	case "no":
		return nil
	case "yes":
		// On newer managers this is also a manager-wide unit-file-change
		// flag (for example an unrelated enable --no-reload). A missing
		// unit has no loaded definition to refresh. Prove its actual
		// disk vacancy without triggering a global reload during inspection.
		return p.verifyStaleAbsentRestoreUnit(ctx, systemctl)
	default:
		return errors.New("systemd missing restore unit reload status is unknown")
	}
}

// A stale manager is not evidence that the unit is foreign, but its cached
// absence alone is not enough either. Use native installed-file inventory
// and the actual manager search paths; do not shadow a dormant foreign unit
// or applicable drop-in. Normal publication still reloads and attests the
// complete canonical loaded service before enabling it.
func (p SystemdPersistence) verifyStaleAbsentRestoreUnit(ctx context.Context, systemctl string) error {
	props, err := p.readSystemdEffectiveProperties(ctx, systemctl,
		"LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "ActiveState", "SourcePath", "UnitFileState")
	if err != nil {
		return err
	}
	if props["LoadState"] != "not-found" || props["ActiveState"] != "inactive" ||
		props["FragmentPath"] != "" || props["SourcePath"] != "" || props["DropInPaths"] != "" ||
		props["UnitFileState"] != "" ||
		(props["NeedDaemonReload"] != "no" && props["NeedDaemonReload"] != "yes") {
		return errors.New("systemd missing restore unit has contradictory effective identity")
	}
	result, err := p.runSystemdIdentityQuery(ctx, systemctl, "list-unit-files",
		"--no-pager", "--no-legend", "--plain", restoreSystemdUnitName)
	// systemd versions return either 0 or 1 for an empty exact listing.
	// Exit 1 is only admissible with the successful independent absent
	// manager observation above and completely empty stdout/stderr.
	if err != nil {
		var status *CommandError
		if !errors.As(err, &status) || status.TimedOut || status.Canceled || status.ExitCode != 1 {
			return errors.New("systemd installed restore-unit inventory unavailable")
		}
	}
	if len(result.Stdout) != 0 || len(result.Stderr) != 0 {
		return errors.New("systemd restore unit is not absent from installed unit-file inventory")
	}
	result, err = p.runSystemdIdentityQuery(ctx, systemctl, "show", "--no-pager", "--value", "-p", "UnitPath")
	if err != nil {
		return errors.New("systemd unit search paths unavailable")
	}
	paths := strings.Fields(string(result.Stdout))
	if len(paths) == 0 {
		return errors.New("systemd unit search paths unavailable")
	}
	if err := verifyAbsentRestoreDiskPaths(ctx, paths); err != nil {
		return err
	}
	// A dormant SysV script could materialize as a service on reload.
	// Isolated fake-manager fixtures do not inspect the host's init scripts.
	if p.VerifyUnitPath == nil {
		if _, err := os.Lstat("/etc/init.d/" + strings.TrimSuffix(restoreSystemdUnitName, ".service")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("systemd restore unit has a possible legacy service source")
		}
	}
	return nil
}

func verifyAbsentRestoreDiskPaths(ctx context.Context, paths []string) error {
	stem := strings.TrimSuffix(restoreSystemdUnitName, ".service")
	dropins := []string{restoreSystemdUnitName + ".d", "service.d"}
	for i, ch := range stem {
		if ch == '-' {
			dropins = append(dropins, stem[:i+1]+".service.d")
		}
	}
	for _, dir := range paths {
		if ctx.Err() != nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" ||
			strings.ContainsAny(dir, "\\\\\x00") {
			return errors.New("systemd unit search path is unverified")
		}
		// Lstat also finds masks and dangling symlinks.
		if _, err := os.Lstat(filepath.Join(dir, restoreSystemdUnitName)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("systemd restore unit already exists in a unit search path or cannot be inspected")
		}
		// An unrelated unit-file change must not block this operation, but
		// a dormant alias or dependency referring to the selected unit is
		// an actual conflicting identity even when no main fragment exists.
		if err := verifyAbsentRestoreReferences(ctx, dir); err != nil {
			return err
		}
		for _, name := range dropins {
			entries, err := os.ReadDir(filepath.Join(dir, name))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return errors.New("systemd applicable restore-unit drop-ins cannot be inspected")
			}
			for _, entry := range entries {
				if strings.HasSuffix(entry.Name(), ".conf") {
					return errors.New("systemd restore unit has an applicable on-disk drop-in")
				}
			}
		}
	}
	return ctx.Err()
}

// Inspect only references to the selected name. Unrelated units and
// dependency directories are not a conflict, and there is no unit-count cap.
func verifyAbsentRestoreReferences(ctx context.Context, dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("systemd unit search directory cannot be inspected")
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		path := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".service") {
			if err := verifyNoRestoreAlias(path, entry); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".wants") && !strings.HasSuffix(name, ".requires") && !strings.HasSuffix(name, ".upholds") {
			continue
		}
		edges, err := os.ReadDir(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("systemd installed dependency directory cannot be inspected")
		}
		for _, edge := range edges {
			if err := ctx.Err(); err != nil {
				return err
			}
			if edge.Name() == restoreSystemdUnitName {
				return errors.New("systemd restore unit has a pre-existing installed dependency")
			}
			if strings.HasSuffix(edge.Name(), ".service") {
				if err := verifyNoRestoreAlias(filepath.Join(path, edge.Name()), edge); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func verifyNoRestoreAlias(path string, entry os.DirEntry) error {
	if entry.Type()&os.ModeSymlink == 0 {
		return nil
	}
	target, err := os.Readlink(path)
	if err != nil {
		return errors.New("systemd unit alias cannot be inspected")
	}
	if filepath.Base(target) == restoreSystemdUnitName {
		return errors.New("systemd restore unit has a pre-existing alias")
	}
	return nil
}
