package quichelper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
	"golang.org/x/sys/unix"
)

// Managed units have a durable canonical ExecStart and a distinct ownership
// marker. The source-only first-start service is never promoted by matching
// its name, receipt or current process shape.
func buildManagedUnitSpec(plan quic.Plan, nonce, binary, root string) (unitSpec, error) {
	s, err := buildUnitSpec(plan, nonce, binary, root)
	if err != nil {
		return s, err
	}
	s.Description = "STL-QUIC-MANAGED-" + string(plan.LinkID) + ":origin:" + nonce
	s.Args = []string{"--disable-update-check", "--log-level", "info", "--log-format", "json", "-c", s.ConfigPath, s.Args[len(s.Args)-1]}
	return s, nil
}

func managedSecurityProperties(s unitSpec) map[string]string {
	p := specSecurityProperties(s)
	p["Restart"], p["RestartUSec"] = "on-failure", "2s"
	p["StandardOutput"], p["StandardError"] = "journal", "journal"
	return p
}

func managedPropertyNames() string {
	return unitPropertyNames() + ",RestartUSec,Result,ExecMainCode,ExecMainStatus"
}

func queryManagedUnit(ctx context.Context, name string) (map[string]string, error) {
	raw, err := managerCommand(ctx, "systemctl", "--system", "show", name, "--property="+managedPropertyNames(), "--no-pager", "--all")
	if err != nil {
		return nil, err
	}
	return parseProperties(raw)
}

func verifyManagedUnitProperties(v map[string]string, s unitSpec, requireActive bool) error {
	if err := noForeignHooks(v); err != nil {
		return err
	}
	for key, want := range map[string]string{"Id": s.Name, "Names": s.Name, "LoadState": "loaded", "Transient": "yes",
		"Description": s.Description, "FragmentPath": "/run/systemd/transient/" + s.Name, "UnitFileState": "transient"} {
		if got, ok := v[key]; !ok || got != want {
			return fmt.Errorf("managed QUIC unit identity differs: %s", key)
		}
	}
	validState := false
	switch v["ActiveState"] + "/" + v["SubState"] {
	case "active/running", "inactive/dead", "failed/failed", "activating/auto-restart", "activating/start", "deactivating/stop-sigterm", "deactivating/stop-sigkill", "deactivating/stop-post", "deactivating/final-sigterm", "deactivating/final-sigkill":
		validState = true
	}
	if !validState || requireActive && (v["ActiveState"] != "active" || v["SubState"] != "running") {
		return fmt.Errorf("managed QUIC unit is not in an admitted runtime state")
	}
	for key, want := range managedSecurityProperties(s) {
		got, ok := v[key]
		if key == "EnvironmentFiles" && !ok {
			continue
		}
		if key == "UnsetEnvironment" && s.allowLegacyLocale && got == legacyHelperUnsetEnvironment {
			continue
		}
		if !ok || got != want {
			return fmt.Errorf("managed QUIC unit security differs: %s", key)
		}
	}
	if !matchesCommand(v["ExecStart"], s, false) || !matchesCommand(v["ExecStartEx"], s, true) {
		return fmt.Errorf("managed QUIC unit executable or argv differs")
	}
	if _, err := canonicalUint(v["NRestarts"]); err != nil {
		return fmt.Errorf("managed QUIC restart observation is incomplete")
	}
	if v["ActiveState"] == "active" {
		pid, err := strconv.Atoi(v["MainPID"])
		if err != nil || pid <= 1 || strconv.Itoa(pid) != v["MainPID"] || v["ExecMainPID"] != v["MainPID"] ||
			!canonicalHex(v["InvocationID"], 32) || strings.Trim(v["InvocationID"], "0") == "" || v["ControlGroup"] != "/system.slice/"+s.Name {
			return fmt.Errorf("managed QUIC unit process identity is incomplete")
		}
		started, err := canonicalUint(v["ExecMainStartTimestampMonotonic"])
		if err != nil || started == 0 {
			return fmt.Errorf("managed QUIC start timestamp is invalid")
		}
	}
	return systemdunit.VerifyDefinitionReloadStatus(v["NeedDaemonReload"])
}

func canonicalUint(value string) (uint64, error) {
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != value {
		return 0, fmt.Errorf("invalid numeric systemd observation")
	}
	return n, nil
}

func trustedTransientFragment(path, name string) error {
	var st unix.Stat_t
	if path != "/run/systemd/transient" || unix.Lstat(filepath.Join(path, name), &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o022 != 0 || st.Nlink != 1 {
		return fmt.Errorf("managed QUIC transient fragment is untrusted")
	}
	return nil
}

// managerFailure carries useful classification without rendering command
// argv, stderr, configuration or an untrusted child error in public output.
type managerFailure struct {
	Kind     string
	ExitCode int
	cause    error
}

func (e *managerFailure) Error() string {
	if e.Kind == "command_exit" {
		return fmt.Sprintf("local systemd command exited (%d)", e.ExitCode)
	}
	return "local systemd command: " + e.Kind
}
func (e *managerFailure) Unwrap() error { return e.cause }

type managedUnitObservation struct {
	Loaded, Active bool
	// Proven absence of a loaded definition while the manager has pending
	// changes is valid observation/retirement evidence, NOT launch authority.
	VacantPendingReload bool
	Host                hostIdentity
	Values              map[string]string
	Process             *processPin
}

func inspectManagedUnit(ctx context.Context, s unitSpec) (managedUnitObservation, error) {
	var result managedUnitObservation
	if ctx == nil {
		return result, fmt.Errorf("managed QUIC context unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	host, err := currentHostIdentity()
	if err != nil {
		return result, err
	}
	result.Host = host
	raw, err := managerCommand(ctx, "systemctl", "--system", "show", "--property=UnitPath,Environment", "--no-pager", "--all")
	if err != nil {
		return result, err
	}
	manager, err := parseProperties(raw)
	if err != nil {
		return result, err
	}
	env, ok := manager["Environment"]
	if !ok || !safeManagerEnvironment(env) {
		return result, errManagerEnvironmentUnverified
	}
	// The preceding released policy did not unset LANGUAGE. It is safe
	// to inspect that exact definition only with a verified absent key.
	s.allowLegacyLocale = !managerHasLanguage(env)
	values, err := queryManagedUnit(ctx, s.Name)
	if err != nil {
		return result, err
	}
	result.Values = values
	result.Loaded = values["LoadState"] == "loaded"
	if err := checkUnitSearchPathsPolicy(ctx, manager["UnitPath"], s.Name, result.Loaded); err != nil {
		return result, err
	}
	if result.Loaded {
		if err := verifyManagedUnitProperties(values, s, false); err != nil {
			return result, err
		}
	} else if err := verifyUnitVacant(values, s); err != nil {
		if !errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
			return result, err
		}
		// The selected definition is absent, not a loaded stale definition.
		// The complete trusted search-path inventory above excluded dormant
		// fragments, drop-ins, aliases and installed reverse references.
		// Require independent explicit manager identity and no legacy source.
		if err := verifyPendingReloadVacancy(values, s); err != nil {
			return result, err
		}
		result.VacantPendingReload = true
	}
	if err := verifyManagedDependencies(ctx, s, values, !result.Loaded); err != nil {
		return result, err
	}
	if result.VacantPendingReload {
		// Re-read the selected native identity after the inventory and graph.
		// Never promote an unknown or newly loaded object to vacancy.
		fresh, err := queryManagedUnit(ctx, s.Name)
		if err != nil {
			return result, err
		}
		if err := verifyPendingReloadVacancy(fresh, s); err != nil {
			return result, err
		}
		if err := verifyManagedDependencies(ctx, s, fresh, true); err != nil {
			return result, err
		}
		raw, err := managerCommand(ctx, "systemctl", "--system", "show", "--property=UnitPath,Environment", "--no-pager", "--all")
		if err != nil {
			return result, err
		}
		freshManager, err := parseProperties(raw)
		if err != nil || freshManager["UnitPath"] != manager["UnitPath"] || freshManager["Environment"] != env {
			return result, fmt.Errorf("managed QUIC manager configuration changed during vacancy inspection")
		}
		if err := checkUnitSearchPathsPolicy(ctx, freshManager["UnitPath"], s.Name, false); err != nil {
			return result, err
		}
		result.Values = fresh
	}
	result.Active = result.Loaded && values["ActiveState"] == "active" && values["SubState"] == "running"
	if result.Active {
		result.Process, err = observeManagedProcess(ctx, s, values)
		if err != nil {
			return result, err
		}
	}
	again, err := currentHostIdentity()
	if err != nil || again != host {
		if result.Process != nil {
			_ = result.Process.Close()
			result.Process = nil
		}
		return result, fmt.Errorf("system manager identity changed during managed QUIC inspection")
	}
	return result, nil
}

// Used only with the independent trusted path and effective graph checks in
// inspectManagedUnit. The legacy source path is not part of systemd UnitPath.
func verifyPendingReloadVacancy(v map[string]string, s unitSpec) error {
	if err := verifyPendingReloadVacancyProperties(v, s); err != nil {
		return err
	}
	if !safeArgument(s.Name) || !strings.HasSuffix(s.Name, ".service") || strings.Contains(s.Name, "/") {
		return fmt.Errorf("managed QUIC vacancy name invalid")
	}
	if _, err := os.Lstat(filepath.Join("/etc/init.d", strings.TrimSuffix(s.Name, ".service"))); !os.IsNotExist(err) {
		return fmt.Errorf("managed QUIC possible legacy service source exists or cannot be excluded")
	}
	return nil
}

func verifyPendingReloadVacancyProperties(v map[string]string, s unitSpec) error {
	if err := verifyUnitVacantIdentity(v, s); err != nil {
		return err
	}
	if v["NeedDaemonReload"] != "yes" && v["NeedDaemonReload"] != "no" {
		return fmt.Errorf("managed QUIC vacancy reload status unverified")
	}
	for _, key := range []string{"SourcePath", "DropInPaths", "UnitFileState"} {
		if value, ok := v[key]; !ok || value != "" {
			return fmt.Errorf("managed QUIC vacancy effective identity differs: %s", key)
		}
	}
	return nil
}

func verifyManagedDependencies(ctx context.Context, s unitSpec, v map[string]string, vacant bool) error {
	fallback, err := unitDependencyFallbackRequired(v)
	if err != nil || !fallback {
		return err
	}
	raw, err := managerCommand(ctx, "systemctl", "--system", "show", "--property=Version", "--no-pager", "--all")
	if err != nil {
		return err
	}
	version, err := legacyDependencyVersion(raw)
	if err != nil {
		return err
	}
	snapshot, err := readLegacyUnitGraph(ctx, s.Name, version)
	if err != nil {
		return err
	}
	return verifyLegacyUnitGraphState(snapshot, s, vacant, v["ActiveState"])
}

func observeManagedProcess(ctx context.Context, s unitSpec, v map[string]string) (_ *processPin, result error) {
	if err := verifyManagedUnitProperties(v, s, true); err != nil {
		return nil, err
	}
	pid, _ := strconv.Atoi(v["MainPID"])
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, fmt.Errorf("managed QUIC process cannot be retained")
	}
	pin := &processPin{fd: fd}
	defer func() {
		if result != nil {
			_ = pin.Close()
		}
	}()
	if err := pin.alive(); err != nil {
		return nil, err
	}
	first, err := observeProcessEnvironment(pid, s, v, true)
	if err != nil {
		return nil, err
	}
	again, err := queryManagedUnit(ctx, s.Name)
	if err != nil {
		return nil, err
	}
	if again["MainPID"] != v["MainPID"] || again["InvocationID"] != v["InvocationID"] || again["ExecMainStartTimestampMonotonic"] != v["ExecMainStartTimestampMonotonic"] ||
		again["UnsetEnvironment"] != v["UnsetEnvironment"] {
		return nil, fmt.Errorf("managed QUIC invocation changed during inspection")
	}
	if err := verifyManagedUnitProperties(again, s, true); err != nil {
		return nil, err
	}
	second, err := observeProcessEnvironment(pid, s, again, true)
	if err != nil || first != second || pin.alive() != nil {
		return nil, fmt.Errorf("managed QUIC process changed during inspection")
	}
	pin.Observation = first
	return pin, nil
}

func startManagedUnit(ctx context.Context, s unitSpec) error {
	_, err := managerCommand(ctx, "systemd-run", managedStartArguments(s)...)
	return err
}

func managedStartArguments(s unitSpec) []string {
	args := []string{"--system", "--unit=" + s.Name, "--description=" + s.Description, "--service-type=exec", "--quiet"}
	props := managedSecurityProperties(s)
	keys := make([]string, 0, len(props))
	for key := range props {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if key == "Type" || key == "EnvironmentFiles" {
			continue
		}
		// systemd-run takes the unit-file directive; the readback property is
		// RestartUSec. Both systemd249 and newer accept RestartSec= here.
		property := key
		if key == "RestartUSec" {
			property = "RestartSec"
		}
		args = append(args, "--property="+property+"="+props[key])
	}
	args = append(args, "--", s.Binary)
	args = append(args, s.Args...)
	return args
}

func managedTerminalFailure(obs managedUnitObservation) bool {
	return obs.Loaded && !obs.Active && obs.Values["ActiveState"] == "failed" && obs.Values["SubState"] == "failed"
}

// A stop job does not leave UNIT_FAILED, and CollectMode=inactive deliberately
// retains that state. Only an independently reverified terminal managed unit
// may be reset; the caller separately proves its canonical committed/created
// ownership and exact journal. Reset may unload a transient definition, so its
// successful return always means a fresh, strict vacancy observation, never
// permission to start an old cached definition.
// https://github.com/systemd/systemd/blob/v249/src/core/unit.c (unit_stop, unit_may_gc)
// https://github.com/systemd/systemd/blob/v249/src/core/service.c (service_reset_failed)
func resetFailedManagedUnit(ctx context.Context, s unitSpec) error {
	if ctx == nil {
		return fmt.Errorf("managed QUIC reset context unavailable")
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	before, err := inspectManagedUnit(bounded, s)
	if before.Process != nil {
		_ = before.Process.Close()
	}
	if err != nil {
		return err
	}
	if !before.Loaded {
		return nil
	}
	s.allowLegacyLocale = before.Values["UnsetEnvironment"] == legacyHelperUnsetEnvironment
	if !managedTerminalFailure(before) {
		return fmt.Errorf("managed QUIC reset requires its verified terminal failed state")
	}
	// Never reset all failures or accept a caller-supplied pattern. The name
	// above has just passed exact Id/Names/argv/policy and effective graph checks.
	if _, err := managerCommand(bounded, "systemctl", "--system", "reset-failed", s.Name, "--no-pager"); err != nil {
		return errors.Join(core.ErrIndeterminateHostEffect, err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		// Collection can remove the fragment between a loaded-state query and
		// a path/dump inspection. Poll only the exact manager definition until
		// it reports vacancy; the final full inspection below still proves all
		// paths, effective dependencies and manager identity before success.
		values, err := queryManagedUnit(bounded, s.Name)
		if err != nil {
			return errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		if values["LoadState"] == "not-found" {
			if err := verifyUnitVacantIdentity(values, s); err != nil {
				return errors.Join(core.ErrIndeterminateHostEffect, err)
			}
			after, err := inspectManagedUnit(bounded, s)
			if after.Process != nil {
				_ = after.Process.Close()
			}
			if err != nil || after.Loaded || after.Host != before.Host {
				return errors.Join(core.ErrIndeterminateHostEffect, err, fmt.Errorf("managed QUIC terminal reset vacancy or host identity changed"))
			}
			return nil
		}
		if values["UnsetEnvironment"] != before.Values["UnsetEnvironment"] {
			return errors.Join(core.ErrIndeterminateHostEffect, fmt.Errorf("managed QUIC unit environment policy changed during reset"))
		}
		if err := verifyManagedUnitProperties(values, s, false); err != nil {
			return errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		if state := values["ActiveState"] + "/" + values["SubState"]; state != "failed/failed" && state != "inactive/dead" {
			return errors.Join(core.ErrIndeterminateHostEffect, fmt.Errorf("managed QUIC terminal reset reached an unexpected loaded state"))
		}
		select {
		case <-bounded.Done():
			return errors.Join(core.ErrIndeterminateHostEffect, bounded.Err())
		case <-ticker.C:
		}
	}
}
