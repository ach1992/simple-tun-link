//go:build linux

package spoofhost

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

type Host struct{ root, executable string }

func New(root, executable string) (*Host, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" ||
		!filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return nil, errors.New("Spoof requires exact absolute State root and installed executable")
	}
	return &Host{root: root, executable: executable}, nil
}
func UnitName(id domain.LinkID) string        { return "simple-tun-link-spoof-" + string(id) + ".service" }
func unitDescription(id domain.LinkID) string { return "STL-SPOOF-MANAGED-" + string(id) }
func (h *Host) run(ctx context.Context, tool string, args ...string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("Spoof host command cancelled")
	}
	path := ""
	switch tool {
	case "systemctl", "systemd-run":
		path = "/usr/bin/" + tool
	case "ip":
		path = "/usr/bin/ip"
	default:
		return nil, errors.New("unexpected Spoof host command")
	}
	timeout, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timeout, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	data, err := cmd.CombinedOutput()
	if len(data) > 64*1024 {
		return nil, errors.New("Spoof host output exceeds diagnostics buffer")
	}
	if err != nil {
		return data, fmt.Errorf("Spoof %s %v failed: %w: %s", tool, args, err, strings.TrimSpace(string(data)))
	}
	return data, nil
}
func parseProperties(data []byte) (map[string]string, error) {
	props := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || name == "" {
			return nil, errors.New("invalid Spoof systemd property")
		}
		if _, seen := props[name]; seen {
			return nil, errors.New("duplicate Spoof systemd property")
		}
		props[name] = value
	}
	return props, nil
}
func (h *Host) unitStatus(ctx context.Context, link domain.Link) (exists, owned, active bool, pid int, invocation string, err error) {
	name := UnitName(link.ID)
	raw, err := h.run(ctx, "systemctl", "--system", "show", name,
		"--property=Id,LoadState,Transient,FragmentPath,Description,ActiveState,SubState,MainPID,ExecStart,ControlGroup,InvocationID",
		"--no-pager", "--all")
	if err != nil {
		return false, false, false, 0, "", err
	}
	v, err := parseProperties(raw)
	if err != nil {
		return false, false, false, 0, "", err
	}
	if v["LoadState"] == "not-found" {
		return false, false, false, 0, "", nil
	}
	exists = true
	config, err := configPath(h.root, link.ID)
	if err != nil {
		return true, false, false, 0, "", err
	}
	expectedArgs := []string{"spoof-helper", "--config", config}
	owned = v["Id"] == name && v["LoadState"] == "loaded" && v["Transient"] == "yes" &&
		v["FragmentPath"] == "/run/systemd/transient/"+name && v["Description"] == unitDescription(link.ID) &&
		systemdunit.MatchesExecStart(v["ExecStart"], h.executable, expectedArgs, false)
	if !owned {
		return true, false, false, 0, "", nil
	}
	if v["ActiveState"] != "active" || v["SubState"] != "running" {
		return true, true, false, 0, "", nil
	}
	pid, err = strconv.Atoi(v["MainPID"])
	if err != nil || pid <= 1 {
		return true, false, false, 0, "", errors.New("Spoof systemd MainPID invalid")
	}
	args, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return true, false, false, 0, "", fmt.Errorf("Spoof original helper cannot be inspected: %w", err)
	}
	parts := strings.Split(strings.TrimSuffix(string(args), "\x00"), "\x00")
	expected := []string{h.executable, "spoof-helper", "--config", config}
	if len(parts) != len(expected) {
		return true, false, false, 0, "", errors.New("Spoof original helper argv changed")
	}
	for i := range expected {
		if parts[i] != expected[i] {
			return true, false, false, 0, "", errors.New("Spoof original helper executable identity changed")
		}
	}
	invocation = v["InvocationID"]
	if !validInvocationID(invocation) {
		return true, false, false, 0, "", errors.New("Spoof helper invocation identity unavailable")
	}
	return true, true, true, pid, invocation, nil
}

// Systemd assigns a fresh nonzero 128-bit identifier per invocation.
func validInvocationID(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16 && strings.Trim(value, "0") != "" && hex.EncodeToString(decoded) == value
}

func (h *Host) inspectTUN(ctx context.Context, link domain.Link) (exists, owned, addressReady, route bool, index int, err error) {
	name, err := carrier.TunnelName(link.ID)
	if err != nil {
		return false, false, false, false, 0, err
	}
	if _, err = os.Lstat(filepath.Join("/sys/class/net", name)); os.IsNotExist(err) {
		return false, false, false, false, 0, nil
	} else if err != nil {
		return false, false, false, false, 0, err
	}
	exists = true
	nic, err := net.InterfaceByName(name)
	if err != nil {
		return true, false, false, false, 0, err
	}
	alias, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifalias"))
	if err != nil {
		return true, false, false, false, 0, err
	}
	owned = strings.TrimSpace(string(alias)) == "stl:spoof:"+string(link.ID)
	addresses, err := nic.Addrs()
	if err != nil {
		return true, owned, false, false, nic.Index, err
	}
	count := 0
	for _, v := range addresses {
		p, e := netip.ParsePrefix(v.String())
		if e == nil && p.Addr().Is4() {
			count++
			addressReady = p == link.Addresses.Local
		}
	}
	addressReady = addressReady && count == 1 && nic.Flags&net.FlagUp != 0
	raw, err := h.run(ctx, "ip", "-4", "-json", "route", "get", link.Addresses.Peer.Addr().String())
	route, err = privatePeerRouteReady(raw, err, name, link.Addresses.Local.Addr())
	return exists, owned, addressReady, route, nic.Index, err
}

// The TUN becomes visible before OpenPrivateTUN adds its peer route. With no
// fallback route, iproute2 reports ENETUNREACH during that normal setup window.
// Only that exact lookup result is pending; execution and parse errors remain
// errors. Host.run fixes LANG/LC_ALL to C, so this diagnostic is unambiguous.
func privatePeerRouteReady(raw []byte, commandErr error, name string, local netip.Addr) (bool, error) {
	if commandErr != nil {
		var exitErr *exec.ExitError
		if errors.As(commandErr, &exitErr) && exitErr.ExitCode() == 2 &&
			strings.TrimSpace(string(raw)) == "RTNETLINK answers: Network is unreachable" {
			return false, nil
		}
		return false, commandErr
	}
	var routes []struct {
		Dev       string `json:"dev"`
		Src       string `json:"src"`
		Preferred string `json:"prefsrc"`
	}
	if json.Unmarshal(raw, &routes) != nil || len(routes) != 1 {
		return false, errors.New("Spoof private route inventory invalid")
	}
	source := routes[0].Preferred
	if source == "" {
		source = routes[0].Src
	}
	return routes[0].Dev == name && source == local.String(), nil
}
func (h *Host) inspectRuntime(ctx context.Context, link domain.Link) (spoofbackend.HostObservation, error) {
	var out spoofbackend.HostObservation
	if link.Backend != domain.BackendSpoof || link.Validate() != nil {
		return out, errors.New("Spoof host Link invalid")
	}
	var err error
	out.UnitExists, out.UnitOwned, out.UnitActive, out.HelperPID, out.HelperInvocationID, err = h.unitStatus(ctx, link)
	if err != nil {
		return out, err
	}
	if out.UnitOwned && out.UnitActive && out.HelperPID > 1 {
		out.HelperExecutableGeneration = helperExecutableGeneration(h.executable, out.HelperPID)
	}
	out.InterfaceExists, out.InterfaceOwned, out.AddressReady, out.PeerRoute, out.InterfaceIndex, err = h.inspectTUN(ctx, link)
	if err != nil {
		return out, err
	}
	if out.UnitOwned && out.UnitActive && out.InterfaceOwned && out.AddressReady && out.PeerRoute {
		out.RuntimeReady = h.verifyMaterialConfig(link) == nil
	}
	return out, nil
}

func (h *Host) Inspect(ctx context.Context, link domain.Link) (spoofbackend.HostObservation, error) {
	out, err := h.inspectRuntime(ctx, link)
	if err != nil {
		return out, err
	}
	out.FirewallExists, out.FirewallReady, err = inspectIngress(ctx, link)
	if err != nil {
		return out, fmt.Errorf("inspect Link-owned Spoof ingress rules: %w", err)
	}
	return out, nil
}

// The unit's original argv and TUN ownership are verified independently.
// An executable replacement does not make that old process a foreign unit,
// nor prove that it can commit a new authenticated peer session.
func helperExecutableGeneration(executable string, pid int) string {
	installed, err := os.Lstat(executable)
	if err != nil || !installed.Mode().IsRegular() {
		return "unknown"
	}
	running, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		return "unknown"
	}
	if os.SameFile(installed, running) {
		return "current"
	}
	return "stale"
}

func (h *Host) verifyMaterialConfig(link domain.Link) error {
	material, _, err := ReadMaterial(h.root, link.ID, link.Spoof.MaterialSHA256)
	if err != nil {
		return err
	}
	if err = ConfirmLocalIdentity(link, material); err != nil {
		return err
	}
	stored, err := ReadConfig(h.root, link.ID)
	if err != nil {
		return err
	}
	expected, err := normalizedConfig(link)
	if err != nil || stored.Link != expected.Link {
		return errors.New("Spoof helper configuration differs from confirmed Link")
	}
	return nil
}
func (h *Host) Preflight(ctx context.Context, link domain.Link, removing bool) error {
	if h == nil || os.Geteuid() != 0 || link.Validate() != nil || link.Backend != domain.BackendSpoof {
		return errors.New("Spoof root/Link admission failed")
	}
	pidOne, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(pidOne) != "systemd\n" {
		return errors.New("Spoof managed helper requires host systemd")
	}
	if err = h.verifyMaterialConfig(link); err != nil {
		return err
	}
	if err := linux.VerifyTrustedSTLExecutable(h.executable); err != nil {
		return fmt.Errorf("Spoof helper executable cannot be trusted: %w", err)
	}
	if !removing {
		if len(link.Spoof.SourceFile) == 0 {
			return errors.New("Spoof Source file not configured")
		}
		if err := validateReceiveBindings(link); err != nil {
			return err
		}
		if err := validateIngressDevice(link); err != nil {
			return err
		}
	}
	return ctx.Err()
}
func (h *Host) helperLifecycle() helperLifecycle {
	return helperLifecycle{
		observe: h.inspectRuntime,
		start: func(ctx context.Context, link domain.Link, restart bool) error {
			unit := UnitName(link.ID)
			if restart {
				_, err := h.run(ctx, "systemctl", "--system", "restart", unit, "--no-pager")
				return err
			}
			path, err := configPath(h.root, link.ID)
			if err != nil {
				return err
			}
			_, err = h.run(ctx, "systemd-run", "--system", "--collect", "--unit="+unit,
				"--description="+unitDescription(link.ID), "--property=Type=exec",
				"--property=Restart=on-failure", "--property=RestartSec=3s",
				"--property=UMask=0077", "--property=NoNewPrivileges=yes",
				h.executable, "spoof-helper", "--config", path)
			return err
		},
		stop: h.stopOriginalHelper,
	}
}

// Stop only the original selected invocation. A locally unready helper
// can still be stopped: process ownership is separate from peer or route
// readiness. If it has a TUN, prove that exact descriptor.
func (h *Host) stopOriginalHelper(ctx context.Context, link domain.Link, before spoofbackend.HostObservation) error {
	var pin *systemdunit.ProcessPin
	if before.UnitActive {
		path, err := configPath(h.root, link.ID)
		if err != nil {
			return err
		}
		pin, err = systemdunit.PinHelperProcess(before.HelperPID, h.executable,
			[]string{"spoof-helper", "--config", path}, "/system.slice/"+UnitName(link.ID))
		if err != nil {
			return err
		}
		defer pin.Close()
		if before.InterfaceExists {
			name, err := carrier.TunnelName(link.ID)
			if err != nil {
				return err
			}
			owned, err := linux.ProcessOwnsExclusiveTUN(before.HelperPID, name, before.InterfaceIndex)
			if err != nil || !owned {
				return errors.Join(errors.New("original Spoof TUN descriptor unverified"), err)
			}
		}
	}
	now, err := h.inspectRuntime(ctx, link)
	if err != nil || !sameHelper(before, now) || pin != nil && !pin.Alive() {
		return errors.Join(errors.New("original Spoof helper changed before stop"), err)
	}
	_, err = h.run(ctx, "systemctl", "--system", "stop", UnitName(link.ID), "--no-pager")
	if err != nil {
		return err
	}
	if pin != nil {
		exited, err := pin.Exited()
		if err != nil || !exited {
			return errors.Join(errors.New("original Spoof helper exit unverified"), err)
		}
	}
	return nil
}

// Keep the direct host entry points for existing lab/maintenance callers;
// Engine Apply passes the previously locked observation instead.
func (h *Host) Start(ctx context.Context, link domain.Link) (core.Rollback, error) {
	before, err := h.Inspect(ctx, link)
	if err != nil {
		return nil, err
	}
	_, undo, err := h.StartObserved(ctx, link, before)
	return undo, err
}

func (h *Host) StartObserved(ctx context.Context, link domain.Link, before spoofbackend.HostObservation) (spoofbackend.HostObservation, core.Rollback, error) {
	if err := h.Preflight(ctx, link, false); err != nil {
		return before, nil, err
	}
	fresh, err := h.Inspect(ctx, link)
	if err != nil || fresh != before {
		return fresh, nil, errors.Join(errors.New("Spoof original runtime changed before start"), err)
	}
	if before.RuntimeReady {
		if !link.Spoof.ManageIngress || before.FirewallReady {
			return before, func(context.Context) error { return nil }, nil
		}
		undo, err := ensureIngress(ctx, link)
		if err != nil {
			return before, undo, err
		}
		after, err := h.Inspect(ctx, link)
		if err != nil || !sameHelper(before, after) {
			return after, nil, errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		return after, undo, nil
	}
	// Runtime and ingress have separate deltas. Never call ordinary Stop
	// from this rollback: that would remove pre-existing owned INPUT rules.
	started, runtimeUndo, err := h.helperLifecycle().startOwned(ctx, link, before)
	if err != nil {
		return started, runtimeUndo, err
	}
	ingressUndo, err := ensureIngress(ctx, link)
	undo := func(c context.Context) error {
		var ingressErr, runtimeErr error
		if ingressUndo != nil {
			ingressErr = ingressUndo(c)
		}
		if runtimeUndo != nil {
			runtimeErr = runtimeUndo(c)
		}
		return errors.Join(ingressErr, runtimeErr)
	}
	if err != nil {
		return started, undo, err
	}
	after, err := h.Inspect(ctx, link)
	if err != nil || !sameHelper(started, after) {
		return after, nil, errors.Join(core.ErrIndeterminateHostEffect, err)
	}
	return after, undo, nil
}

func (h *Host) Stop(ctx context.Context, link domain.Link) (core.Rollback, error) {
	before, err := h.Inspect(ctx, link)
	if err != nil {
		return nil, err
	}
	return h.StopObserved(ctx, link, before)
}

func (h *Host) StopObserved(ctx context.Context, link domain.Link, before spoofbackend.HostObservation) (core.Rollback, error) {
	now, err := h.Inspect(ctx, link)
	if err != nil || now != before {
		return nil, errors.Join(errors.New("Spoof original runtime changed before stop"), err)
	}
	if helperVacant(before) && !before.FirewallExists {
		return func(context.Context) error { return nil }, nil
	}
	if before.UnitExists && !before.UnitOwned || before.InterfaceExists && !before.InterfaceOwned ||
		before.InterfaceExists && !before.UnitExists {
		return nil, errors.New("Spoof cannot stop unverified original helper/TUN")
	}
	if before.UnitExists {
		if err := h.Preflight(ctx, link, true); err != nil {
			return nil, err
		}
	}
	var runtimeUndo, ingressUndo core.Rollback
	undo := func(c context.Context) error {
		var runtimeErr, ingressErr error
		// Restore only the previously observed runtime and exact ingress
		// delta, not a freshly planned firewall policy.
		if runtimeUndo != nil {
			runtimeErr = runtimeUndo(c)
		}
		if ingressUndo != nil {
			ingressErr = ingressUndo(c)
		}
		return errors.Join(runtimeErr, ingressErr)
	}
	if before.UnitExists {
		runtimeUndo, err = h.helperLifecycle().stopOwned(ctx, link, before)
		if err != nil {
			if errors.Is(err, core.ErrIndeterminateHostEffect) {
				return nil, err
			}
			return undo, err
		}
	}
	if before.FirewallExists {
		ingressUndo, err = removeIngress(ctx, link)
		if err != nil {
			return undo, fmt.Errorf("Spoof helper stopped but managed ingress removal failed: %w", err)
		}
	}
	return undo, nil
}

var _ spoofbackend.Host = (*Host)(nil)
