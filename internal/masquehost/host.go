// Package masquehost is the fixed production host adapter for the optional
// MASQUE provider. It never creates its own Link/State Engine, uses only
// canonical per-Link identities, and never changes default routes or firewall.
package masquehost

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostaddress"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

type Host struct {
	root       string
	executable string
}

func New(root, executable string) (*Host, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" ||
		!filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return nil, errors.New("MASQUE host requires canonical State root and STL executable")
	}
	return &Host{root: root, executable: executable}, nil
}

func unitName(id domain.LinkID) string        { return "simple-tun-link-masque-" + string(id) + ".service" }
func unitDescription(id domain.LinkID) string { return "STL-MASQUE-MANAGED-" + string(id) }

func (h *Host) run(ctx context.Context, tool string, args ...string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("MASQUE host operation cancelled")
	}
	path := ""
	switch tool {
	case "systemctl", "journalctl":
		path = "/usr/bin/" + tool
	case "ip":
		// On usrmerged Debian/Ubuntu, /usr/sbin/ip is a symlink to
		// /usr/bin/ip. Use the canonical root-owned regular executable;
		// never weaken no-symlink runtime admission.
		path = "/usr/bin/ip"
	default:
		return nil, errors.New("invalid MASQUE local host command")
	}
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0o022 != 0 || stat.Mode().Perm()&0o111 == 0 {
		return nil, errors.New("MASQUE trusted host tool unavailable")
	}
	bound, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bound, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = time.Second
	limited := &boundedBuffer{limit: 64 << 10}
	stderr := &boundedBuffer{limit: 8 << 10}
	cmd.Stdout = limited
	cmd.Stderr = stderr
	err = cmd.Run()
	if limited.overflow || stderr.overflow {
		return nil, errors.New("MASQUE host command output exceeded safe diagnostics bound")
	}
	if err != nil {
		// CLI stdout/stderr can contain external actor, file and credential
		// context. Keep errors classified without revealing raw payloads.
		if bound.Err() != nil {
			return nil, fmt.Errorf("MASQUE %s command timed out: %w", tool, bound.Err())
		}
		var code *exec.ExitError
		if errors.As(err, &code) {
			return nil, fmt.Errorf("MASQUE %s command returned exit %d", tool, code.ExitCode())
		}
		return nil, fmt.Errorf("MASQUE %s command failed: %w", tool, err)
	}
	return limited.Bytes(), nil
}

type boundedBuffer struct {
	value    []byte
	limit    int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remain := b.limit - len(b.value); remain < len(p) {
		b.overflow = true
		if remain > 0 {
			b.value = append(b.value, p[:remain]...)
		}
	} else {
		b.value = append(b.value, p...)
	}
	return n, nil
}
func (b *boundedBuffer) Bytes() []byte { return append([]byte(nil), b.value...) }

func parseUnitProperties(raw []byte) (map[string]string, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("incomplete MASQUE systemd property report")
	}
	v := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return nil, errors.New("invalid MASQUE systemd property report")
		}
		if _, exists := v[key]; exists {
			return nil, errors.New("duplicate MASQUE systemd property")
		}
		v[key] = value
	}
	return v, nil
}

func (h *Host) unitProperties(ctx context.Context, link domain.Link) (map[string]string, error) {
	raw, err := h.run(ctx, "systemctl", "--system", "show", unitName(link.ID),
		"--property="+masqueUnitProperties,
		"--no-pager", "--all")
	if err != nil {
		return nil, err
	}
	return parseUnitProperties(raw)
}

func (h *Host) inspectTun(ctx context.Context, link domain.Link) (exists, owned bool, index int, address netip.Prefix, route bool, err error) {
	name, err := masque.AgentInterfaceName(link.ID)
	if err != nil {
		return false, false, 0, netip.Prefix{}, false, err
	}
	ifacePath := filepath.Join("/sys/class/net", name)
	_, err = os.Lstat(ifacePath)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, 0, netip.Prefix{}, false, nil
	}
	if err != nil {
		return false, false, 0, netip.Prefix{}, false, err
	}
	exists = true
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return true, false, 0, netip.Prefix{}, false, err
	}
	index = iface.Index
	alias, err := os.ReadFile(filepath.Join(ifacePath, "ifalias"))
	if err != nil {
		return true, false, index, netip.Prefix{}, false, err
	}
	owned = strings.TrimSpace(string(alias)) == "stl:masque:"+string(link.ID)
	addrs, err := iface.Addrs()
	if err != nil {
		return true, owned, index, netip.Prefix{}, false, err
	}
	seen := 0
	for _, a := range addrs {
		prefix, parseErr := netip.ParsePrefix(a.String())
		if parseErr != nil || (prefix.Addr().Is6() && !prefix.Addr().IsLinkLocalUnicast()) {
			return true, owned, index, address, false, nil
		}
		if prefix.Addr().Is4() {
			address = prefix
			seen++
		}
	}
	if seen != 1 {
		return true, owned, index, address, false, nil
	}
	// A host-wide table route cannot be assumed from a matching alias.
	raw, err := h.run(ctx, "ip", "-4", "-json", "route", "get", link.Addresses.Peer.Addr().String())
	if err != nil {
		return true, owned, index, address, false, err
	}
	var v []struct {
		Dev       string `json:"dev"`
		Source    string `json:"prefsrc"`
		AltSource string `json:"src"`
	}
	if json.Unmarshal(raw, &v) != nil || len(v) != 1 {
		return true, owned, index, address, false, errors.New("MASQUE exact private peer route inventory invalid")
	}
	src := v[0].Source
	if src == "" {
		src = v[0].AltSource
	}
	route = iface.Flags&net.FlagUp != 0 && v[0].Dev == name && src == link.Addresses.Local.Addr().String()
	return true, owned, index, address, route, nil
}

func (h *Host) Inspect(ctx context.Context, link domain.Link) (masquebackend.HostObservation, error) {
	if link.Backend != domain.BackendMASQUE || link.Validate() != nil {
		return masquebackend.HostObservation{}, errors.New("invalid MASQUE host Link")
	}
	out, pin, err := h.observeRuntime(ctx, link)
	pin.Close()
	return out, err
}

// VerifyLocalUnderlay checks a physical source against the actual local
// interface inventory without changing host state. Call it before staging
// receiver secrets and again under the Engine Link lock.
// A match establishes local assignment, not peer identity or reachability.
func VerifyLocalUnderlay(ip netip.Addr) error {
	if !ip.IsValid() {
		return errors.New("MASQUE physical source invalid")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return errors.New("MASQUE local physical interface inventory unavailable")
	}
	found := 0
	for _, nic := range interfaces {
		addrs, listErr := nic.Addrs()
		if listErr != nil {
			return errors.New("MASQUE local physical address inventory incomplete")
		}
		for _, address := range addrs {
			prefix, parseErr := netip.ParsePrefix(address.String())
			if parseErr == nil && prefix.Addr() == ip {
				found++
			}
		}
	}
	if found == 0 {
		return fmt.Errorf("MASQUE physical source address not assigned to this host: %w", &hostaddress.MissingAddress{Address: ip})
	}
	if found != 1 {
		return fmt.Errorf("MASQUE physical source address not uniquely assigned to this host: %w", hostaddress.ErrAmbiguous)
	}
	return nil
}

func (h *Host) Preflight(ctx context.Context, link domain.Link, removing bool) error {
	if h == nil || os.Geteuid() != 0 || link.Backend != domain.BackendMASQUE || link.Validate() != nil {
		return errors.New("MASQUE host root/Link admission failed")
	}
	pidOne, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(pidOne) != "systemd\n" {
		return errors.New("MASQUE requires the host systemd manager (no alternate service takeover)")
	}
	if err := systemdunit.SystemBusAvailable(); err != nil {
		return err
	}
	if _, _, err = h.inspectMaterial(link); err != nil {
		return err
	}
	if !removing {
		if err = VerifyLocalUnderlay(link.Underlay.Local); err != nil {
			return err
		}
	}
	exe, err := os.Stat(h.executable)
	if err != nil || !exe.Mode().IsRegular() || exe.Mode().Perm()&0o022 != 0 || exe.Mode().Perm()&0o111 == 0 {
		return errors.New("MASQUE STL executable is not an attested installed regular file")
	}
	if !removing && link.MASQUE.Role == "listen" {
		// A foreign listener is not an available socket even if no matching
		// STL transient unit exists. Actual binding is rechecked by service.
	}
	return ctx.Err()
}

// A newly opened TUN exists briefly before the agent can set its exact
// owner alias and private /32 route. Only while the expected ORIGINAL owned
// service is running may this state be re-observed; it is never accepted as
// a completed Link or silently adopted. Any lasting unowned TUN still blocks
// the operation and requires explicit owner-aware recovery.
func provisionalMASQUEAgentTun(observed masquebackend.HostObservation) bool {
	return observed.UnitExists && observed.UnitOwned && observed.UnitActive &&
		observed.InterfaceExists && !observed.InterfaceOwned
}

func vacant(o masquebackend.HostObservation) bool {
	return !o.UnitExists && !o.InterfaceExists && !o.UnitActive
}

// The referenced lifecycle phases are shared by the native adapter and
// deterministic observation-boundary tests. Only Start/Stop acquire the
// production lease and supply the native observers.
type referencedUnit interface {
	Job(context.Context, string) error
	Create(context.Context, systemdunit.TransientService) error
	Check(context.Context) error
	Release(context.Context) error
}

type inspectRuntime func(context.Context, domain.Link) (masquebackend.HostObservation, error)
type observePinnedRuntime func(context.Context, domain.Link) (masquebackend.HostObservation, *systemdunit.ProcessPin, error)

// Preserve only the authored freshness diagnosis, never the raw observer
// cause. A verified identity mismatch retains the existing generic refusal.
func definitionObservationFailure(detail string, cause error) error {
	if errors.Is(cause, systemdunit.ErrDefinitionReloadUnverified) {
		return fmt.Errorf("%s: %w", detail, systemdunit.ErrDefinitionReloadUnverified)
	}
	return errors.New(detail)
}

// Start owns the system manager connection for one bounded
// mutation and its readbacks. A process pidfd is only a lifetime witness;
// it cannot prevent a unit from being garbage collected and recreated.
func (h *Host) Start(ctx context.Context, link domain.Link, expected masquebackend.HostObservation) (masquebackend.HostObservation, core.Rollback, error) {
	fail := func(err error) (masquebackend.HostObservation, core.Rollback, error) {
		return masquebackend.HostObservation{}, nil, err
	}
	if err := h.Preflight(ctx, link, false); err != nil {
		return fail(err)
	}
	op, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	lease, err := systemdunit.OpenUnitLease(op, unitName(link.ID))
	if err != nil {
		return fail(err)
	}
	defer lease.Close()
	if expected.UnitExists {
		if err := lease.RefExisting(op); err != nil {
			return fail(err)
		}
	}
	return h.startReferenced(op, link, expected, lease, h.Inspect)
}

func (h *Host) startReferenced(op context.Context, link domain.Link, expected masquebackend.HostObservation, lease referencedUnit, inspect inspectRuntime) (masquebackend.HostObservation, core.Rollback, error) {
	fail := func(err error) (masquebackend.HostObservation, core.Rollback, error) {
		return masquebackend.HostObservation{}, nil, err
	}
	uncertain := func(err error) (masquebackend.HostObservation, core.Rollback, error) {
		return fail(errors.Join(err, core.ErrIndeterminateHostEffect))
	}
	// For an existing unit, observe under the reference; for vacancy,
	// StartTransientUnit itself exclusively creates and pins the owner.
	before, err := inspect(op, link)
	if err != nil || !before.SameRuntime(expected) {
		return fail(definitionObservationFailure("MASQUE original host generation changed before start", err))
	}
	if before.RuntimeReady && before.MatchesTXQueue(link.TXQueue) && before.MatchesMTU(link) {
		if err := lease.Release(op); err != nil {
			return fail(err)
		}
		return before, func(context.Context) error { return nil }, nil
	}
	if before.InterfaceExists || before.UnitExists && (!before.UnitOwned ||
		(before.UnitState != "inactive/dead" && before.UnitState != "failed/failed")) || before.UnitActive {
		return fail(errors.New("MASQUE existing host effect cannot be adopted or replaced"))
	}
	generation := before.UnitGeneration
	if before.UnitExists {
		// Start, not name-scoped Restart: an intervening activation of
		// the SAME referenced service is not torn down by this request.
		err = lease.Job(op, "Start")
	} else {
		args, argsErr := h.helperArgs(link)
		if argsErr != nil {
			return fail(argsErr)
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return fail(err)
		}
		generation = hex.EncodeToString(nonce[:])
		err = lease.Create(op, systemdunit.TransientService{
			Description: unitDescription(link.ID) + " " + generation,
			Executable:  h.executable, Args: args, RestartDelay: 3 * time.Second,
		})
	}
	if err != nil {
		return uncertain(fmt.Errorf("MASQUE scoped start effect unverified: %w", err))
	}
	wait, stopWait := context.WithTimeout(op, 10*time.Second)
	defer stopWait()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := lease.Check(wait); err != nil {
			return uncertain(err)
		}
		now, e := inspect(wait, link)
		lastErr = e
		if e == nil && (!now.UnitExists || !now.UnitOwned || now.UnitGeneration != generation) {
			return uncertain(errors.New("MASQUE started unit owner changed"))
		}
		if e == nil && now.RuntimeReady && now.MatchesTXQueue(link.TXQueue) && now.MatchesMTU(link) &&
			(link.MASQUE.MTUTuning == (domain.MASQUEMTUTuning{}) || now.MTUBytes == link.MASQUERuntimeMTU()) {
			if err := lease.Release(wait); err != nil {
				return uncertain(err)
			}
			return now, func(c context.Context) error {
				_, stopErr := h.Stop(c, link, now)
				return stopErr
			}, nil
		}
		if e == nil && now.InterfaceExists && !now.InterfaceOwned && !provisionalMASQUEAgentTun(now) {
			return uncertain(errors.New("MASQUE start observed foreign runtime"))
		}
		select {
		case <-wait.Done():
			return uncertain(fmt.Errorf("MASQUE start did not prove ready referenced unit/TUN: %w", errors.Join(lastErr, wait.Err())))
		case <-ticker.C:
		}
	}
}

func (h *Host) Stop(ctx context.Context, link domain.Link, expected masquebackend.HostObservation) (core.Rollback, error) {
	if err := h.Preflight(ctx, link, true); err != nil {
		return nil, err
	}
	// The no-effect case does not acquire or mutate a unit by name.
	if vacant(expected) {
		observed, err := h.Inspect(ctx, link)
		if err != nil || !observed.SameRuntime(expected) {
			return nil, errors.New("MASQUE host vacancy changed before stop")
		}
		return func(context.Context) error { return nil }, nil
	}
	op, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	lease, err := systemdunit.OpenUnitLease(op, unitName(link.ID))
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	if err := lease.RefExisting(op); err != nil {
		return nil, err
	}
	return h.stopReferenced(op, link, expected, lease, h.observeRuntime, h.Inspect)
}

func (h *Host) stopReferenced(op context.Context, link domain.Link, expected masquebackend.HostObservation, lease referencedUnit, observe observePinnedRuntime, inspect inspectRuntime) (core.Rollback, error) {
	prior, pin, err := observe(op, link)
	defer pin.Close()
	if err != nil || !prior.SameRuntime(expected) {
		return nil, definitionObservationFailure("MASQUE original host generation changed before stop", err)
	}
	if !prior.UnitOwned || prior.InterfaceExists && !prior.InterfaceOwned ||
		(prior.UnitActive && (pin == nil || !pin.Alive())) ||
		(!prior.UnitActive && prior.UnitState != "inactive/dead" && prior.UnitState != "failed/failed") {
		return nil, errors.New("MASQUE stop cannot prove original service/interface identity")
	}
	// This job addresses the referenced definition. The same unit may
	// auto-restart after the last process observation; that is the same
	// owner, not permission to resolve a replacement unit name.
	if err := lease.Job(op, "Stop"); err != nil {
		return nil, fmt.Errorf("MASQUE scoped stop effect unverified: %w", errors.Join(err, core.ErrIndeterminateHostEffect))
	}
	current, err := inspect(op, link)
	if err != nil || !current.UnitExists || !current.UnitOwned || current.UnitGeneration != prior.UnitGeneration ||
		current.UnitActive || current.ProcessID != 0 || current.InterfaceExists ||
		(current.UnitState != "inactive/dead" && current.UnitState != "failed/failed") {
		return nil, fmt.Errorf("MASQUE referenced stop did not prove original unit quiescence: %w", errors.Join(err, core.ErrIndeterminateHostEffect))
	}
	if pin != nil {
		gone, err := pin.Exited()
		if err != nil || !gone {
			return nil, errors.Join(errors.New("MASQUE original process exit unverified"), err, core.ErrIndeterminateHostEffect)
		}
	}
	// The exact successful Stop job and quiescent owner were verified
	// while still referenced. Release permits normal transient GC.
	if err := lease.Release(op); err != nil {
		return nil, errors.Join(err, core.ErrIndeterminateHostEffect)
	}
	wait, stopWait := context.WithTimeout(op, 10*time.Second)
	defer stopWait()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var reloadCause error
	for {
		current, e := inspect(wait, link)
		// A later failed read cannot disprove established freshness
		// ambiguity. Clear the hint only on a complete successful
		// observation; the existing replacement and vacancy paths win.
		if e == nil {
			reloadCause = nil
		} else if errors.Is(e, systemdunit.ErrDefinitionReloadUnverified) {
			reloadCause = systemdunit.ErrDefinitionReloadUnverified
		}
		if e == nil && vacant(current) {
			return func(c context.Context) error {
				fresh, err := h.Inspect(c, link)
				if err != nil || !vacant(fresh) {
					return errors.Join(errors.New("MASQUE stop compensation vacancy changed"), err, core.ErrIndeterminateHostEffect)
				}
				if !prior.UnitActive {
					return nil
				}
				_, _, err = h.Start(c, link, fresh)
				return err
			}, nil
		}
		if e == nil && (current.UnitExists && (!current.UnitOwned || current.UnitGeneration != prior.UnitGeneration || current.UnitActive) || current.InterfaceExists) {
			return nil, errors.Join(errors.New("MASQUE replacement observed after referenced stop"), core.ErrIndeterminateHostEffect)
		}
		select {
		case <-wait.Done():
			return nil, fmt.Errorf("MASQUE stopped unit collection unverified: %w", errors.Join(wait.Err(), core.ErrIndeterminateHostEffect, reloadCause))
		case <-ticker.C:
		}
	}
}

var _ masquebackend.Host = (*Host)(nil)
