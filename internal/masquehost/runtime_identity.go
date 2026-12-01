package masquehost

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
	"golang.org/x/sys/unix"
)

// Runtime observation is scoped to one manager invocation and its live
// process. The pin stays open across the selected Stop dispatch. The kernel
// releases a nonpersistent TUN when its last queue descriptor closes.
type runtimePin struct{ fd int }

func (p *runtimePin) Close() {
	if p != nil && p.fd >= 0 {
		_ = unix.Close(p.fd)
		p.fd = -1
	}
}

func (p *runtimePin) exited() (bool, error) {
	if p == nil || p.fd < 0 {
		return false, errors.New("MASQUE original process pin unavailable")
	}
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if err != nil || n > 1 || fds[0].Revents & ^int16(unix.POLLIN|unix.POLLHUP) != 0 {
		return false, errors.New("MASQUE process lifetime unverified")
	}
	return n == 1 && fds[0].Revents&int16(unix.POLLIN|unix.POLLHUP) != 0, nil
}

func (p *runtimePin) alive() bool {
	exited, err := p.exited()
	return err == nil && !exited
}

const masqueUnitProperties = "Id,Names,LoadState,Transient,FragmentPath,Description,ActiveState,SubState,MainPID,ExecMainPID,ExecMainStartTimestampMonotonic,ExecStart,ExecStartEx,ControlGroup,InvocationID,NRestarts,Result,ExecMainCode,ExecMainStatus,UnitFileState,NeedDaemonReload,DropInPaths,SourcePath,Type,Restart,CollectMode,KillMode,NoNewPrivileges,UMask,User,Group,PrivateNetwork,NetworkNamespacePath,RootDirectory,RootImage,RemainAfterExit,OnFailure,OnSuccess,Upholds,UpheldBy,TriggeredBy,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecStop,ExecStopPost"

// New transient definitions carry a nonsecret random owner generation.
// It survives manager-driven helper reincarnations but not a new creation.
// For an older installed definition use its original root-owned fragment
// identity, without requiring an operator to remove or recreate active Links.
func unitGenerationDescription(id domain.LinkID, description string) (string, bool) {
	base := unitDescription(id)
	if description == base {
		return "", true
	}
	generation, ok := strings.CutPrefix(description, base+" ")
	return generation, ok && sessionInvocationID(generation)
}

func ownerGeneration(link domain.Link, props map[string]string) (string, error) {
	generation, ok := unitGenerationDescription(link.ID, props["Description"])
	if !ok {
		return "", errors.New("MASQUE transient definition generation invalid")
	}
	if generation != "" {
		return generation, nil
	}
	var st unix.Stat_t
	if unix.Lstat(props["FragmentPath"], &st) != nil || st.Uid != 0 ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o022 != 0 {
		return "", errors.New("MASQUE legacy transient definition identity unverified")
	}
	return fmt.Sprintf("legacy:%d:%d:%d:%d", st.Dev, st.Ino, st.Ctim.Sec, st.Ctim.Nsec), nil
}

func (h *Host) helperArgs(link domain.Link) ([]string, error) {
	dir, err := h.materialPath(link.ID)
	if err != nil {
		return nil, err
	}
	args := []string{"masque-helper", link.MASQUE.Role, "--config", filepath.Join(dir, "agent.json")}
	if link.TXQueue.Managed {
		args = append(args, "--tx-queue-length", strconv.FormatUint(uint64(link.TXQueue.Packets), 10))
	}
	if link.MASQUERuntimeMTU() != link.MASQUEMaterialMTU() {
		args = append(args, "--mtu", strconv.Itoa(link.MASQUERuntimeMTU()))
	}
	return args, nil
}

func (h *Host) verifyUnitProperties(link domain.Link, data map[string]string) (exists, owned, active bool, err error) {
	name := unitName(link.ID)
	if data["LoadState"] == "not-found" {
		// A partially read or contradictory property report is not vacancy.
		for key, value := range map[string]string{"Id": name, "ActiveState": "inactive", "SubState": "dead", "MainPID": "0", "ExecMainPID": "0", "FragmentPath": "", "ControlGroup": "", "Names": name, "Transient": "no"} {
			if got, ok := data[key]; !ok || got != value {
				return false, false, false, fmt.Errorf("MASQUE absent service identity unverified: %s", key)
			}
		}
		// A not-found unit has no command array; managers omit the
		// property instead of printing an empty ExecStart.
		if data["ExecStart"] != "" || data["ExecStartEx"] != "" || data["InvocationID"] != "" {
			return false, false, false, errors.New("MASQUE absent service has contradictory invocation evidence")
		}
		return false, false, false, nil
	}
	args, err := h.helperArgs(link)
	if err != nil {
		return true, false, false, err
	}
	for key, want := range map[string]string{
		"Id": name, "Names": name, "LoadState": "loaded", "Transient": "yes",
		"FragmentPath":  "/run/systemd/transient/" + name,
		"UnitFileState": "transient", "NeedDaemonReload": "no", "Type": "exec",
		"Restart": "on-failure", "CollectMode": "inactive-or-failed", "KillMode": "control-group",
		"NoNewPrivileges": "yes", "UMask": "0077", "PrivateNetwork": "no", "RemainAfterExit": "no",
	} {
		if got, ok := data[key]; !ok || got != want {
			return true, false, false, nil
		}
	}
	if _, ok := unitGenerationDescription(link.ID, data["Description"]); !ok {
		return true, false, false, nil
	}
	for _, key := range []string{"DropInPaths", "SourcePath", "NetworkNamespacePath", "RootDirectory", "RootImage", "OnFailure", "OnSuccess", "Upholds", "UpheldBy", "TriggeredBy", "ExecCondition", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"} {
		if data[key] != "" {
			return true, false, false, nil
		}
	}
	for _, key := range []string{"User", "Group"} {
		if data[key] != "" && data[key] != "root" {
			return true, false, false, nil
		}
	}
	if !systemdunit.MatchesExecStart(data["ExecStart"], h.executable, args, false) ||
		!systemdunit.MatchesExecStart(data["ExecStartEx"], h.executable, args, true) {
		return true, false, false, nil
	}
	active = data["ActiveState"] == "active" && data["SubState"] == "running"
	if active {
		pid, e := strconv.Atoi(data["MainPID"])
		started, se := strconv.ParseUint(data["ExecMainStartTimestampMonotonic"], 10, 64)
		if e != nil || pid <= 1 || strconv.Itoa(pid) != data["MainPID"] || data["ExecMainPID"] != data["MainPID"] ||
			se != nil || started == 0 || !sessionInvocationID(data["InvocationID"]) ||
			data["ControlGroup"] != "/system.slice/"+name {
			return true, false, false, errors.New("MASQUE active service invocation unverified")
		}
	}
	return true, true, active, nil
}

// The canonical installer atomically replaces stl. A still-running original
// invocation can hold the now-unlinked inode of that exact root-owned path.
// Do not strand such a Link after Update. Its unit, argv, cgroup, invocation
// and TUN ownership must still independently agree; a different live path or
// a linked foreign executable is never accepted.
func matchesRunningExecutable(path, livePath string, live, installed unix.Stat_t) bool {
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

func (h *Host) pinProcess(link domain.Link, props map[string]string) (*runtimePin, error) {
	pid, _ := strconv.Atoi(props["MainPID"])
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, errors.New("MASQUE live process cannot be pinned")
	}
	pin := &runtimePin{fd: fd}
	ok := false
	defer func() {
		if !ok {
			pin.Close()
		}
	}()
	prefix := filepath.Join("/proc", strconv.Itoa(pid))
	args, err := h.helperArgs(link)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(prefix + "/cmdline")
	if err != nil || len(raw) == 0 || raw[len(raw)-1] != 0 ||
		!slices.Equal(strings.Split(string(raw[:len(raw)-1]), "\x00"), append([]string{h.executable}, args...)) {
		return nil, errors.New("MASQUE live process command differs")
	}
	var exe, expected, proc unix.Stat_t
	exePath, pathErr := os.Readlink(prefix + "/exe")
	if pathErr != nil || unix.Stat(prefix+"/exe", &exe) != nil || unix.Stat(h.executable, &expected) != nil ||
		unix.Stat(prefix, &proc) != nil || proc.Uid != 0 ||
		!matchesRunningExecutable(h.executable, exePath, exe, expected) {
		return nil, errors.New("MASQUE original executable identity unverified")
	}
	netns, err := os.Readlink(prefix + "/ns/net")
	local, localErr := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || localErr != nil || netns != local {
		return nil, errors.New("MASQUE process network namespace differs")
	}
	cgroups, err := os.ReadFile(prefix + "/cgroup")
	if err != nil {
		return nil, errors.New("MASQUE process cgroup unavailable")
	}
	matches := 0
	for _, line := range strings.Split(strings.TrimSpace(string(cgroups)), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			return nil, errors.New("MASQUE process cgroup report invalid")
		}
		if fields[0] == "0" && fields[1] == "" || fields[1] == "name=systemd" {
			if fields[2] != props["ControlGroup"] {
				return nil, errors.New("MASQUE process cgroup differs")
			}
			matches++
		}
	}
	if matches != 1 || !pin.alive() {
		return nil, errors.New("MASQUE process generation changed")
	}
	ok = true
	return pin, nil
}

func tunFDInfoMatches(raw []byte, name string) bool {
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
func processOwnsTun(pid int, name string, index int) (bool, error) {
	var device unix.Stat_t
	if unix.Stat("/dev/net/tun", &device) != nil || device.Mode&unix.S_IFMT != unix.S_IFCHR {
		return false, errors.New("MASQUE TUN device identity unavailable")
	}
	base := filepath.Join("/proc", strconv.Itoa(pid))
	entries, err := os.ReadDir(base + "/fd")
	if err != nil {
		return false, err
	}
	found := 0
	for _, entry := range entries {
		var fd unix.Stat_t
		err := unix.Stat(filepath.Join(base, "fd", entry.Name()), &fd)
		if errors.Is(err, unix.ENOENT) {
			continue // unrelated descriptor closed during observation
		}
		if err != nil {
			return false, err
		}
		if fd.Mode&unix.S_IFMT != unix.S_IFCHR || fd.Rdev != device.Rdev {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(base, "fdinfo", entry.Name()))
		if err != nil {
			return false, err
		}
		if tunFDInfoMatches(raw, name) {
			found++
		}
	}
	flagsRaw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "tun_flags"))
	if err != nil {
		return false, nil // not a Linux TUN/TAP object
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(string(flagsRaw)), 0, 32)
	if err != nil || flags&unix.IFF_TUN == 0 || flags&unix.IFF_TAP != 0 || flags&(unix.IFF_PERSIST|unix.IFF_MULTI_QUEUE) != 0 {
		return false, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index != index {
		return false, errors.New("MASQUE TUN generation changed during observation")
	}
	return found > 0, nil
}

// Retain the process pin until the caller finishes its observation or scoped
// stop. A manager invocation, process and TUN must agree across readbacks.
func (h *Host) observeRuntime(ctx context.Context, link domain.Link) (out masquebackend.HostObservation, pin *runtimePin, result error) {
	defer func() {
		if result != nil && pin != nil {
			pin.Close()
			pin = nil
		}
	}()
	props, err := h.unitProperties(ctx, link)
	if err != nil {
		return out, nil, err
	}
	out.UnitExists, out.UnitOwned, out.UnitActive, err = h.verifyUnitProperties(link, props)
	if err != nil {
		return out, nil, err
	}
	if out.UnitExists {
		out.UnitState = props["ActiveState"] + "/" + props["SubState"]
		out.InvocationID = props["InvocationID"]
		out.ProcessID, _ = strconv.Atoi(props["MainPID"])
		out.StartMonotonic, _ = strconv.ParseUint(props["ExecMainStartTimestampMonotonic"], 10, 64)
	}
	if out.UnitOwned {
		out.UnitGeneration, err = ownerGeneration(link, props)
		if err != nil {
			return out, nil, err
		}
	}
	if out.UnitOwned && out.UnitActive {
		pin, err = h.pinProcess(link, props)
		if err != nil {
			return out, nil, err
		}
	}
	out.InterfaceExists, out.InterfaceOwned, out.InterfaceIndex, out.LocalAddress, out.PeerRoute, err = h.inspectTun(ctx, link)
	if err != nil {
		return out, pin, err
	}
	name, _ := masque.AgentInterfaceName(link.ID)
	if out.InterfaceOwned {
		out.InterfaceOwned = false
		if pin != nil {
			out.InterfaceOwned, err = processOwnsTun(out.ProcessID, name, out.InterfaceIndex)
			if err != nil {
				return out, pin, err
			}
		}
	}
	if out.UnitActive && out.UnitOwned && out.InterfaceOwned && out.PeerRoute && out.LocalAddress == link.Addresses.Local {
		_, _, materialErr := h.inspectMaterial(link)
		out.RuntimeReady = materialErr == nil
	}
	again, err := h.unitProperties(ctx, link)
	if err != nil || !maps.Equal(props, again) || (pin != nil && !pin.alive()) {
		return out, pin, errors.New("MASQUE original service changed during observation")
	}
	if out.UnitOwned {
		generation, err := ownerGeneration(link, again)
		if err != nil || generation != out.UnitGeneration {
			return out, pin, errors.New("MASQUE transient definition generation changed")
		}
	}
	exists, alias, index, address, route, err := h.inspectTun(ctx, link)
	if err != nil || exists != out.InterfaceExists || index != out.InterfaceIndex || address != out.LocalAddress || route != out.PeerRoute {
		return out, pin, errors.New("MASQUE original TUN changed during observation")
	}
	if out.InterfaceOwned {
		iface, mtuErr := net.InterfaceByIndex(index)
		if mtuErr == nil && iface.Name == name {
			out.MTUBytes = iface.MTU
		}
		packets, queueErr := linux.ReadLinkTXQueueByIndex(ctx, index)
		out.TXQueueKnown = queueErr == nil
		if out.TXQueueKnown {
			out.TXQueuePackets = packets
		}
		owned, err := processOwnsTun(out.ProcessID, name, index)
		if err != nil || !alias || !owned || !pin.alive() {
			return out, pin, errors.New("MASQUE original TUN/process ownership changed")
		}
	}
	return out, pin, nil
}
