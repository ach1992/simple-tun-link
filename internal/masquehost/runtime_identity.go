package masquehost

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
	"golang.org/x/sys/unix"
)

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
		"UnitFileState": "transient", "Type": "exec",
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
	if err := systemdunit.VerifyDefinitionReloadStatus(data["NeedDaemonReload"]); err != nil {
		if errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
			return true, false, false, err
		}
		return true, false, false, nil
	}
	return true, true, active, nil
}

func (h *Host) pinProcess(link domain.Link, props map[string]string) (*systemdunit.ProcessPin, error) {
	pid, _ := strconv.Atoi(props["MainPID"])
	args, err := h.helperArgs(link)
	if err != nil {
		return nil, err
	}
	return systemdunit.PinHelperProcess(pid, h.executable, args, props["ControlGroup"])
}

// Retain the process pin until the caller finishes its observation or scoped
// stop. A manager invocation, process and TUN must agree across readbacks.
func (h *Host) observeRuntime(ctx context.Context, link domain.Link) (out masquebackend.HostObservation, pin *systemdunit.ProcessPin, result error) {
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
			out.InterfaceOwned, err = linux.ProcessOwnsExclusiveTUN(out.ProcessID, name, out.InterfaceIndex)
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
	if err != nil || !maps.Equal(props, again) || (pin != nil && !pin.Alive()) {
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
		owned, reason, err := linux.ObserveProcessExclusiveTUN(out.ProcessID, name, index)
		// Keep the same refusal and short-circuit order. Report the failed
		// predicate rather than private process paths or raw native output.
		switch {
		case err != nil:
			return out, pin, fmt.Errorf("MASQUE original TUN/process ownership unverified: %s", reason)
		case !alias:
			return out, pin, errors.New("MASQUE original TUN/process ownership unverified: interface_alias_changed")
		case !owned:
			return out, pin, fmt.Errorf("MASQUE original TUN/process ownership unverified: %s", reason)
		default:
			if reason := processLifetimeFailure(pin.Exited()); reason != "" {
				return out, pin, fmt.Errorf("MASQUE original TUN/process ownership unverified: %s", reason)
			}
		}
	}
	return out, pin, nil
}

// Exited reports both a lifetime witness and whether that witness is
// available. An unsuccessful observation is not proof of process exit.
func processLifetimeFailure(exited bool, err error) string {
	if err != nil {
		return "pinned_process_lifetime_unverified"
	}
	if exited {
		return "pinned_process_exited"
	}
	return ""
}
