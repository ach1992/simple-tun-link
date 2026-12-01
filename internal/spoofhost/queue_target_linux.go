//go:build linux

package spoofhost

import (
	"context"
	"errors"
	"strconv"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

// ObserveQueueTarget does not alter the existing Spoof service lifecycle.
// A new live queue mutation must prove the real helper-owned TUN, including
// exact argv/executable, PID lifetime, network namespace, cgroup and fd.
func (h *Host) ObserveQueueTarget(ctx context.Context, link domain.Link) (core.LocalActivation, error) {
	unknown := core.LocalActivation{State: "unknown"}
	before, err := h.Inspect(ctx, link)
	if err != nil {
		return unknown, err
	}
	if !before.RuntimeReady || !before.UnitOwned || !before.UnitActive || !before.InterfaceOwned || before.InterfaceIndex <= 0 {
		return unknown, errors.New("Spoof original local queue target not ready")
	}
	path, err := configPath(h.root, link.ID)
	if err != nil {
		return unknown, err
	}
	args := []string{"spoof-helper", "--config", path}
	unit := UnitName(link.ID)
	var invocation, started string
	verifyUnit := func() error {
		raw, err := h.run(ctx, "systemctl", "--system", "show", unit, "--property=Id,LoadState,Transient,FragmentPath,Description,ActiveState,SubState,MainPID,ExecMainPID,InvocationID,ExecMainStartTimestampMonotonic,ControlGroup,ExecStart,ExecStartEx", "--no-pager", "--all")
		if err != nil {
			return err
		}
		props, err := parseProperties(raw)
		if err != nil {
			return err
		}
		if props["Id"] != unit || props["LoadState"] != "loaded" || props["Transient"] != "yes" ||
			props["FragmentPath"] != "/run/systemd/transient/"+unit || props["Description"] != unitDescription(link.ID) ||
			props["ControlGroup"] != "/system.slice/"+unit ||
			props["ActiveState"] != "active" || props["SubState"] != "running" ||
			props["MainPID"] != strconv.Itoa(before.HelperPID) || props["ExecMainPID"] != props["MainPID"] ||
			props["InvocationID"] == "" || props["ExecMainStartTimestampMonotonic"] == "" ||
			props["ExecMainStartTimestampMonotonic"] == "0" ||
			!systemdunit.MatchesExecStart(props["ExecStart"], h.executable, args, false) ||
			!systemdunit.MatchesExecStart(props["ExecStartEx"], h.executable, args, true) {
			return errors.New("Spoof exact transient helper definition unverified")
		}
		if invocation != "" && (invocation != props["InvocationID"] || started != props["ExecMainStartTimestampMonotonic"]) {
			return errors.New("Spoof original helper invocation changed")
		}
		invocation, started = props["InvocationID"], props["ExecMainStartTimestampMonotonic"]
		return nil
	}
	if err := verifyUnit(); err != nil {
		return unknown, err
	}
	pin, err := systemdunit.PinHelperProcess(before.HelperPID, h.executable, args, "/system.slice/"+unit)
	if err != nil {
		return unknown, err
	}
	defer pin.Close()
	name, err := carrier.TunnelName(link.ID)
	if err != nil {
		return unknown, err
	}
	owned, err := linux.ProcessOwnsExclusiveTUN(before.HelperPID, name, before.InterfaceIndex)
	if err != nil || !owned {
		return unknown, errors.Join(errors.New("Spoof helper does not own the original TUN descriptor"), err)
	}
	after, err := h.Inspect(ctx, link)
	if err != nil || after != before || !pin.Alive() {
		return unknown, errors.Join(errors.New("Spoof original helper/TUN changed during queue observation"), err)
	}
	if err := verifyUnit(); err != nil {
		return unknown, err
	}
	if !pin.Alive() {
		return unknown, errors.New("Spoof helper exited during queue observation")
	}
	return core.LocalActivation{State: "up", IfIndex: before.InterfaceIndex}, nil
}
