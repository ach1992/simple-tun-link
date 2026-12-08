//go:build linux

package spoofhost

import (
	"context"
	"errors"
	"strconv"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

// ObserveQueueTarget shares the exact local attachment witness. Queue
// mutation still requires a live, owned TUN, not merely a vacant runtime.
func (h *Host) ObserveQueueTarget(ctx context.Context, link domain.Link) (core.LocalActivation, error) {
	before, err := h.Inspect(ctx, link)
	if err != nil {
		return core.LocalActivation{State: "unknown"}, stlerr.WithInitiatingFailure(err, "spoof_queue_target", "runtime_inspection_failed")
	}
	target, err := h.VerifyLocalAttachment(ctx, link, before)
	if err == nil && target.State != "up" {
		return target, stlerr.WithInitiatingFailure(errors.New("Spoof original local queue target not ready"), "spoof_queue_target", "runtime_not_ready")
	}
	return target, stlerr.WithInitiatingFailure(err, "spoof_queue_target", "attachment_unverified")
}

// VerifyLocalAttachment reuses an existing observation but pins the original
// helper and checks the exclusive TUN descriptor, not only its name or alias.
// A vacant observation needs the existing recovery inventory and a settled job.
func (h *Host) VerifyLocalAttachment(ctx context.Context, link domain.Link, before spoofbackend.HostObservation) (core.LocalActivation, error) {
	unknown := core.LocalActivation{State: "unknown"}
	if helperVacant(before) {
		recovery, err := h.observeLocalRecoveryFrom(ctx, link, before)
		if err != nil || !recovery.Vacant {
			return unknown, err
		}
		after, err := h.Inspect(ctx, link)
		if err != nil || after != before {
			return unknown, errors.Join(errors.New("Spoof runtime changed during vacancy observation"), err)
		}
		return core.LocalActivation{State: "absent"}, nil
	}
	if !before.RuntimeReady || !before.UnitOwned || !before.UnitActive || !before.InterfaceOwned || before.InterfaceIndex <= 0 {
		return unknown, nil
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
			return stlerr.WithInitiatingFailure(err, "spoof_helper_unit", "inventory_unavailable")
		}
		props, err := parseProperties(raw)
		if err != nil {
			return stlerr.WithInitiatingFailure(err, "spoof_helper_unit", "inventory_invalid")
		}
		if props["Id"] != unit || props["LoadState"] != "loaded" || props["Transient"] != "yes" ||
			props["FragmentPath"] != "/run/systemd/transient/"+unit || props["Description"] != unitDescription(link.ID) ||
			props["ControlGroup"] != "/system.slice/"+unit ||
			props["ActiveState"] != "active" || props["SubState"] != "running" ||
			props["MainPID"] != strconv.Itoa(before.HelperPID) || props["ExecMainPID"] != props["MainPID"] ||
			props["InvocationID"] == "" || props["InvocationID"] != before.HelperInvocationID || props["ExecMainStartTimestampMonotonic"] == "" ||
			props["ExecMainStartTimestampMonotonic"] == "0" ||
			!systemdunit.MatchesExecStart(props["ExecStart"], h.executable, args, false) ||
			!systemdunit.MatchesExecStart(props["ExecStartEx"], h.executable, args, true) {
			return stlerr.WithInitiatingFailure(errors.New("Spoof exact transient helper definition unverified"), "spoof_helper_unit", "definition_unverified")
		}
		if invocation != "" && (invocation != props["InvocationID"] || started != props["ExecMainStartTimestampMonotonic"]) {
			return stlerr.WithInitiatingFailure(errors.New("Spoof original helper invocation changed"), "spoof_helper_unit", "invocation_changed")
		}
		invocation, started = props["InvocationID"], props["ExecMainStartTimestampMonotonic"]
		return nil
	}
	if err := verifyUnit(); err != nil {
		return unknown, err
	}
	pin, err := systemdunit.PinHelperProcess(before.HelperPID, h.executable, args, "/system.slice/"+unit)
	if err != nil {
		return unknown, stlerr.WithInitiatingFailure(err, "spoof_helper_pin", "process_identity_unverified")
	}
	defer pin.Close()
	name, err := carrier.TunnelName(link.ID)
	if err != nil {
		return unknown, err
	}
	owned, reason, err := linux.ObserveProcessExclusiveTUN(before.HelperPID, name, before.InterfaceIndex)
	if err != nil || !owned {
		return unknown, stlerr.WithInitiatingFailure(errors.Join(errors.New("Spoof helper does not own the original TUN descriptor"), err), "spoof_tun_owner", reason)
	}
	after, err := h.Inspect(ctx, link)
	if err != nil || after != before {
		reason := "runtime_generation_changed"
		if err != nil {
			reason = "runtime_inspection_failed"
		}
		return unknown, stlerr.WithInitiatingFailure(errors.Join(errors.New("Spoof original helper/TUN changed during attachment observation"), err), "spoof_attachment_recheck", reason)
	}
	checkLifetime := func() error {
		exited, err := pin.Exited()
		if err != nil {
			return stlerr.WithInitiatingFailure(err, "spoof_helper_pin", "process_lifetime_unverified")
		}
		if exited {
			return stlerr.WithInitiatingFailure(errors.New("Spoof helper exited during attachment observation"), "spoof_helper_pin", "process_exited")
		}
		return nil
	}
	if err := checkLifetime(); err != nil {
		return unknown, err
	}
	if err := verifyUnit(); err != nil {
		return unknown, err
	}
	if err := checkLifetime(); err != nil {
		return unknown, err
	}
	return core.LocalActivation{State: "up", IfIndex: before.InterfaceIndex}, nil
}
