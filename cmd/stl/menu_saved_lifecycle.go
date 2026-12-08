package main

import (
	"bufio"
	"errors"
	"fmt"
	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/state"
	"io"
	"os"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// Derive the exact selected scope from committed intent, not capability hints
// or a new operator selection. Managed Spoof ingress is endpoint-local.
func savedRepairPrerequisiteSelection(record state.LinkRecord, editMTU bool) (tunnelOption, bool) {
	l := record.Desired
	picked := tunnelOption{backend: l.Backend, mode: l.Encapsulation,
		managedIngress: l.Backend == domain.BackendSpoof && l.Spoof.ManageIngress}
	return picked, !editMTU && !record.Paused && validPrerequisiteSelection(picked)
}

// Only a real interactive confirmation may mutate a selected saved Link.
// Automation has the equivalent explicit, versioned machine CLI.
func menuSavedLifecycle(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	options *runtimeOptions, record state.LinkRecord, editMTU bool) int {
	return menuSavedLifecycleWithPreparationGate(input, reader, out, errOut, options, record, editMTU, menuCanUpdateNow)
}

// The private gate seam exercises the installed-root branch in PTY fixtures;
// actual package effects still require the canonical installer/root gate.
func menuSavedLifecycleWithPreparationGate(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	options *runtimeOptions, record state.LinkRecord, editMTU bool, canPrepare func(io.Reader, io.Writer) bool) int {
	selected := record.Desired
	stdin, stdinOK := input.(*os.File)
	stdout, stdoutOK := out.(*os.File)
	if !stdinOK || !stdoutOK || !terminalIsInteractive(stdin) || !terminalIsInteractive(stdout) {
		fmt.Fprintln(errOut, "Repair and Edit require an interactive terminal; use stl link repair or stl link set-mtu with --confirm for automation. No changes made.")
		return 2
	}
	// Every active committed mode can need selected package preparation.
	// Explicit plain-module loads remain independently scoped by the
	// shared preparer. Paused Links and MTU-only edits do not prepare.
	if picked, eligible := savedRepairPrerequisiteSelection(record, editMTU); eligible && canPrepare(input, out) {
		if ready, _ := menuPrepareSelectedTunnel(input, reader, out, errOut, options, picked, menuCapabilitySnapshot(options), &record); !ready {
			return 4
		}
	}
	title, operation, confirmation := "Repair tunnel / preview", "link_repair", "REPAIR"
	if editMTU {
		title, operation, confirmation = "Edit MTU / preview", "link_set_mtu", "APPLY"
	}
	menuActionSection(out, title, confirmation)
	menuHealthLine(out, "Current action", "WARNING", "PREVIEW ONLY - no tunnel changes made")
	menuField(out, "Tunnel", fmt.Sprintf("%s / %s", selected.Backend, selected.Encapsulation))
	menuCopyLine(out, "Link ID", string(selected.ID))
	menuField(out, "Tunnel IPs", selected.Addresses.Local.String()+" -> "+selected.Addresses.Peer.String())
	var desired domain.Link
	choice := app.ActivationRequest{Expected: &selected, ExpectedPaused: &record.Paused}
	if editMTU {
		if !selected.Backend.SupportsLocalMTUEdit() {
			menuNotice(out, "WARNING", "In-place MTU editing is not implemented for this backend.")
			return 4
		}
		menuField(out, "Current MTU policy", humanMTUPolicy(selected.MTU))
		if selected.Backend == domain.BackendMASQUE {
			menuProse(out, "Auto uses the existing 1280-byte helper default, not measured peer PMTU. Changed startup size recreates the owned helper and TUN. Unmanaged retains the last configured startup size without resetting the live interface.")
		} else {
			menuProse(out, "Auto uses a conservative local estimate, not measured peer PMTU. Unmanaged stops MTU management without resetting the current interface MTU.")
		}
		if record.Paused {
			menuProse(out, "This Link stays paused. An absent interface receives the saved policy on explicit Resume.")
		}
		for {
			fmt.Fprint(out, "New MTU (auto, unmanaged or bytes; Enter cancels): ")
			raw, err := readMenuAnswer(reader)
			if errors.Is(err, io.EOF) || err == nil && raw == "" {
				menuNotice(out, "INFO", "Edit cancelled. No changes made.")
				return 0
			}
			if err != nil {
				menuNotice(out, "WARNING", "Invalid MTU input. No changes made.")
				return 2
			}
			desired.MTU, err = parseSavedMTUPolicy(raw)
			if err == nil {
				break
			}
			menuNotice(out, "WARNING", "Choose auto, unmanaged or a valid MTU byte count.")
		}
		menuField(out, "New MTU policy", humanMTUPolicy(desired.MTU))
		links, err := savedMenuLinks(options)
		if err != nil {
			menuNotice(out, "WARNING", "Cannot inspect configured dependencies. No changes made.")
			return 1
		}
		deps := app.KnownLocalDependents(state.Snapshot{Links: links}, selected.ID)
		choice.ExpectedDependents = &deps
		if len(deps) > 0 {
			menuProse(out, "Known configured dependent Links (not a complete topology):")
			for _, dep := range deps {
				menuCopyLine(out, "Dependent", string(dep))
			}
			menuNotice(out, "WARNING", "Confirmation allows dependent interruption if repair is necessary.")
			choice.AllowDependent = true
		}
	}
	menuProse(out, "STL will reapply the selected saved local configuration using its existing ownership and recovery checks. It will not re-pair or create a new Link.")
	menuNotice(out, "WARNING", "Repairing or changing MTU may briefly interrupt traffic. Local verification is not proof of peer connectivity.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		fmt.Fprintln(errOut, "Cannot establish a fresh terminal confirmation; no changes made.")
		return 2
	}
	fmt.Fprintf(out, "To confirm, type %s (Enter cancels): ", menuActionToken(out, confirmation))
	answer, err := readMenuAnswer(reader)
	if errors.Is(err, io.EOF) || err == nil && answer != confirmation {
		menuNotice(out, "INFO", "Operation cancelled. No Link changes made; separately approved prerequisite changes may remain.")
		return 0
	}
	if err != nil {
		menuNotice(out, "WARNING", "Invalid confirmation. No changes made.")
		return 2
	}
	if editMTU {
		return executeLinkMutationWithActivation(operation, desired, selected.ID, false, out, errOut, options, &selected, nil, &choice)
	}
	return executeLinkMutationConditional(operation, desired, selected.ID, false, out, errOut, options, &selected)
}

// Preview and machine CLI invoke exactly the same canonical Engine.
func menuSavedActivation(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	options *runtimeOptions, selected state.LinkRecord, action string) int {
	stdin, stdinOK := input.(*os.File)
	stdout, stdoutOK := out.(*os.File)
	if !stdinOK || !stdoutOK || !terminalIsInteractive(stdin) || !terminalIsInteractive(stdout) {
		fmt.Fprintln(errOut, "Local lifecycle actions require an interactive terminal; use stl link pause/resume/restart with --confirm for automation. No changes made.")
		return 2
	}
	if !selected.Desired.Backend.SupportsLocalActivation() {
		menuNotice(out, "WARNING", "This backend has no qualified local lifecycle transition.")
		return 4
	}
	l := selected.Desired
	token := strings.ToUpper(action)
	menuActionSection(out, token+" tunnel / preview", token)
	menuCopyLine(out, "Link ID", string(l.ID))
	menuField(out, "Tunnel", fmt.Sprintf("%s / %s", l.Backend, l.Encapsulation))
	menuField(out, "Tunnel IPs", l.Addresses.Local.String()+" -> "+l.Addresses.Peer.String())
	menuProse(out, "Only this local Link is selected. Saved configuration and claims are preserved. Peer activation and delivery are not verified.")
	if action == "pause" {
		if l.Backend == domain.BackendMASQUE {
			menuProse(out, "Pause stops the owned MASQUE helper and releases its nonpersistent TUN. Automatic restore stays disabled until explicit Resume.")
		} else if l.Backend == domain.BackendSpoof {
			menuProse(out, "Pause stops the owned Spoof helper and releases its nonpersistent TUN. Automatic restore stays disabled until explicit Resume.")
		} else {
			menuProse(out, "Pause brings the owned interface down and prevents automatic restore until explicit Resume.")
		}
	}
	if action == "restart" {
		if l.Backend == domain.BackendMASQUE {
			menuProse(out, "Restart stops and recreates the owned MASQUE helper and TUN from saved configuration; the interface index may change.")
		} else if l.Backend == domain.BackendSpoof {
			menuProse(out, "Restart stops and recreates the owned Spoof helper and TUN from saved configuration; the interface index may change.")
		} else {
			menuProse(out, "Restart briefly disables and enables the owned interface; an absent interface is restored from saved intent.")
		}
	}
	choice := app.ActivationRequest{Action: action, Expected: &l, ExpectedPaused: &selected.Paused}
	if action != "resume" {
		links, err := savedMenuLinks(options)
		if err != nil {
			menuNotice(out, "WARNING", "Cannot inspect configured dependencies. No changes made.")
			return 1
		}
		deps := app.KnownLocalDependents(state.Snapshot{Links: links}, l.ID)
		choice.ExpectedDependents = &deps
		menuNotice(out, "WARNING", "This action may interrupt traffic, dependent tunnels and external applications, including the current session.")
		if len(deps) > 0 {
			menuProse(out, "Known configured dependent Links (not a complete topology):")
			for _, dep := range deps {
				menuCopyLine(out, "Dependent", string(dep))
			}
			token += " DEPENDENTS"
			choice.AllowDependent = true
		}
	}
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		fmt.Fprintln(errOut, "Cannot establish fresh confirmation; no changes made.")
		return 2
	}
	fmt.Fprintf(out, "To confirm, type %s (Enter cancels): ", menuActionToken(out, token))
	answer, err := readMenuAnswer(reader)
	if errors.Is(err, io.EOF) || err == nil && answer != token {
		menuNotice(out, "INFO", "Operation cancelled. No changes made.")
		return 0
	}
	if err != nil {
		menuNotice(out, "WARNING", "Invalid confirmation. No changes made.")
		return 2
	}
	return executeLinkMutationWithActivation("link_"+action, domain.Link{}, l.ID, false, out, errOut, options, &l, nil, &choice)
}
