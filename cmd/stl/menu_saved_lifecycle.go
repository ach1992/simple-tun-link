package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// Only a real interactive confirmation may mutate a selected saved Link.
// Automation has the equivalent explicit, versioned machine CLI.
func menuSavedLifecycle(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	options *runtimeOptions, selected domain.Link, editMTU bool) int {
	stdin, stdinOK := input.(*os.File)
	stdout, stdoutOK := out.(*os.File)
	if !stdinOK || !stdoutOK || !terminalIsInteractive(stdin) || !terminalIsInteractive(stdout) {
		fmt.Fprintln(errOut, "Repair and Edit require an interactive terminal; use stl link repair or stl link set-mtu with --confirm for automation. No changes made.")
		return 2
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
	if editMTU {
		if !selected.Backend.SupportsLocalMTUEdit() {
			menuNotice(out, "WARNING", "In-place MTU editing is not implemented for this backend.")
			return 4
		}
		menuField(out, "Current MTU policy", humanMTUPolicy(selected.MTU))
		menuProse(out, "Auto uses a local route estimate. Unmanaged stops MTU management without resetting the current interface MTU.")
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
		menuNotice(out, "INFO", "Operation cancelled. No changes made.")
		return 0
	}
	if err != nil {
		menuNotice(out, "WARNING", "Invalid confirmation. No changes made.")
		return 2
	}
	return executeLinkMutationConditional(operation, desired, selected.ID, false,
		out, errOut, options, &selected)
}
