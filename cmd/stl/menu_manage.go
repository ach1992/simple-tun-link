package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Manage uses a numbered human selection and the exact canonical Engine.
func menuManage(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions) int {
	links, err := savedMenuLinks(options)
	if err != nil {
		menuSessionErrorNotice(out, errOut, "Cannot load saved tunnels; inspect local State without changing it.")
		menuAcknowledge(input, reader, out)
		return 1
	}
	id, _, err := chooseMenuLink(reader, out, links, false)
	if err != nil {
		menuAcknowledge(input, reader, out)
		return 1
	}
	if id == "" {
		if len(links) == 0 {
			menuAcknowledge(input, reader, out)
		}
		return 0
	}
	var selected domain.Link
	var selectedRecord state.LinkRecord
	found := false
	for _, record := range links {
		if record.Desired.ID == id {
			selected = record.Desired
			selectedRecord = record
			found = true
			break
		}
	}
	if !found {
		return 1
	}
	// Either participant can recover the recorded transaction, including a
	// committed successor whose original has already been removed.
	if snapshot, err := state.NewFileStore(createStateRoot(options)).Load(context.Background()); err == nil {
		if _, pending := snapshot.FindReplacement(id); pending {
			return menuReplacement(input, reader, out, errOut, options, id)
		}
	}
	replacementAvailable := menuReplacementSourceAvailable(options, selected.Backend)
	// Keep the selection visible on every subsequent screen. Never require
	// a human to memorize the opaque Link ID across submenus.
	for {
		menuScreen(out, "My tunnels / selected tunnel")
		menuField(out, "Type", fmt.Sprintf("%s / %s", selected.Backend, selected.Encapsulation))
		menuField(out, "Local IP", selected.Addresses.Local.String())
		menuField(out, "Other IP", selected.Addresses.Peer.String())
		if selectedRecord.Paused {
			menuField(out, "Desired lifecycle", "Paused")
		} else if selected.Backend.SupportsLocalActivation() {
			menuField(out, "Desired lifecycle", "Active")
		}
		menuSection(out, "Tunnel actions")
		menuOption(out, "1", "Local status", "Read-only")
		if !selectedRecord.Paused && menuTrafficInteractive(input, out) {
			menuOption(out, "15", "Live traffic", "Sample current local RX/TX; no test traffic")
		}
		menuOption(out, "2", "Check connection", "Read-only diagnostics")
		if selected.Backend == domain.BackendWireGuardWSS || selected.Backend == domain.BackendWireGuardQUIC || selected.Backend == domain.BackendMASQUE {
			menuActionOption(out, "3", "Share Setup Link", "Original sender offer only; may require private file", "SHOW")
		} else {
			menuActionOption(out, "3", "Share Setup Link", "Copy original link safely", "SHOW")
		}
		menuOption(out, "4", "Connection details", "View both server settings")
		menuActionOption(out, "5", "Remove this tunnel", "Local cleanup and saved private offer; confirm", "REMOVE")
		menuActionOption(out, "6", "Delete receiver link", "Only the original menu-saved private offer", "DELETE")
		if selected.Backend == domain.BackendIPsec && !selectedRecord.Paused {
			menuActionOption(out, "7", "Connect IPsec", "Explicit IKEv2 initiation after peer import", "CONNECT")
		}
		if selected.Backend == domain.BackendSpoof {
			menuActionOption(out, "7", "Fix rp_filter", "Preview Loose/Off or restore previous host settings", "NETWORK")
		}
		if !selectedRecord.Paused {
			menuActionOption(out, "8", "Repair tunnel", "Reapply saved local settings; confirm", "REPAIR")
		}
		if selected.Backend.SupportsLocalMTUEdit() {
			menuActionOption(out, "9", "Edit MTU", "Change this server's MTU policy; confirm", "APPLY")
		}
		if selected.Backend.SupportsLocalActivation() {
			if selectedRecord.Paused {
				menuActionOption(out, "11", "Resume tunnel", "Enable saved local Link; confirm", "RESUME")
				menuActionOption(out, "10", "Reapply pause", "Keep paused intent; correct local drift", "PAUSE")
			} else {
				menuActionOption(out, "10", "Pause tunnel", "Keep configuration; prevent automatic restore", "PAUSE")
				menuActionOption(out, "12", "Restart tunnel", "Interrupt and reapply local Link", "RESTART")
			}
		}
		if selected.Backend.SupportsLocalTXQueueEdit() {
			menuActionOption(out, "13", "Edit TX Queue", "Local transmit queue (packets); confirm", "APPLY")
		}
		if replacementAvailable {
			menuActionOption(out, "14", "Replace transport", "Stage a fresh successor; keep original until verified commit", "STAGE")
		}
		menuOption(out, "0", "Back", "Main menu")
		fmt.Fprint(out, "Choose an action: ")
		action, err := readMenuAnswer(reader)
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			fmt.Fprintln(out, "Enter a short action number.")
			continue
		}
		if action != "" && action != "0" && !strings.EqualFold(action, "q") && !strings.EqualFold(action, "b") {
			menuScreen(out, "Tunnel / result")
			menuField(out, "Type", fmt.Sprintf("%s / %s", selected.Backend, selected.Encapsulation))
			menuField(out, "Local IP", selected.Addresses.Local.String())
			menuField(out, "Other IP", selected.Addresses.Peer.String())
		}
		switch strings.ToLower(action) {
		case "", "0", "b", "q":
			return 0
		case "1", "s":
			code := menuShowLocalStatus(id, out, errOut, options)
			if code != 0 && !menuEscapeCapable(out) {
				fmt.Fprintln(out, "Local status not confirmed. Saved tunnel unchanged.")
			}
			if code == 0 && !selectedRecord.Paused {
				menuTrafficAfterStatus(input, reader, out, errOut, options, selected)
				continue
			}
		case "15":
			if selectedRecord.Paused || !menuTrafficInteractive(input, out) {
				menuNotice(out, "WARNING", "Live traffic requires an active tunnel and an interactive terminal.")
				break
			}
			menuTrafficFlow(reader, out, errOut, options, selected, true)
			continue
		case "2", "d":
			if code := menuCheckOneConnection(id, out, errOut, options); code != 0 && !menuEscapeCapable(out) {
				fmt.Fprintln(out, "Connection not verified; check peer setup and firewall.")
			}
		case "3", "e":
			if selected.Backend == domain.BackendGRE || selected.Backend == domain.BackendIPIP || selected.Backend == domain.BackendL2TPv3 {
				if code := menuSharePlainLink(id, out, errOut, options); code != 0 {
					menuProse(out, "Setup Link cannot be rebuilt from the current saved state. No network changes made.")
				}
			} else {
				// No backend/Engine mutation. Display only the exactly
				// saved original receiver secret after a fresh TTY consent,
				// and verify full current Link identity before disclosure.
				menuSensitiveHandoffAction(input, reader, out, errOut, options, selected, false)
			}
		case "4", "i":
			current, err := savedMenuLinks(options)
			if err != nil {
				menuNotice(out, "FAILED", "Cannot read saved tunnel settings; nothing changed.")
				menuAcknowledge(input, reader, out)
				continue
			}
			found := false
			for _, record := range current {
				if record.Desired.ID == id {
					printManualConnectionDetails(out, record.Desired)
					found = true
					break
				}
			}
			if !found {
				fmt.Fprintln(out, "This tunnel is no longer saved; return to My tunnels and select again.")
				return 0
			}
		case "5", "r":
			code := menuRemoveLink(input, reader, out, errOut, options, selected)
			menuAcknowledge(input, reader, out)
			return code
		case "6":
			if selected.Backend == domain.BackendGRE || selected.Backend == domain.BackendIPIP || selected.Backend == domain.BackendL2TPv3 {
				menuNotice(out, "INFO", "Plaintext links are generated on demand; there is no private receiver file.")
				menuAcknowledge(input, reader, out)
				continue
			}
			menuSensitiveHandoffAction(input, reader, out, errOut, options, selected, true)
		case "7":
			if selected.Backend == domain.BackendSpoof {
				menuSpoofRPFilter(input, reader, out, errOut, options, selected)
				break
			}
			if selected.Backend != domain.BackendIPsec {
				menuNotice(out, "WARNING", "Connect IPsec is available for saved IPsec tunnels only.")
				break
			}
			if selectedRecord.Paused {
				menuNotice(out, "WARNING", "Resume the paused tunnel before connecting.")
				break
			}
			menuConnectIPsec(input, reader, out, errOut, options, selected)
		case "14":
			if !replacementAvailable {
				menuNotice(out, "WARNING", "Selected backend has no qualified reversible replacement transition.")
				break
			}
			return menuReplacement(input, reader, out, errOut, options, id)
		case "8", "9", "10", "11", "12", "13":
			editMTU := action == "9"
			code := 0
			if action == "13" {
				if !selected.Backend.SupportsLocalTXQueueEdit() {
					menuNotice(out, "WARNING", "TX Queue editing is not available for this backend.")
					break
				}
				code = menuSavedTXQueue(input, reader, out, errOut, options, selectedRecord)
			} else if action == "10" || action == "11" || action == "12" {
				if !selected.Backend.SupportsLocalActivation() || (action == "11" && !selectedRecord.Paused) || (action == "12" && selectedRecord.Paused) {
					menuNotice(out, "WARNING", "Action unavailable for this saved lifecycle. Review current status.")
					break
				}
				actions := map[string]string{"10": "pause", "11": "resume", "12": "restart"}
				code = menuSavedActivation(input, reader, out, errOut, options, selectedRecord, actions[action])
			} else {
				if selectedRecord.Paused && !editMTU {
					menuNotice(out, "WARNING", "Resume the Link explicitly before Repair.")
					break
				}
				if editMTU && !selected.Backend.SupportsLocalMTUEdit() {
					menuNotice(out, "WARNING", "In-place MTU editing is not implemented for this backend's original generation.")
					break
				}
				code = menuSavedLifecycle(input, reader, out, errOut, options, selectedRecord, editMTU)
			}
			if code != 0 {
				menuAcknowledge(input, reader, out)
				return code
			}
			// Keep the operator on this Link after a completed or cancelled
			// edit, but never reuse its pre-edit preview for a later action.
			current, err := savedMenuLinks(options)
			found := false
			if err == nil {
				for _, record := range current {
					if record.Desired.ID == id {
						selected, found = record.Desired, true
						selectedRecord = record
						break
					}
				}
			}
			if !found {
				menuNotice(out, "WARNING", "Selected Link could not be refreshed; return to My tunnels and select again.")
				menuAcknowledge(input, reader, out)
				return 0
			}
		default:
			menuNotice(out, "WARNING", "Choose an available tunnel action.")
		}
		menuAcknowledge(input, reader, out)
	}
}

// A menu removal requires a real local TTY. Noninteractive consumers already
// have an explicit, versioned Engine-backed CLI remove command with matching
// Link-ID confirmation, and must never rely on terminal transcript parsing.
func menuRemoveLink(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	options *runtimeOptions, selected domain.Link) int {
	stdin, stdinOK := input.(*os.File)
	stdout, stdoutOK := out.(*os.File)
	if !stdinOK || !stdoutOK || !terminalIsInteractive(stdin) || !terminalIsInteractive(stdout) {
		fmt.Fprintln(errOut, "Manage removal requires an interactive terminal; use stl link remove <id> --confirm <id> for automation. No changes made.")
		return 2
	}
	menuActionSection(out, "Remove tunnel / preview", "REMOVE")
	menuHealthLine(out, "Current action", "WARNING", "PREVIEW ONLY - no tunnel has been removed")
	menuField(out, "Tunnel", fmt.Sprintf("%s / %s", selected.Backend, selected.Encapsulation))
	menuCopyLine(out, "Link ID", string(selected.ID))
	menuField(out, "Tunnel IPs", selected.Addresses.Local.String()+" -> "+selected.Addresses.Peer.String())
	menuField(out, "Underlay IPs", selected.Underlay.Local.String()+" -> "+selected.Underlay.Peer.String())
	menuNotice(out, "WARNING", "Removing this Link can disconnect applications using its tunnel IPs.")
	menuProse(out, "Peer reachability, current underlay routes and Create prerequisites are not needed for removal. STL still checks exact local ownership.")
	fmt.Fprintln(out, "Only this Link's verified resources and STL-saved original receiver offer will be removed.")
	menuProse(out, "Other Links and independently chosen CLI --output files remain untouched.")
	fmt.Fprintln(out, "A partial result is NOT safe to retry until its current state is inspected.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		fmt.Fprintln(errOut, "Cannot establish a fresh terminal confirmation; no changes made.")
		return 2
	}
	fmt.Fprintf(out, "\nTo permanently REMOVE this tunnel, type %s (Enter cancels): ", menuActionToken(out, "REMOVE"))
	confirm, err := readMenuAnswer(reader)
	if errors.Is(err, io.EOF) || err == nil && confirm != "REMOVE" {
		fmt.Fprintln(out, "Removal cancelled. No changes made.")
		return 0
	}
	if err != nil {
		fmt.Fprintln(errOut, "Invalid removal confirmation; no changes made.")
		return 2
	}

	// The confirmed desired Link is checked inside the canonical Engine's
	// per-Link lock, before backend inspection, planning or mutation. A menu-
	// level recheck here would be racy with concurrent Engine.Ensure.
	code := executeLinkMutationConditional("link_remove", domain.Link{}, selected.ID, false,
		out, errOut, options, &selected)
	if code == 0 {
		menuScreen(out, "Remove / complete")
		menuNotice(out, "OK", "Selected tunnel removed. Other Links were not selected for removal.")
	} else {
		menuNotice(out, "WARNING", "Review the exact result above. If Remove committed but saved-offer cleanup failed, do not repeat Remove; inspect only that file. Otherwise reconcile local ownership before retrying.")
		menuCopyLine(out, "Inspect saved Link", "stl link status "+string(selected.ID)+" --json")
		if selected.Backend == domain.BackendIPsec {
			menuCopyLine(out, "IPsec readiness", "stl doctor ipsec --json")
		}
		menuProse(out, "If local ownership cannot be proven, stop and use the backend's explicit reconciliation path. Never flush unrelated firewall rules or delete a foreign interface.")
	}
	return code
}
