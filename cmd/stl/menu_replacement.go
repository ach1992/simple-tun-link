package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// A selected-Link workflow shares the CLI's typed action dispatcher. The menu
// owns presentation and fresh human confirmation, not host effects or State.
func menuReplacement(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions, selected domain.LinkID) int {
	stdin, stdinOK := input.(*os.File)
	stdout, stdoutOK := out.(*os.File)
	if !stdinOK || !stdoutOK || !terminalIsInteractive(stdin) || !terminalIsInteractive(stdout) {
		fmt.Fprintln(errOut, "Replacement requires an interactive terminal; use stl link replace for automation.")
		return 2
	}
	p := createPrompts{reader: reader, out: out, errOut: errOut}
	budget, timeoutErr := configuredOperationTimeout(lifecycleTimeoutEnv, lifecycleTimeLimit)
	if timeoutErr != nil {
		return p.failed(timeoutErr)
	}
	store := state.NewFileStore(createStateRoot(options))
	for {
		s, err := store.Load(context.Background())
		if err != nil {
			menuNotice(out, "FAILED", "Cannot inspect saved replacement State.")
			return 1
		}
		if op, found := s.FindReplacement(selected); found {
			id := op.Original.Desired.ID
			menuScreen(out, "Replace transport / progress")
			status := replacementProjection("status", op.Original, op.Successor, op.Confirmation, op.Phase, op.ConfirmedDependents)
			projectReplacementCurrent(&status, s)
			printReplacement(out, errOut, false, status)
			menuSection(out, "Replacement actions")
			switch op.Phase {
			case state.ReplacementStaged:
				menuOption(out, "1", "Share successor Setup Link", "Prepare the other server's replacement before cutover")
				menuActionOption(out, "2", "Cut over this server", "May interrupt traffic; confirm", "CUTOVER")
				menuActionOption(out, "5", "Cancel staged replacement", "Original tunnel remains unchanged", "ROLLBACK")
			case state.ReplacementTrial:
				menuOption(out, "3", "Verify local successor", "Read-only ownership and local activation")
				menuOption(out, "6", "Check successor connection", "Run existing connection diagnostics")
				menuActionOption(out, "4", "Commit replacement", "After both peers verify traffic; permanently retire original", "COMMIT")
				menuActionOption(out, "5", "Roll back", "Restore original intent; coordinate other server", "ROLLBACK")
				menuActionOption(out, "7", "Continue / repair trial", "Reapply exact recorded successor", "CONTINUE")
			case state.ReplacementSwitching:
				menuActionOption(out, "7", "Continue cutover", "Resume exact recorded transition", "CONTINUE")
				menuActionOption(out, "5", "Roll back", "Preserve original material and verify successor vacancy", "ROLLBACK")
			case state.ReplacementCommitting, state.ReplacementRollingBack:
				menuActionOption(out, "7", "Continue recorded decision", "Resume finalization or rollback", "CONTINUE")
			}
			menuOption(out, "0", "Back", "Keep recorded progress")
			answer, err := p.ask("Choose an action: ")
			if err != nil || answer == "" || answer == "0" {
				return 0
			}
			action, token := "", ""
			switch answer {
			case "1":
				if op.Phase == state.ReplacementStaged {
					action = "peer-setup"
				}
			case "2":
				if op.Phase == state.ReplacementStaged {
					action, token = "cutover", "CUTOVER"
				}
			case "3":
				if op.Phase == state.ReplacementTrial {
					action = "verify"
				}
			case "4":
				if op.Phase == state.ReplacementTrial {
					action, token = "commit", "COMMIT"
				}
			case "5":
				if op.Phase == state.ReplacementStaged || op.Phase == state.ReplacementTrial || op.Phase == state.ReplacementSwitching {
					action, token = "rollback", "ROLLBACK"
				}
			case "6":
				if op.Phase == state.ReplacementTrial {
					menuCheckOneConnection(op.Successor.ID, out, errOut, options)
					menuAcknowledge(input, reader, out)
					continue
				}
			case "7":
				if op.Phase != state.ReplacementStaged {
					action, token = "continue", "CONTINUE"
				}
			}
			if action == "" {
				menuNotice(out, "WARNING", "Choose an action available in this phase.")
				continue
			}
			if token != "" {
				if token == "COMMIT" {
					menuNotice(out, "WARNING", "Confirm that you verified private traffic from BOTH servers. Commit permanently retires the original; it cannot be rolled back afterward.")
				}
				if !confirmReplacementMenu(input, reader, out, token) {
					continue
				}
			}
			ctx, cancel := operationContext(context.Background(), budget)
			r, actionErr := executeReplacementActionAtPhase(ctx, options, action, id, domain.Link{}, op.Confirmation, false, token == "COMMIT", op.Phase)
			cancel()
			code := 0
			if actionErr != nil {
				code = replacementFailure(out, errOut, false, action, id, actionErr)
			} else {
				code = printReplacement(out, errOut, false, r)
			}
			menuAcknowledge(input, reader, out)
			if actionErr != nil && stlerr.Public(actionErr).ReasonCode == "replacement_confirmation_stale" {
				continue
			}
			if code != 0 || action == "commit" || action == "rollback" || (action == "continue" && (op.Phase == state.ReplacementCommitting || op.Phase == state.ReplacementRollingBack)) {
				return code
			}
			continue
		}
		original, present := s.Find(selected)
		if !present {
			return 0
		}
		menuScreen(out, "Replace transport / prepare")
		menuField(out, "Original", fmt.Sprintf("%s / %s", original.Desired.Backend, original.Desired.Encapsulation))
		menuField(out, "Tunnel IPs", original.Desired.Addresses.Local.String()+" -> "+original.Desired.Addresses.Peer.String())
		menuProse(out, "Prepare the successor on both servers first. The original remains unchanged until explicit Cutover. For independent parallel tunnels with different IPs, use ordinary Create / Import.")
		menuOption(out, "1", "Create successor", "GRE native / FOU / GUE")
		menuOption(out, "2", "Receive successor Setup Link", "Use the other server's prepared offer")
		menuOption(out, "0", "Back", "No changes")
		answer, err := p.ask("Choose [1]: ")
		if err != nil || answer == "0" {
			return 0
		}
		var successor domain.Link
		switch answer {
		case "", "1":
			successor, err = menuCreateReplacementTarget(p, options, original.Desired)
		case "2":
			var raw string
			raw, err = readPrivateMenuURLWithPrompt(input, reader, func() { fmt.Fprint(out, "Paste successor Setup Link: ") })
			fmt.Fprintln(out)
			if err == nil {
				if raw, ok := normalizeMenuSetupPaste(raw); ok {
					successor, err = replacementFromInput(strings.NewReader(raw), true, original.Desired)
				} else {
					err = fmt.Errorf("invalid setup")
				}
			}
		default:
			continue
		}
		if err != nil {
			return p.failed(err)
		}
		ctx, cancel := operationContext(context.Background(), budget)
		r, err := executeReplacementAction(ctx, options, "preview", selected, successor, "", false, false)
		cancel()
		if err != nil {
			return replacementFailure(out, errOut, false, "preview", selected, err)
		}
		menuScreen(out, "Replace transport / review")
		printReplacement(out, errOut, false, r)
		if !confirmReplacementMenu(input, reader, out, "STAGE") {
			return 0
		}
		ctx, cancel = operationContext(context.Background(), budget)
		// The displayed dependent identities are part of the exact
		// confirmation digest. Stage consent does not itself cut traffic.
		code := runReplacementAction(ctx, options, out, errOut, false, "stage", selected, successor, r.Confirmation, len(r.KnownDependents) > 0, false)
		cancel()
		if code != 0 {
			return code
		}
		menuNotice(out, "OK", "Successor staged. No tunnel cutover was performed.")
	}
}

func confirmReplacementMenu(input io.Reader, reader *bufio.Reader, out io.Writer, token string) bool {
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		menuNotice(out, "WARNING", "Cannot establish fresh confirmation; no action requested.")
		return false
	}
	fmt.Fprintf(out, "Type %s to confirm (Enter cancels): ", menuActionToken(out, token))
	value, err := readMenuAnswer(reader)
	return err == nil && value == token
}

// Initial qualified creator adapter. Ordinary GRE advanced configuration,
// address inference, underlay selection and MTU policy prompts are reused;
// a future successor adapter extends creation, not the journal or UI actions.
func menuCreateReplacementTarget(p createPrompts, options *runtimeOptions, original domain.Link) (domain.Link, error) {
	mode := domain.EncapNative
	for {
		menuOption(p.out, "1", "GRE / Native", "No outer TCP/UDP port")
		menuOption(p.out, "2", "GRE / FOU", "UDP encapsulation")
		menuOption(p.out, "3", "GRE / GUE", "UDP encapsulation")
		answer, err := p.ask("Successor transport [1]: ")
		if err != nil {
			return domain.Link{}, err
		}
		switch answer {
		case "", "1":
			mode = domain.EncapNative
		case "2":
			mode = domain.EncapFOU
		case "3":
			mode = domain.EncapGUE
		default:
			continue
		}
		break
	}
	id, err := domain.NewLinkID()
	if options != nil && options.createLinkID != nil {
		id, err = options.createLinkID()
	}
	if err != nil {
		return domain.Link{}, err
	}
	next := domain.Link{ID: id, DisplayName: original.DisplayName, Backend: domain.BackendGRE, Encapsulation: mode, Underlay: original.Underlay, MTU: original.MTU}
	changeUnderlay := !original.Underlay.Local.Is4() || !original.Underlay.Peer.Is4()
	if !changeUnderlay {
		changeUnderlay, err = p.yesNo("Change physical endpoints? [y/N]: ")
		if err != nil {
			return domain.Link{}, err
		}
	}
	if changeUnderlay {
		peer, err := askPeerUnderlay(p)
		if err != nil {
			return domain.Link{}, err
		}
		route, err := askLocalUnderlay(p, createRunner(options), peer)
		if err != nil {
			return domain.Link{}, err
		}
		next.Underlay = domain.Underlay{Local: route.Source, Peer: peer}
	}
	// Prefer the existing two-host prefix inference, preserving host IPs.
	// If not adjacent, ask for explicit real native CIDRs without inventing
	// a subnet or silently changing the consumer's addresses.
	local, peer := original.Addresses.Local.Addr(), original.Addresses.Peer.Addr()
	next.Addresses, err = manualLinkAddressPrefixes(local, peer)
	if err != nil {
		for {
			a, e := p.ask("Prefix for " + local.String() + " (CIDR length): ")
			if e != nil {
				return domain.Link{}, e
			}
			b, e := p.ask("Prefix for " + peer.String() + " (CIDR length): ")
			if e != nil {
				return domain.Link{}, e
			}
			next.Addresses, err = manualCIDRLinkAddresses(local.String()+"/"+a, peer.String()+"/"+b)
			if err == nil {
				break
			}
			menuNotice(p.out, "WARNING", "Enter usable IPv4 prefix lengths for the original addresses.")
		}
	}
	if next.Addresses.Local.Addr() != local || next.Addresses.Peer.Addr() != peer {
		return domain.Link{}, fmt.Errorf("replacement address inference changed host IP")
	}
	warnNonOnLinkPeerRoute(p.out, next.Addresses)
	next.GRE, err = automaticGREOptions(mode)
	if err != nil {
		return domain.Link{}, err
	}
	advanced, err := p.yesNo("Change advanced GRE settings or local MTU? [y/N]: ")
	if err != nil {
		return domain.Link{}, err
	}
	if advanced {
		if err := configureGREAdvanced(p, &next.GRE, mode, false); err != nil {
			return domain.Link{}, err
		}
		if err := chooseManagedMTU(p, &next.MTU); err != nil {
			return domain.Link{}, err
		}
	}
	return next, next.Validate()
}

// Discover the registered source capability instead of using a pair whitelist.
// Production selection is scoped to the current backend only.
func menuReplacementSourceAvailable(options *runtimeOptions, selected domain.Backend) bool {
	if options == nil {
		var err error
		options, err = assembleRuntimeBackendOptions(state.DefaultRoot, selected)
		if err != nil {
			return false
		}
	}
	for _, impl := range options.backends {
		if impl != nil && impl.Kind() == selected {
			_, ok := impl.(backend.ReplacementSource)
			return ok
		}
	}
	return false
}
