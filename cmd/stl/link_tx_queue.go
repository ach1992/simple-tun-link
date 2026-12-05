package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linktuning"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func parseTXQueuePolicy(raw string) (domain.TXQueuePolicy, error) {
	if raw == "unmanaged" {
		return domain.TXQueuePolicy{}, nil
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return domain.TXQueuePolicy{}, err
	}
	return domain.TXQueuePolicy{Managed: true, Packets: uint32(n)}, nil
}

func humanTXQueuePolicy(p domain.TXQueuePolicy) string {
	if !p.Managed {
		return "unmanaged"
	}
	return fmt.Sprintf("%d packets", p.Packets)
}

func inspectMASQUEHost(ctx context.Context, link domain.Link, options *runtimeOptions) (masquebackend.HostObservation, error) {
	inspector, ok := selectReadBackend(options, domain.BackendMASQUE).(interface {
		DiagnosticState(context.Context, domain.Link) (masquebackend.HostObservation, error)
	})
	if !ok {
		return masquebackend.HostObservation{}, stlerr.New(stlerr.CodeUnsupported, "masque_inspect", string(link.ID), "masque", "managed MASQUE inspector unavailable")
	}
	return inspector.DiagnosticState(ctx, link)
}

func projectMASQUEQueue(record state.LinkRecord, observed masquebackend.HostObservation, verified bool) diagnostics.TXQueueStatus {
	var effective *uint32
	if verified && masquebackend.LocalActivationForClaims(record.Desired, record.OwnedResources, observed).State == "up" && observed.TXQueueKnown {
		value := observed.TXQueuePackets
		effective = &value
	}
	return diagnostics.ProjectTXQueue(record.Desired.TXQueue, effective)
}

// Kernel queue readback uses the same ownership witness as the mutation
// path, rather than trusting an interface name or stale passive counters.
func kernelQueueIO() linktuning.QueueIO {
	return linktuning.QueueIO{Read: linux.ReadLinkTXQueueByIndex, Write: linux.SetLinkTXQueueByIndex}
}

func projectKernelQueue(ctx context.Context, record state.LinkRecord, selected backend.Backend, expected backend.LocalActivation) diagnostics.TXQueueStatus {
	value, err := kernelQueueIO().ObserveQueue(ctx, expected, func(c context.Context) (backend.LocalActivation, error) {
		if observer, ok := selected.(backend.LocalQueueObserver); ok {
			return observer.ObserveLocalQueue(c, record.Desired, record.OwnedResources)
		}
		return observeSavedLocalActivation(c, record, selected), nil
	})
	var effective *uint32
	if err == nil {
		effective = &value
	}
	return diagnostics.ProjectTXQueue(record.Desired.TXQueue, effective)
}

// The CLI and menu share this read-only preview. State and observed generation
// are snapshots; only the Engine can authorize a subsequent mutation.
type txQueuePreview struct {
	SchemaVersion    int                       `json:"schema_version"`
	LinkID           domain.LinkID             `json:"link_id"`
	Current          diagnostics.TXQueueStatus `json:"current"`
	Requested        domain.TXQueuePolicy      `json:"requested"`
	DesiredLifecycle string                    `json:"desired_lifecycle"`
	Impact           string                    `json:"impact"`
	DependentLinks   []domain.LinkID           `json:"known_dependent_links"`
}

func previewTXQueue(id domain.LinkID, policy domain.TXQueuePolicy, options *runtimeOptions, expected *state.LinkRecord) (txQueuePreview, state.LinkRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), readOperationTimeout)
	defer cancel()
	root := createStateRoot(options)
	store := state.NewFileStore(root)
	s, err := store.Load(ctx)
	if err != nil {
		return txQueuePreview{}, state.LinkRecord{}, stlerr.New(stlerr.CodeState, "link_set_tx_queue", string(id), "", "Cannot read saved Link state")
	}
	record, ok := s.Find(id)
	if !ok {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeConflict, "link_set_tx_queue", string(id), "", "Link is not committed")
	}
	if !record.Desired.Backend.SupportsLocalTXQueueEdit() {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeUnsupported, "link_set_tx_queue", string(id), string(record.Desired.Backend), "TX Queue editing is not qualified for this backend")
	}
	if blocked := app.QUICActivationRecoveryRequired(s, id, "link_set_tx_queue"); blocked != nil {
		return txQueuePreview{}, record, blocked
	}
	if blocked := app.WSSRecoveryRequired(s, id, "link_set_tx_queue"); blocked != nil {
		return txQueuePreview{}, record, blocked
	}
	if _, pending := s.FindQUICCrashOperation(id); pending {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeConflict, "link_set_tx_queue", string(id), string(record.Desired.Backend), "Unresolved QUIC operation; reconcile before editing")
	}
	if _, pending := s.FindMASQUEOperation(id); pending {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeConflict, "link_set_tx_queue", string(id), "masque", "Unresolved MASQUE operation; reconcile before editing")
	}
	if expected != nil && !reflect.DeepEqual(record, *expected) {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeConflict, "link_set_tx_queue", string(id), string(record.Desired.Backend), "Saved Link changed; select it again")
	}
	if options == nil {
		options, err = assembleRuntimeOptionsForBackend(root, record.Desired.Backend)
	}
	selected := selectReadBackend(options, record.Desired.Backend)
	if selected == nil && err == nil {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeUnsupported, "link_set_tx_queue", string(id), string(record.Desired.Backend), "Selected backend runtime unavailable")
	}
	activation := backend.LocalActivation{State: "unknown"}
	queue := diagnostics.ProjectTXQueue(record.Desired.TXQueue, nil)
	impact, lifecycle := "may_repair", "active"
	if record.Desired.Backend == domain.BackendMASQUE {
		var observed masquebackend.HostObservation
		if err == nil {
			observed, err = inspectMASQUEHost(ctx, record.Desired, options)
		}
		if err == nil {
			activation = masquebackend.LocalActivationForClaims(record.Desired, record.OwnedResources, observed)
		}
		queue = projectMASQUEQueue(record, observed, err == nil)
		impact = "may_recreate"
	} else if err == nil && record.Desired.Backend == domain.BackendWireGuardQUIC && options != nil {
		if observed, inspectErr := inspectQUICFromOptions(ctx, id, *options); inspectErr == nil && observed.LocalActivation != nil {
			activation = *observed.LocalActivation
			queue = diagnostics.ProjectTXQueue(record.Desired.TXQueue, observed.ObservedTXQueue)
			if activation.State == "up" {
				impact = "in_place"
			}
		}
	} else if err == nil {
		activation = observeSavedLocalActivation(ctx, record, selected)
		if observer, ok := selected.(backend.LocalQueueObserver); ok {
			if strong, strongErr := observer.ObserveLocalQueue(ctx, record.Desired, record.OwnedResources); strongErr == nil {
				activation = strong
			} else {
				activation = backend.LocalActivation{State: "unknown"}
			}
		}
		queue = projectKernelQueue(ctx, record, selected, activation)
		if activation.State == "up" {
			impact = "in_place"
		}
	}
	if record.Paused {
		lifecycle = "paused"
		switch activation.State {
		case "absent":
			impact = "save_only"
		case "down":
			impact = "in_place_paused"
		default:
			impact = "verify_paused"
		}
	} else if record.Desired.TXQueue == policy && activation.State == "up" && (!policy.Managed || queue.State == "matched") {
		impact = "no_change"
	}
	// Do not reuse a preview if the saved generation changed while reading.
	fresh, err := store.Load(ctx)
	now, present := fresh.Find(id)
	_, pending := fresh.FindMASQUEOperation(id)
	_, pendingQUIC := fresh.FindQUICCrashOperation(id)
	if err != nil || !present || pending || pendingQUIC || !reflect.DeepEqual(now, record) ||
		app.QUICActivationRecoveryRequired(fresh, id, "link_set_tx_queue") != nil ||
		app.WSSRecoveryRequired(fresh, id, "link_set_tx_queue") != nil {
		return txQueuePreview{}, record, stlerr.New(stlerr.CodeConflict, "link_set_tx_queue", string(id), string(record.Desired.Backend), "Saved Link or pending operation changed during preview")
	}
	return txQueuePreview{SchemaVersion: jsonSchemaVersion, LinkID: id, Current: queue, Requested: policy, DesiredLifecycle: lifecycle, Impact: impact, DependentLinks: app.KnownLocalDependents(fresh, id)}, record, nil
}

func txQueueImpactText(p txQueuePreview) string {
	switch p.Impact {
	case "save_only":
		return "Save local policy; the Link stays paused. Resume applies it."
	case "no_change":
		return "Already matches the observed local policy; no restart expected unless local state changes."
	case "in_place_paused":
		return "Apply to the verified retained local interface; the Link stays paused."
	case "in_place":
		return "Apply to the owned local interface without a forced restart; if local repair is needed, traffic may be interrupted."
	case "may_repair":
		return "Local interface state is unverified or drifted; the existing repair lifecycle may be needed. Traffic and dependent tunnels may be interrupted."
	case "verify_paused":
		return "Paused local state is not verified. The edit never resumes a paused Link; existing drift may require explicit reconciliation."
	default:
		return "The selected local helper/TUN may be recreated. Traffic and dependent tunnels may be interrupted."
	}
}

func linkTXQueueCommand(args []string, out, errOut io.Writer, options *runtimeOptions, guards ...*app.SavedPrecondition) int {
	jsonOutput := slices.Contains(args, "--json")
	fail := func(detail string) int {
		return readCommandError(out, errOut, jsonOutput, stlerr.CodeInvalid, "link_set_tx_queue", detail)
	}
	const usage = "usage: stl link set-tx-queue <id> <unmanaged|packets> (--preview | --confirm <id> [--allow-dependent]) [--json]"
	if len(args) < 4 {
		return fail(usage)
	}
	id := domain.LinkID(args[1])
	policy, err := parseTXQueuePolicy(args[2])
	if id.Validate() != nil || err != nil {
		return fail("Choose a saved Link ID and unmanaged or a valid non-negative packet count.")
	}
	if args[3] == "--preview" {
		if len(guards) != 0 && guards[0] != nil {
			return fail("saved-intent preconditions apply only to mutations")
		}
		if len(args) != 4 && !(len(args) == 5 && args[4] == "--json") {
			return fail(usage)
		}
		p, _, err := previewTXQueue(id, policy, options, nil)
		if err != nil {
			return readCommandPublicError(out, errOut, jsonOutput, stlerr.Public(err))
		}
		if jsonOutput {
			if json.NewEncoder(out).Encode(p) != nil {
				return 1
			}
			return 0
		}
		fmt.Fprintf(out, "Link %s: TX Queue preview (no changes)\n%s\nRequested: %s\n%s\n", id, p.Current.Summary(), humanTXQueuePolicy(policy), txQueueImpactText(p))
		if len(p.DependentLinks) > 0 {
			fmt.Fprintf(out, "Known configured dependent Links: %v\n", p.DependentLinks)
		}
		return 0
	}
	if len(args) < 5 || args[3] != "--confirm" || args[4] != string(id) {
		return fail(usage)
	}
	choice := app.ActivationRequest{Action: "set-tx-queue"}
	seenJSON := false
	for _, flag := range args[5:] {
		switch {
		case flag == "--json" && !seenJSON:
			seenJSON = true
		case flag == "--allow-dependent" && !choice.AllowDependent:
			choice.AllowDependent = true
		default:
			return fail(usage)
		}
	}
	return executeLinkMutationWithActivation("link_set_tx_queue", domain.Link{TXQueue: policy}, id, jsonOutput, out, errOut, options, nil, nil, &choice, guards...)
}

func menuSavedTXQueue(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions, selected state.LinkRecord) int {
	stdin, ok := input.(*os.File)
	stdout, okOut := out.(*os.File)
	if !ok || !okOut || !terminalIsInteractive(stdin) || !terminalIsInteractive(stdout) {
		fmt.Fprintln(errOut, "Edit TX Queue requires an interactive terminal; use stl link set-tx-queue for automation. No changes made.")
		return 2
	}
	l := selected.Desired
	menuActionSection(out, "Edit TX Queue / preview", "APPLY")
	menuCopyLine(out, "Link ID", string(l.ID))
	menuField(out, "Saved TX Queue", humanTXQueuePolicy(l.TXQueue))
	menuProse(out, "Packets in this endpoint's transmit queue setting. Unmanaged lets the kernel choose on recreation; it does not set a guessed default.")
	var policy domain.TXQueuePolicy
	for {
		fmt.Fprint(out, "New TX Queue (unmanaged or packets; Enter cancels): ")
		raw, err := readMenuAnswer(reader)
		if errors.Is(err, io.EOF) || err == nil && raw == "" {
			menuNotice(out, "INFO", "Edit cancelled. No changes made.")
			return 0
		}
		if err != nil {
			menuNotice(out, "WARNING", "Invalid input. No changes made.")
			return 2
		}
		policy, err = parseTXQueuePolicy(raw)
		if err == nil {
			break
		}
		menuNotice(out, "WARNING", "Choose unmanaged or a valid non-negative packet count.")
	}
	p, record, err := previewTXQueue(l.ID, policy, options, &selected)
	if err != nil {
		menuNotice(out, "WARNING", stlerr.Public(err).Detail+"; no changes made.")
		return 1
	}
	menuField(out, "Current TX Queue", p.Current.Summary())
	menuField(out, "Requested TX Queue", humanTXQueuePolicy(policy))
	menuProse(out, txQueueImpactText(p))
	choice := app.ActivationRequest{Action: "set-tx-queue", Expected: &record.Desired, ExpectedPaused: &record.Paused, ExpectedDependents: &p.DependentLinks}
	token := "APPLY"
	// A matching preview may drift before the locked plan. Do not grant
	// dependent disruption unless the operator explicitly acknowledges it.
	if !record.Paused && len(p.DependentLinks) > 0 {
		menuProse(out, "Known configured dependent Links (not a complete topology):")
		for _, dep := range p.DependentLinks {
			menuCopyLine(out, "Dependent", string(dep))
		}
		menuNotice(out, "WARNING", "If local repair or recreation is needed, these Links may lose connectivity.")
		choice.AllowDependent = true
		token += " DEPENDENTS"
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
	return executeLinkMutationWithActivation("link_set_tx_queue", domain.Link{TXQueue: policy}, l.ID, false, out, errOut, options, &record.Desired, nil, &choice)
}
