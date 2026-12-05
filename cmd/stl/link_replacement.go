package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const replacementUsage = "stl link replace (preview|stage) <old-id> (--stdin|--setup-stdin) [--confirm TOKEN] [--allow-dependent] [--json]\n  stl link replace (status|peer-setup) <old-id> [--json]\n  stl link replace (cutover|continue|verify|commit|rollback) <old-id> --confirm TOKEN [--expected-phase PHASE] [--peer-confirmed] [--json]"

type replacementResponse struct {
	SchemaVersion      int                    `json:"schema_version"`
	Operation          string                 `json:"operation"`
	Original           linkSummary            `json:"original"`
	Successor          linkSummary            `json:"successor"`
	OriginalUnderlay   domain.Underlay        `json:"original_underlay"`
	SuccessorUnderlay  domain.Underlay        `json:"successor_underlay"`
	SuccessorIPIP      *savedIPIPIntent       `json:"successor_ipip,omitempty"`
	SuccessorGRE       *domain.GREOptions     `json:"successor_gre,omitempty"`
	OriginalMTU        domain.MTUPolicy       `json:"original_mtu"`
	SuccessorMTU       domain.MTUPolicy       `json:"successor_mtu"`
	OriginalTXQueue    domain.TXQueuePolicy   `json:"original_tx_queue"`
	SuccessorTXQueue   domain.TXQueuePolicy   `json:"successor_tx_queue"`
	Confirmation       string                 `json:"confirmation,omitempty"`
	Phase              state.ReplacementPhase `json:"phase,omitempty"`
	ActionImpact       string                 `json:"action_impact"`
	InterruptionNotice string                 `json:"interruption_notice"`
	KnownDependents    []domain.LinkID        `json:"known_dependent_links,omitempty"`
	PeerConnectivity   string                 `json:"peer_connectivity"`
	SecurityNotice     string                 `json:"security_notice"`
	LocalVerified      bool                   `json:"local_verified"`
	Completed          bool                   `json:"completed"`
	SetupLink          string                 `json:"setup_link,omitempty"`
}

func replacementProjection(operation string, original state.LinkRecord, successor domain.Link, confirmation string, phase state.ReplacementPhase, dependents []domain.LinkID) replacementResponse {
	r := replacementResponse{
		SchemaVersion: jsonSchemaVersion, Operation: operation, Original: summarizeRecord(original), Successor: summarizeLink(successor),
		OriginalUnderlay: original.Desired.Underlay, SuccessorUnderlay: successor.Underlay,
		OriginalMTU: original.Desired.MTU, SuccessorMTU: successor.MTU, OriginalTXQueue: original.Desired.TXQueue, SuccessorTXQueue: successor.TXQueue,
		Confirmation: confirmation, Phase: phase, KnownDependents: dependents, PeerConnectivity: "not_measured",
		ActionImpact:       replacementActionImpact(operation, phase),
		InterruptionNotice: "Cutover can interrupt traffic and dependent Links. Local verification does not measure peer traffic. Coordinate both servers; verify both directions before commit.",
		SecurityNotice:     "Review the successor transport's authentication and confidentiality before cutover.",
	}
	if successor.Backend == domain.BackendGRE || successor.Backend == domain.BackendIPIP || successor.Backend == domain.BackendL2TPv3 {
		r.SecurityNotice = "Successor is not authenticated or encrypted; a GRE key is an identifier, not a secret."
	}
	if successor.Backend == domain.BackendGRE {
		gre := successor.GRE
		r.SuccessorGRE = &gre
	}
	if successor.Backend == domain.BackendIPIP {
		r.SuccessorIPIP = projectIPIP(successor)
	}
	// No live status inferred from prospective desired settings.
	r.Successor.DesiredLifecycle = "proposed"
	return r
}

func replacementActionImpact(action string, phase state.ReplacementPhase) string {
	switch action {
	case "preview", "status", "peer-setup", "verify":
		return "read_only"
	case "stage":
		return "stage_without_cutover"
	case "rollback":
		if phase == state.ReplacementStaged {
			return "cancel_without_cutover"
		}
	}
	return "may_interrupt_traffic"
}

func projectReplacementCurrent(r *replacementResponse, current state.Snapshot) {
	if rec, ok := current.Find(r.Original.ID); ok {
		r.Original = summarizeRecord(rec)
	} else {
		r.Original.DesiredLifecycle = "removed"
	}
	if rec, ok := current.Find(r.Successor.ID); ok {
		r.Successor = summarizeRecord(rec)
	}
}

func printReplacement(out, errOut io.Writer, jsonOutput bool, r replacementResponse) int {
	if jsonOutput {
		if json.NewEncoder(out).Encode(r) != nil {
			fmt.Fprintln(errOut, "Result output unavailable; inspect saved replacement State before retry.")
			return 1
		}
		return 0
	}
	menuField(out, "Original", fmt.Sprintf("%s / %s (%s; %s)", r.Original.Backend, r.Original.Encapsulation, r.Original.ID, r.Original.DesiredLifecycle))
	menuField(out, "Successor", fmt.Sprintf("%s / %s (%s; %s)", r.Successor.Backend, r.Successor.Encapsulation, r.Successor.ID, r.Successor.DesiredLifecycle))
	menuField(out, "Original IPs", r.Original.LocalAddress+" -> "+r.Original.PeerAddress)
	menuField(out, "Successor IPs", r.Successor.LocalAddress+" -> "+r.Successor.PeerAddress)
	menuField(out, "Original underlay", r.OriginalUnderlay.Local.String()+" -> "+r.OriginalUnderlay.Peer.String())
	menuField(out, "Successor underlay", r.SuccessorUnderlay.Local.String()+" -> "+r.SuccessorUnderlay.Peer.String())
	if r.SuccessorGRE != nil {
		menuField(out, "Successor GRE", fmt.Sprintf("key enabled=%t, key=%d, TTL=%d, TOS=%d, UDP port=%d, checksum=%t, sequence=%t, PMTUD disabled=%t", r.SuccessorGRE.KeyEnabled, r.SuccessorGRE.Key, r.SuccessorGRE.TTL, r.SuccessorGRE.TOS, r.SuccessorGRE.UDPPort, r.SuccessorGRE.Checksum, r.SuccessorGRE.Sequence, r.SuccessorGRE.DisablePMTUD))
	}
	menuField(out, "Local MTU", humanMTUPolicy(r.OriginalMTU)+" -> "+humanMTUPolicy(r.SuccessorMTU))
	if r.OriginalTXQueue != r.SuccessorTXQueue {
		menuField(out, "TX queue", fmt.Sprintf("%v -> %v (endpoint-local policy)", r.OriginalTXQueue, r.SuccessorTXQueue))
	}
	menuNotice(out, "WARNING", r.SecurityNotice)
	impact := map[string]string{
		"read_only":              "Read-only; no host changes",
		"stage_without_cutover":  "Stage only; no cutover",
		"cancel_without_cutover": "Cancel staged intent; no cutover",
		"may_interrupt_traffic":  "May interrupt traffic",
	}[r.ActionImpact]
	menuField(out, "Action impact", impact)
	menuProse(out, r.InterruptionNotice)
	for _, id := range r.KnownDependents {
		menuCopyLine(out, "Dependent Link", string(id))
	}
	if r.Phase != "" {
		menuField(out, "Phase", string(r.Phase))
	} else {
		menuProse(out, "Preview only; no Link was applied.")
	}
	if r.LocalVerified {
		menuNotice(out, "OK", "Local lifecycle verified; peer connectivity not measured.")
	}
	if r.Completed {
		menuNotice(out, "OK", "Selected local replacement action completed.")
	}
	if r.Confirmation != "" {
		menuCopyLine(out, "Confirmation", r.Confirmation)
	}
	if r.SetupLink != "" {
		menuCopyLine(out, "Successor Setup Link", r.SetupLink)
	}
	return 0
}

func replacementEngine(options *runtimeOptions, original, successor domain.Link) (*app.Engine, *runtimeOptions, error) {
	if options == nil {
		var err error
		options, err = assembleRuntimeOptionsForBackends(state.DefaultRoot, original.Backend, successor.Backend)
		if err != nil {
			return nil, nil, err
		}
	}
	e, err := buildRuntimeEngine(*options)
	return e, options, err
}

// Reuse the existing credential-free pairing contract. Protected imports
// require their own adapter's issuance and journal support; never discard
// a recipient secret to force it through an unrelated replacement path.
func replacementFromInput(input io.Reader, setup bool, original domain.Link) (domain.Link, error) {
	if !setup {
		return decodeDesiredLink(input)
	}
	raw, err := readSetupLink(input)
	if err != nil {
		return domain.Link{}, err
	}
	offer, err := pairing.DecodeSetupLink(raw)
	if err != nil {
		return domain.Link{}, err
	}
	defer offer.ClearRecipientCredential()
	if offer.IsSensitive() || offer.CredentialKind() != pairing.CredentialNone {
		return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "replacement", "", "", "protected successor requires qualified credential provisioning")
	}
	next := offer.ReceiverLink()
	next.MTU = original.MTU
	if next.Backend.SupportsLocalTXQueueEdit() {
		next.TXQueue = original.TXQueue
	}
	return next, next.Validate()
}

func replacementFailure(out, errOut io.Writer, jsonOutput bool, action string, id domain.LinkID, err error) int {
	var terminal *app.ReplacementTerminalPublicationError
	if errors.As(err, &terminal) {
		return terminalPublicationFailure(out, errOut, jsonOutput, action, terminal.Terminal, terminal.LocalVerified, false)
	}

	code := stlerr.CodeOf(err)
	if code == "" || code == stlerr.CodeInternal {
		code = stlerr.CodeState
	}
	public := stlerr.New(code, "link_replace_"+action, string(id), "", "replacement action not confirmed; inspect saved replacement status before retry")
	public.NextStep = "Use stl link replace status " + string(id) + " --json. Retain the original journal and material; use its recorded continuation or rollback. Do not repeat ordinary Remove/Create."
	public.Evidence = stlerr.EvidenceOf(err)
	// A replacement can contain several successful canonical operations
	// before a later one fails. Do not describe that last substep as the
	// whole replacement outcome (for example "not_attempted" after Pause).
	if public.Evidence != nil && public.Evidence.Stage != "protected_handoff_cleanup" {
		public.Evidence.Stage = "replacement_suboperation:" + public.Evidence.Stage
	}
	if public.Evidence != nil && public.Evidence.Stage == "protected_handoff_cleanup" {
		public.NextStep = "Use stl link retire-masque " + string(id) + " --confirm " + string(id) + " to retry exact original cleanup; do not repeat cutover or commit."
	}
	// Only known app-authored replacement details are exposed. Other
	// backend causes can contain protected input or arbitrary host output.
	observed := stlerr.Public(err)
	if observed.Operation == "replacement" && observed.Detail != "" {
		public.Detail = observed.Detail
		public.ReasonCode = observed.ReasonCode
		if observed.ReasonCode == "replacement_confirmation_stale" {
			public.NextStep = "Refresh the replacement progress screen and review the current phase before confirming again."
		}
	}
	return readCommandPublicError(out, errOut, jsonOutput, public)
}

func linkReplacementCommand(args []string, input io.Reader, out, errOut io.Writer, options *runtimeOptions) int {
	jsonOutput := slices.Contains(args, "--json")
	invalid := func() int {
		return readCommandError(out, errOut, jsonOutput, stlerr.CodeInvalid, "link_replace", replacementUsage)
	}
	if len(args) < 2 {
		return invalid()
	}
	action, id := args[0], domain.LinkID(args[1])
	if id.Validate() != nil {
		return invalid()
	}
	var confirmation string
	var expected state.ReplacementPhase
	var desiredInput, setupInput, allow, peer bool
	seen := map[string]bool{}
	for i := 2; i < len(args); i++ {
		flag := args[i]
		if seen[flag] {
			return invalid()
		}
		seen[flag] = true
		switch flag {
		case "--stdin":
			desiredInput = true
		case "--setup-stdin":
			setupInput = true
		case "--allow-dependent":
			allow = true
		case "--peer-confirmed":
			peer = true
		case "--json":
		case "--expected-phase":
			i++
			if i >= len(args) {
				return invalid()
			}
			expected = state.ReplacementPhase(args[i])
			switch expected {
			case state.ReplacementStaged, state.ReplacementSwitching, state.ReplacementTrial, state.ReplacementCommitting, state.ReplacementRollingBack:
			default:
				return invalid()
			}
		case "--confirm":
			i++
			if i >= len(args) || args[i] == "" {
				return invalid()
			}
			confirmation = args[i]
		default:
			return invalid()
		}
	}
	switch action {
	case "preview", "stage":
		if expected != "" || input == nil || desiredInput == setupInput || peer || (action == "stage") != (confirmation != "") || (action == "preview" && allow) {
			return invalid()
		}
	case "status", "peer-setup":
		if expected != "" || desiredInput || setupInput || allow || peer || confirmation != "" {
			return invalid()
		}
	case "cutover", "continue", "verify", "commit", "rollback":
		if desiredInput || setupInput || allow || confirmation == "" || (peer && action != "commit") {
			return invalid()
		}
	default:
		return invalid()
	}
	// Validate the configured execution budget before reading input. Do
	// not intercept process signals while waiting on a synchronous reader:
	// no Engine effect is possible until the complete input is validated.
	budget, timeoutErr := configuredOperationTimeout(lifecycleTimeoutEnv, lifecycleTimeLimit)
	if timeoutErr != nil {
		return readCommandError(out, errOut, jsonOutput, stlerr.CodeInvalid, "link_replace", timeoutErr.Error())
	}
	var successor domain.Link
	if action == "preview" || action == "stage" {
		s, err := state.NewFileStore(createStateRoot(options)).Load(context.Background())
		if err != nil {
			return replacementFailure(out, errOut, jsonOutput, action, id, err)
		}
		original, found := s.Find(id)
		if !found {
			return replacementFailure(out, errOut, jsonOutput, action, id, noReplacementOriginal(id))
		}
		successor, err = replacementFromInput(input, setupInput, original.Desired)
		if err != nil {
			code := stlerr.CodeInvalid
			if stlerr.CodeOf(err) == stlerr.CodeUnsupported {
				code = stlerr.CodeUnsupported
			}
			return readCommandError(out, errOut, jsonOutput, code, "link_replace", "invalid or unsupported successor input")
		}
	}
	// The active operation gets its own configured budget and graceful
	// signal cancellation. The dispatcher and Engine re-read current State
	// and perform their ordinary exact admission under canonical locks.
	ctx, cancel := signalOperationContext(budget)
	defer cancel()
	if action == "continue" && app.IsReplacementTerminalRecovery(confirmation) {
		if expected != "" {
			return invalid()
		} // terminal receipt has its own exact confirmation, not a live phase
		return recoverReplacementTerminal(ctx, options, out, errOut, jsonOutput, id, confirmation)
	}
	r, err := executeReplacementActionAtPhase(ctx, options, action, id, successor, confirmation, allow, peer, expected)
	if err != nil {
		return replacementFailure(out, errOut, jsonOutput, action, id, err)
	}
	return printReplacement(out, errOut, jsonOutput, r)
}

func noReplacementOriginal(id domain.LinkID) error {
	return stlerr.New(stlerr.CodeConflict, "replacement", string(id), "", "original Link is not committed")
}

func runReplacementAction(ctx context.Context, options *runtimeOptions, out, errOut io.Writer, jsonOutput bool, action string, id domain.LinkID, successor domain.Link, confirmation string, allow, peer bool) int {
	r, err := executeReplacementAction(ctx, options, action, id, successor, confirmation, allow, peer)
	if err != nil {
		return replacementFailure(out, errOut, jsonOutput, action, id, err)
	}
	return printReplacement(out, errOut, jsonOutput, r)
}

func executeReplacementAction(ctx context.Context, options *runtimeOptions, action string, id domain.LinkID, successor domain.Link, confirmation string, allow, peer bool) (replacementResponse, error) {
	return executeReplacementActionAtPhase(ctx, options, action, id, successor, confirmation, allow, peer, "")
}

func executeReplacementActionAtPhase(ctx context.Context, options *runtimeOptions, action string, id domain.LinkID, successor domain.Link, confirmation string, allow, peer bool, expected state.ReplacementPhase) (replacementResponse, error) {
	s, err := state.NewFileStore(createStateRoot(options)).Load(ctx)
	if err != nil {
		return replacementResponse{}, err
	}
	original, present := s.Find(id)
	op, ongoing := s.FindReplacement(id)
	if action == "preview" || action == "stage" {
		if !present {
			return replacementResponse{}, noReplacementOriginal(id)
		}
		// Omitted MTU means retain saved local policy. Explicit unmanaged
		// remains the supported opt-out; peer pairing never sets local MTU.
		if successor.MTU == (domain.MTUPolicy{}) {
			successor.MTU = original.Desired.MTU
		}
	} else {
		if !ongoing || op.Original.Desired.ID != id {
			if expected != "" {
				return replacementResponse{}, app.StaleReplacementConfirmation(id)
			}
			return replacementResponse{}, stlerr.New(stlerr.CodeConflict, "replacement", string(id), "", "no recorded replacement for this original Link")
		}
		original, successor = op.Original, op.Successor
	}
	r := replacementProjection(action, original, successor, op.Confirmation, op.Phase, op.ConfirmedDependents)
	projectReplacementCurrent(&r, s)
	if action == "status" {
		return r, nil
	}
	if action == "peer-setup" {
		offer, e := pairing.NewQuickOffer(successor, nil)
		if e != nil || offer.IsSensitive() {
			return r, stlerr.New(stlerr.CodeUnsupported, "replacement", string(id), "", "successor requires a separately protected pairing workflow")
		}
		r.SetupLink, err = offer.EncodeSetupLink()
		return r, err
	}
	e, opts, err := replacementEngine(options, original.Desired, successor)
	if err != nil {
		return r, err
	}
	if action == "preview" {
		p, err := e.PreviewReplacement(ctx, id, successor)
		if err != nil {
			return r, err
		}
		r = replacementProjection(action, p.Original, p.Successor, p.Confirmation, "", p.Dependents)
		return r, nil
	}
	var progress app.ReplacementProgress
	if action == "stage" {
		progress, err = e.StageReplacement(ctx, id, successor, confirmation, allow)
		r.Confirmation = confirmation
	} else {
		progress, err = e.AdvanceReplacementAtPhase(ctx, id, confirmation, action, peer, expected)
	}
	if err != nil {
		return r, err
	}
	r.Phase, r.LocalVerified, r.Completed = progress.Phase, progress.LocalVerified, progress.Completed
	r.KnownDependents = progress.KnownDependents
	// Explicit CLI actions operate on the current phase; report the phase
	// actually admitted under participant locks, not an earlier read.
	r.ActionImpact = replacementActionImpact(action, progress.FromPhase)
	if action == "stage" {
		return r, nil
	} // report the exact staged action, not a later actor's cutover
	// Existing receipt-bound menu offer cleanup is independent of Engine
	// retirement. Re-read the exact durable receipt; never delete on absence
	// alone or on a rollback. It is also recoverable through retire-masque.
	if progress.Completed && progress.Phase == state.ReplacementCommitting && original.Desired.Backend == domain.BackendMASQUE {
		if err := retireReplacementHandoff(opts, id); err != nil {
			return r, err
		}
	}
	current, err := state.NewFileStore(createStateRoot(options)).Load(ctx)
	if err != nil {
		return r, stlerr.Wrap(stlerr.CodeState, "replacement", string(id), "", "action returned but current State could not be confirmed; inspect before retry", err)
	}
	projectReplacementCurrent(&r, current)
	if progress.Completed && progress.Phase != state.ReplacementCommitting {
		r.Successor.DesiredLifecycle = "discarded"
	}
	return r, nil
}
