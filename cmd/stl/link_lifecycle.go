package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

const (
	// Input schema and response schema evolve independently. A future
	// change to CLI output must not silently reinterpret existing requests.
	desiredLinkSchemaVersion            = 1
	managedMTUSchemaVersion             = 2
	desiredWSSSchemaVersion             = 3
	desiredQUICSchemaVersion            = 4
	desiredQUICObfuscationSchemaVersion = 5
	desiredMASQUESchemaVersion          = 6
	desiredIPIPPortSchemaVersion        = 7
	maxDesiredLinkBytes                 = 16 * 1024
	lifecycleTimeLimit                  = 5 * time.Minute
	maxLinkJSONNesting                  = 12
)

type lifecycleResultResponse struct {
	ProviderIdentity state.ProviderIdentity   `json:"provider_identity,omitzero"`
	SchemaVersion    int                      `json:"schema_version"`
	Operation        string                   `json:"operation"`
	LinkID           domain.LinkID            `json:"link_id"`
	Changed          bool                     `json:"changed"`
	Removed          bool                     `json:"removed"`
	DesiredChanged   *bool                    `json:"desired_changed,omitempty"`
	DesiredLifecycle string                   `json:"desired_lifecycle,omitempty"`
	LocalActivation  *backend.LocalActivation `json:"local_activation,omitempty"`
	TXQueuePolicy    *domain.TXQueuePolicy    `json:"tx_queue_policy,omitempty"`
	DependentLinks   []domain.LinkID          `json:"known_dependent_links,omitempty"`
}

type lifecycleFailureResponse struct {
	SchemaVersion          int                     `json:"schema_version"`
	Error                  *stlerr.Error           `json:"error"`
	Outcome                string                  `json:"outcome"`
	ReconciliationRequired bool                    `json:"reconciliation_required"`
	PartialResult          *lifecyclePartialResult `json:"partial_result,omitempty"`
	DependentLinks         []domain.LinkID         `json:"known_dependent_links,omitempty"`
}

type lifecyclePartialResult struct {
	LinkID  domain.LinkID `json:"link_id"`
	Changed bool          `json:"changed"`
	Removed bool          `json:"removed"`
}

// An intentional mutating command calls only the existing atomic, owned
// Engine Ensure/Remove lifecycle. It never shells out using JSON payloads.
func linkLifecycleCommand(args []string, input io.Reader, stdout, stderr io.Writer, options *runtimeOptions) int {
	jsonOutput := slices.Contains(args, "--json")
	if len(args) == 0 {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_mutation", "missing lifecycle operation")
	}
	args, guard, guardErr := parseSavedPrecondition(args)
	if guardErr != nil {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_mutation", guardErr.Error())
	}
	var operation string
	var desired domain.Link
	var id domain.LinkID
	switch args[0] {
	case "ensure":
		operation = "link_ensure"
		if input == nil || !((len(args) == 2 && args[1] == "--stdin") ||
			(len(args) == 3 && args[1] == "--stdin" && args[2] == "--json")) {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "usage: stl link ensure --stdin [--json]")
		}
		var err error
		desired, err = decodeDesiredLink(input)
		if err != nil {
			// Syntax and malformed schema are invalid, while an explicitly
			// unsupported schema version or domain capability is unsupported.
			// Never expose the decoder's raw error or desired state here.
			code := stlerr.CodeInvalid
			if stlerr.CodeOf(err) == stlerr.CodeUnsupported {
				code = stlerr.CodeUnsupported
			}
			return readCommandError(stdout, stderr, jsonOutput, code, operation, "desired Link JSON is invalid or unsupported")
		}
		id = desired.ID
	case "repair":
		operation = "link_repair"
		if !((len(args) == 4 && args[2] == "--confirm") ||
			(len(args) == 5 && args[2] == "--confirm" && args[4] == "--json")) {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "usage: stl link repair <id> --confirm <id> [--json]")
		}
		id = domain.LinkID(args[1])
		if err := id.Validate(); err != nil || args[1] != args[3] {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "Link ID and explicit confirmation must match")
		}
	case "pause", "resume", "restart":
		operation = "link_" + args[0]
		usage := "usage: stl link " + args[0] + " <id> --confirm <id>"
		if args[0] != "resume" {
			usage += " [--allow-dependent]"
		}
		usage += " [--json]"
		if len(args) < 4 || args[2] != "--confirm" || args[1] != args[3] {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, usage)
		}
		id = domain.LinkID(args[1])
		if id.Validate() != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, usage)
		}
		choice := app.ActivationRequest{Action: args[0]}
		seenJSON := false
		for _, flag := range args[4:] {
			switch {
			case flag == "--json" && !seenJSON:
				seenJSON = true
			case flag == "--allow-dependent" && !choice.AllowDependent && args[0] != "resume":
				choice.AllowDependent = true
			default:
				return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, usage)
			}
		}
		return executeLinkMutationWithActivation(operation, desired, id, jsonOutput, stdout, stderr, options, nil, nil, &choice, guard)
	case "set-tx-queue":
		return linkTXQueueCommand(args, stdout, stderr, options, guard)
	case "set-mtu":
		operation = "link_set_mtu"
		const usage = "usage: stl link set-mtu <id> <auto|unmanaged|bytes> --confirm <id> [--allow-dependent] [--json]"
		if len(args) < 5 || args[3] != "--confirm" {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, usage)
		}
		id = domain.LinkID(args[1])
		if err := id.Validate(); err != nil || args[1] != args[4] {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "Link ID and explicit confirmation must match")
		}
		var err error
		desired.MTU, err = parseSavedMTUPolicy(args[2])
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "choose auto, unmanaged or a valid MTU byte count")
		}
		choice := app.ActivationRequest{Action: "set-mtu"}
		seenJSON := false
		for _, flag := range args[5:] {
			switch {
			case flag == "--json" && !seenJSON:
				seenJSON = true
			case flag == "--allow-dependent" && !choice.AllowDependent:
				choice.AllowDependent = true
			default:
				return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, usage)
			}
		}
		return executeLinkMutationWithActivation(operation, desired, id, jsonOutput, stdout, stderr, options, nil, nil, &choice, guard)
	case "remove":
		operation = "link_remove"
		if !((len(args) == 4 && args[2] == "--confirm") ||
			(len(args) == 5 && args[2] == "--confirm" && args[4] == "--json")) {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "usage: stl link remove <id> --confirm <id> [--json]")
		}
		id = domain.LinkID(args[1])
		if err := id.Validate(); err != nil || args[1] != args[3] {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "Link ID and explicit confirmation must match")
		}
	default:
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_mutation", "unknown lifecycle operation")
	}
	return executeLinkMutationWithActivation(operation, desired, id, jsonOutput, stdout, stderr, options, nil, nil, nil, guard)
}

func parseSavedMTUPolicy(raw string) (domain.MTUPolicy, error) {
	var mtu domain.MTUPolicy
	switch raw {
	case "auto":
		mtu.Mode = domain.MTUAuto
	case "unmanaged":
		mtu.Mode = domain.MTUUnmanagedExplicit
	default:
		bytes, err := strconv.Atoi(raw)
		if err != nil {
			return mtu, err
		}
		mtu = domain.MTUPolicy{Mode: domain.MTUManual, Bytes: bytes}
	}
	return mtu, mtu.Validate()
}

// All lifecycle mutations delegate ownership and rollback to the same Engine.
func executeLinkMutation(operation string, desired domain.Link, id domain.LinkID,
	jsonOutput bool, stdout, stderr io.Writer, options *runtimeOptions) int {
	return executeLinkMutationConditional(operation, desired, id, jsonOutput, stdout, stderr, options, nil)
}

// The menu alone can pass a previewed desired Link to the same mutation
// executor. Direct CLI operations select the current committed identity.
func executeLinkMutationConditional(operation string, desired domain.Link, id domain.LinkID,
	jsonOutput bool, stdout, stderr io.Writer, options *runtimeOptions, expected *domain.Link) int {
	return executeLinkMutationControlled(operation, desired, id, jsonOutput, stdout, stderr, options, expected, nil)
}

func executeLinkMutationRecipient(operation string, desired domain.Link, id domain.LinkID,
	jsonOutput bool, stdout, stderr io.Writer, options *runtimeOptions, credential []byte) int {
	return executeLinkMutationControlled(operation, desired, id, jsonOutput, stdout, stderr, options, nil, credential)
}

func executeLinkMutationControlled(operation string, desired domain.Link, id domain.LinkID,
	jsonOutput bool, stdout, stderr io.Writer, options *runtimeOptions, expected *domain.Link, credential []byte) int {
	return executeLinkMutationWithActivation(operation, desired, id, jsonOutput, stdout, stderr, options, expected, credential, nil)
}

func executeLinkMutationWithActivation(operation string, desired domain.Link, id domain.LinkID,
	jsonOutput bool, stdout, stderr io.Writer, options *runtimeOptions, expected *domain.Link, credential []byte, activation *app.ActivationRequest, guards ...*app.SavedPrecondition) int {
	if len(credential) != 0 && (operation != "link_import" || desired.Backend != domain.BackendWireGuard) {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "invalid protected import operation")
	}
	savedOperation := operation == "link_remove" || operation == "link_repair" || operation == "link_set_mtu" || activation != nil
	if expected != nil && (!savedOperation || expected.ID != id) {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation,
			"conditional saved Link identity does not match")
	}
	if options == nil {
		var err error
		if operation == "link_remove" {
			options, err = savedRuntimeOptionsForMutation(state.DefaultRoot, id, true, guards...)
		} else if savedOperation {
			options, err = productionSavedRuntimeOptions(id, guards...)
		} else {
			options, err = productionRuntimeOptions()
		}
		if err != nil {
			if (operation == "link_repair" || operation == "link_set_mtu" || activation != nil) && errors.Is(err, state.ErrNotFound) {
				missing := stlerr.New(stlerr.CodeConflict, operation, string(id), "", "Link is not committed")
				missing.ReasonCode = "saved_link_not_committed"
				return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeConflict, operation, nil,
					"Link is not committed; no new Link will be created", preflightEvidence(), missing)
			}
			return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeState, operation, nil,
				"cannot initialize backend/runtime; no success is confirmed", preflightEvidence(), nil)
		}
	}
	if len(credential) != 0 {
		registered := false
		for _, candidate := range options.backends {
			if candidate != nil && candidate.Kind() == domain.BackendWireGuard {
				registered = true
				break
			}
		}
		if !registered {
			return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, operation, nil,
				"protected WireGuard backend is unavailable; no mutation attempted", preflightEvidence(), nil)
		}
	}
	engine, err := buildRuntimeEngine(*options)
	if err != nil {
		return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeState, operation, nil,
			"cannot initialize Link Engine; no success is confirmed", preflightEvidence(), nil)
	}

	ctx, cancel, timeoutErr := signalLinkOperationContext(lifecycleTimeLimit)
	if timeoutErr != nil {
		return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, nil, timeoutErr.Error(), preflightEvidence(), nil)
	}
	defer cancel()
	if len(guards) != 0 && guards[0] != nil {
		p := *guards[0]
		p.LinkID = id
		ctx = app.WithSavedPrecondition(ctx, p)
		if activation != nil && p.ExpectedDependents != nil {
			choice := *activation
			choice.ExpectedDependents = p.ExpectedDependents
			activation = &choice
		}
	}
	// Capture the exact menu-owned receiver offer before the Engine retires
	// committed Link identity and credentials. This read never blocks the
	// owner-scoped tunnel Remove; any cleanup problem is reported afterwards.
	var protectedRemoval *protectedHandoffRemoval
	var protectedRemovalErr error
	if operation == "link_remove" {
		protectedRemoval, protectedRemovalErr = prepareProtectedHandoffRemoval(options, id)
	}
	var result app.Result
	switch operation {
	case "link_ensure":
		result, err = engine.Ensure(ctx, desired)
	case "link_import":
		if len(credential) != 0 {
			keys, keyErr := wgbackend.NewKeyStore(options.stateRoot)
			if keyErr != nil {
				return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeState, operation, nil,
					"cannot initialize protected WireGuard recipient store", preflightEvidence(), nil)
			}
			result, err = engine.EnsureImportedRecipientAdmitted(ctx, desired, credential, keys,
				lockedImportReceiverAdmission(options))
		} else {
			result, err = engine.EnsureImported(ctx, desired)
		}
	case "link_repair":
		result, err = engine.Repair(ctx, id, expected)
	case "link_set_mtu":
		if activation != nil {
			result, err = engine.SetMTUWithActivation(ctx, id, desired.MTU, *activation)
		} else {
			result, err = engine.SetMTU(ctx, id, expected, desired.MTU)
		}
	case "link_set_tx_queue":
		if activation == nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "invalid local queue operation")
		}
		result, err = engine.SetTXQueue(ctx, id, desired.TXQueue, *activation)
	case "link_pause", "link_resume", "link_restart":
		if activation == nil || "link_"+activation.Action != operation {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, operation, "invalid local lifecycle operation")
		}
		result, err = engine.ActivateSaved(ctx, id, *activation)
	case "link_remove":
		if expected != nil {
			result, err = engine.RemoveIfUnchanged(ctx, *expected)
		} else if protectedRemoval != nil {
			// The private original was validated before acquiring Engine's
			// lock. A changed committed sender must not be removed using
			// that earlier offer identity, even from the CLI path.
			result, err = engine.RemoveIfUnchanged(ctx, protectedRemoval.originalDesired)
		} else {
			result, err = engine.Remove(ctx, id)
		}
	default:
		return lifecycleFailure(stdout, stderr, jsonOutput, stlerr.CodeInternal, operation, nil,
			"unknown internal Link operation")
	}
	if err != nil {
		code := stlerr.CodeOf(err)
		if expected != nil && code == stlerr.CodeConflict {
			return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, code, operation, &result,
				"Saved Link changed since preview or operation conflicted; review current Link state before retry",
				stlerr.EvidenceOf(err), err)
		}
		return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, code, operation, &result,
			"Link operation did not complete successfully; inspect current Link status/state before retry",
			stlerr.EvidenceOf(err), err)
	}
	if result.LinkID != id || (operation == "link_remove" && !result.Removed) ||
		(operation != "link_remove" && result.Removed) {
		return lifecycleFailure(stdout, stderr, jsonOutput, stlerr.CodeInternal, operation, &result,
			"Link Engine returned an inconsistent lifecycle result; reconcile before retry")
	}

	if operation == "link_remove" {
		ipsecHandled, ipsecCleanupErr := retireIPsecProtectedHandoff(options, id, protectedRemoval)
		if ipsecHandled {
			protectedRemovalErr = ipsecCleanupErr
		} else if ipsecCleanupErr != nil {
			protectedRemovalErr = ipsecCleanupErr
		} else if protectedRemovalErr == nil {
			protectedRemovalErr = protectedRemoval.retireAfterRemove(options)
		}
		if protectedRemovalErr != nil {
			var guidance error
			if ipsecHandled {
				guidance = ipsecHandoffCleanupFailure(id)
			}
			return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, stlerr.CodeState, operation, &result,
				"Link was removed, but its original protected receiver Setup Link cleanup is incomplete; do not repeat Remove",
				&stlerr.OperationEvidence{Stage: "protected_handoff_cleanup", HostMutation: "attempted",
					DesiredState: "committed", Rollback: "not_required"}, guidance)
		}
	}
	if jsonOutput {
		resp := lifecycleResultResponse{SchemaVersion: jsonSchemaVersion, Operation: operation,
			LinkID: id, Changed: result.Changed, Removed: result.Removed, ProviderIdentity: result.ProviderIdentity}
		if operation == "link_set_mtu" || activation != nil {
			resp.DesiredChanged = &result.DesiredChanged
		}
		if operation == "link_set_tx_queue" {
			resp.TXQueuePolicy = &desired.TXQueue
		}
		if activation != nil {
			resp.DesiredLifecycle = "active"
			if activation.Action == "pause" || (operation == "link_set_tx_queue" || operation == "link_set_mtu") && result.LocalActivation != nil && (result.LocalActivation.State == "absent" || result.LocalActivation.State == "down") {
				resp.DesiredLifecycle = "paused"
			}
			resp.LocalActivation = result.LocalActivation
			resp.DependentLinks = result.DependentLinks
		}
		if err := json.NewEncoder(stdout).Encode(resp); err != nil {
			fmt.Fprintln(stderr, "Link operation may have completed but the machine result could not be written")
			return 1
		}
		return 0
	}
	if operation == "link_set_tx_queue" {
		fmt.Fprintf(stdout, "Link %s: TX Queue %s. Desired state changed: %t; local resources changed: %t. Peer traffic not tested.\n",
			id, humanTXQueuePolicy(desired.TXQueue), result.DesiredChanged, result.Changed)
		if result.LocalActivation != nil {
			fmt.Fprintf(stdout, "Verified local interface state: %s\n", result.LocalActivation.State)
		}
		return 0
	}
	if activation != nil && operation != "link_set_mtu" {
		fmt.Fprintf(stdout, "Link %s: %s; desired intent changed: %t; local resources changed: %t. Peer traffic not tested.\n", id, activation.Action, result.DesiredChanged, result.Changed)
		if result.LocalActivation != nil {
			fmt.Fprintf(stdout, "Verified local interface state: %s\n", result.LocalActivation.State)
		}
		if len(result.DependentLinks) > 0 {
			fmt.Fprintf(stdout, "Known configured dependent Links: %v\n", result.DependentLinks)
		}
		return 0
	}
	if operation == "link_repair" {
		if result.Changed {
			fmt.Fprintf(stdout, "Link %s repaired locally; owned resources verified. Peer traffic not tested.\n", id)
		} else {
			fmt.Fprintf(stdout, "Link %s already matches saved local intent; peer traffic not tested.\n", id)
		}
		return 0
	}
	if operation == "link_set_mtu" {
		fmt.Fprintf(stdout, "Link %s local MTU policy: %s. Desired state changed: %t; local resources changed: %t. Peer traffic not tested.\n",
			id, humanMTUPolicy(desired.MTU), result.DesiredChanged, result.Changed)
		return 0
	}
	if operation != "link_remove" {
		if result.Changed {
			if operation == "link_import" {
				fmt.Fprintf(stdout, "Link %s imported; changes applied and verified\n", id)
			} else {
				fmt.Fprintf(stdout, "Link %s ensured; changes applied and verified\n", id)
			}
		} else {
			fmt.Fprintf(stdout, "Link %s already matches desired state\n", id)
		}
	} else {
		fmt.Fprintf(stdout, "Link %s removed via canonical Engine\n", id)
	}
	return 0
}

func preflightEvidence() *stlerr.OperationEvidence {
	return &stlerr.OperationEvidence{Stage: "preflight", HostMutation: "not_attempted",
		DesiredState: "no_commit_attempted", Rollback: "not_required"}
}

func lifecycleFailure(stdout, stderr io.Writer, jsonOutput bool, code stlerr.Code, operation string, result *app.Result, detail string) int {
	return lifecycleFailureWithEvidence(stdout, stderr, jsonOutput, code, operation, result, detail, nil, nil)
}

// Only separately authored public guidance and typed stage metadata are used.
// Do not forward an Engine/backend error's raw Detail or underlying cause.
func lifecycleFailureWithEvidence(stdout, stderr io.Writer, jsonOutput bool, code stlerr.Code, operation string,
	result *app.Result, detail string, evidence *stlerr.OperationEvidence, observed error) int {
	if code == "" {
		code = stlerr.CodeInternal
	}
	// Error details here are authored literals, never the raw OS, backend,
	// private state, caller-provided JSON or credential-bearing exception.
	safe := stlerr.WithGuidance(stlerr.New(code, operation, "", "", detail))
	// MASQUE handoff inputs are private and operator-facing. Generic Link-ID
	// advice is misleading for a malformed file or a mismatched digest.
	// Match only authored public literals, never arbitrary secret-bearing errors.
	switch {
	case operation == "link_preview-masque" && detail == "preview-masque: invalid private handoff",
		(operation == "link_import-masque" || operation == "link_resume-masque") &&
			(detail == operation[len("link_"):]+": unverified private MASQUE handoff"):
		safe.ReasonCode = "masque_offer_invalid"
		safe.NextStep = "Obtain the complete original private MASQUE receiver file; do not edit or truncate it. Retry preview-masque --stdin with that file. No Link change was requested."
	case (operation == "link_import-masque" || operation == "link_resume-masque") &&
		strings.HasSuffix(detail, ": private MASQUE handoff confirmation hash mismatch"):
		safe.ReasonCode = "masque_offer_confirmation_mismatch"
		safe.NextStep = "Verify the exact original receiver file SHA256 through a trusted channel, then use that digest with --confirm. No imported Link was changed."
	case operation == "link_create-masque" &&
		detail == "create-masque: this host does not uniquely own the requested MASQUE physical source":
		safe.ReasonCode = "masque_source_not_assigned"
		safe.NextStep = "Run ip address show on THIS server and choose its uniquely assigned physical IPv4/IPv6 address before creating keys. Peer connectivity is not required."
	}
	var observedPublic *stlerr.Error
	if observed != nil {
		// Retain the original errors.Is cause chain, but project only
		// validated identifiers and typed reasons. Never forward raw
		// command output, arbitrary Details, or credential-bearing causes.
		observedPublic = stlerr.Public(observed)
		if domain.LinkID(observedPublic.ObjectID).Validate() == nil {
			safe.ObjectID = observedPublic.ObjectID
		}
		switch domain.Backend(observedPublic.Backend) {
		case domain.BackendGRE, domain.BackendIPIP, domain.BackendL2TPv3, domain.BackendWireGuard, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC, domain.BackendIPsec, domain.BackendMASQUE, domain.BackendSpoof:
			safe.Backend = observedPublic.Backend
		}
	}
	// A normal MASQUE Remove can commit its original State/receipt and
	// then fail only during protected mTLS retirement. Do not infer that
	// outcome from a missing Link or error text: require the Engine's
	// positive Remove result, committed stage and typed MASQUE backend.
	// Reconcile and explicit retirement already provide that same proof
	// through their receipt-bound command paths.
	committedMASQUEMaterial := evidence != nil && evidence.Stage == "credential_retirement" &&
		evidence.DesiredState == "committed" && result != nil && result.Removed &&
		((operation == "link_reconcile-masque" || operation == "link_retire-masque") ||
			(operation == "link_remove" && observedPublic != nil &&
				observedPublic.Backend == string(domain.BackendMASQUE)))
	if evidence != nil {
		copy := *evidence
		safe.Evidence = &copy
		// Only the canonical Engine can attest that Apply was not invoked.
		// The old top-level v1 "unconfirmed"/reconciliation fields remain
		// unchanged; consumers opt into the additive evidence object.
		switch {
		case evidence.Stage == "credential_provision" && evidence.CredentialProvision == "attempted":
			safe.ReasonCode = "credential_provision_outcome_unverified"
			safe.NextStep = "A protected local key write was attempted; reconcile the exact key identity and saved Link intent before retry. No backend Apply was invoked."
		case observedPublic != nil && observedPublic.ReasonCode == "kernel_module_not_loaded" && operation == "link_remove":
			safe.ReasonCode = "kernel_module_not_loaded"
			safe.NextStep = "Remove must not require Create preparation or a reachable peer. Local owner/vacancy inspection is currently unverified; inspect the saved Link and its exact local resources before owner-scoped reconciliation. Do not erase State or unrelated interfaces."
		case observedPublic != nil && observedPublic.ReasonCode == "kernel_module_not_loaded":
			safe.ReasonCode = "kernel_module_not_loaded"
			safe.NextStep = "Inspect the matching kernel module and supported host packages; load it only with operator authorization, then retry read-only checks."
		case evidence.DesiredState == "visible_unconfirmed":
			safe.ReasonCode = "state_publication_uncertain"
			safe.NextStep = "Inspect saved desired state and live owned resources before retrying or removing anything; a publication may be visible without durable confirmation."
		case committedMASQUEMaterial:
			safe.ReasonCode = "masque_material_retirement_incomplete"
			id := "ID"
			if result != nil && result.LinkID.Validate() == nil {
				id = string(result.LinkID)
			}
			safe.NextStep = "The MASQUE Link is already removed, but its original mTLS material retirement is incomplete and the saved receiver Setup Link has not been cleaned up. Inspect the exact removal receipt and original host absence, then use stl link retire-masque " + id + " --confirm " + id + " --json to finish both stages. Do not repeat Remove or erase unverified files."
		case evidence.Stage == "protected_handoff_cleanup" && evidence.DesiredState == "committed":
			safe.ReasonCode = "protected_handoff_cleanup_incomplete"
			safe.NextStep = "The Link is already removed. Its original private Setup Link may remain under STL's receiver-handoffs directory. Inspect only this ID's exact protected file and ownership before retiring it; do not rerun Remove or delete unrelated files."
		case evidence.DesiredState == "committed":
			safe.ReasonCode = "post_commit_cleanup_incomplete"
			safe.NextStep = "The desired-state commit completed; inspect the remaining owned service or credential cleanup before retrying."
		case evidence.Rollback == "incomplete":
			safe.ReasonCode = "rollback_incomplete"
			safe.NextStep = "Inspect and reconcile the exact owned resources and local state; do not repeat mutation while compensation is incomplete."
		case evidence.Rollback == "completed_unverified":
			safe.ReasonCode = "rollback_completed_unverified"
			safe.NextStep = "Owned rollback returned successfully, but recheck live Link identity and saved state before retrying."
		case evidence.HostMutation == "not_attempted" && errors.Is(observed, context.DeadlineExceeded):
			safe.ReasonCode = "operation_deadline_exceeded_before_apply"
			safe.NextStep = "Operation timed out before backend Apply; inspect Link state, lock contention and host availability before retrying explicitly."
		case evidence.HostMutation == "not_attempted" && errors.Is(observed, context.Canceled):
			safe.ReasonCode = "operation_cancelled_before_apply"
			safe.NextStep = "Operation was canceled before backend Apply; inspect Link state and retry only if still intended."
		case observedPublic != nil && observedPublic.Code == stlerr.CodeInspect &&
			observedPublic.Backend == string(domain.BackendIPIP) &&
			observedPublic.ReasonCode == "ipip_kernel_inventory_unverified" &&
			(evidence.Stage == "inspect" || evidence.Stage == "plan") &&
			evidence.HostMutation == "not_attempted" && evidence.DesiredState == "no_commit_attempted" &&
			evidence.Rollback == "not_required":
			// Initial and post-lock re-inspection are both before Engine Apply.
			// Do not override real cancellation, rollback or post-Apply evidence.
			safe.ReasonCode = "ipip_kernel_inventory_unverified"
			safe.NextStep = "On THIS server inspect ip -details -json link show type ipip and the ipip module. Invalid/incomplete inventory is not a free interface or an empty Link list. Correct module/iproute2 readiness before retrying; do not erase State or other interfaces. Engine did not invoke host Apply."
		case observedPublic != nil && observedPublic.Code == stlerr.CodeConflict &&
			observedPublic.Backend == string(domain.BackendIPIP) &&
			observedPublic.ReasonCode == "ipip_underlay_pair_occupied" &&
			(evidence.Stage == "validate" || evidence.Stage == "plan") &&
			evidence.HostMutation == "not_attempted" && evidence.DesiredState == "no_commit_attempted" &&
			evidence.Rollback == "not_required":
			safe.ReasonCode, safe.Detail, safe.NextStep = observedPublic.ReasonCode, observedPublic.Detail, observedPublic.NextStep
		case observedPublic != nil && observedPublic.Code == stlerr.CodeConflict &&
			observedPublic.Backend == string(domain.BackendIPsec) &&
			observedPublic.ReasonCode == "ipsec_mtu_repair_required" &&
			(observedPublic.ObjectID != "" && domain.LinkID(observedPublic.ObjectID).Validate() == nil) &&
			evidence.Stage == "validate" && evidence.HostMutation == "not_attempted" &&
			evidence.DesiredState == "no_commit_attempted" && evidence.Rollback == "not_required" &&
			evidence.CredentialProvision == "":
			// Authored Engine guidance for a proven pre-effect transition
			// boundary; never substitute this for failed journal recovery.
			safe.ReasonCode = observedPublic.ReasonCode
			safe.Detail = observedPublic.Detail
			safe.NextStep = observedPublic.NextStep
		case observedPublic != nil && evidence.HostMutation == "not_attempted" &&
			evidence.DesiredState == "no_commit_attempted" && evidence.Rollback == "not_required" &&
			(operation == "link_remove" || operation == "link_reconcile-ipsec") &&
			((observedPublic.Backend == string(domain.BackendIPsec) && observedPublic.ReasonCode == "ipsec_remove_runtime_unverified") ||
				(observedPublic.Backend == string(domain.BackendL2TPv3) && observedPublic.ReasonCode == "l2tpv3_kernel_inventory_unverified")):
			safe.ReasonCode, safe.Detail, safe.NextStep = observedPublic.ReasonCode, observedPublic.Detail, observedPublic.NextStep
		case evidence.HostMutation == "not_attempted" && operation == "link_remove":
			safe.ReasonCode = "rejected_before_host_apply"
			safe.NextStep = "Inspect only this Link's saved owner identity, local kernel, firewall, helper and recovery journal. No remote connectivity or Create preparation is needed; reconcile uncertain resources before retrying removal. Engine did not invoke host Apply."
		case observedPublic != nil && observedPublic.ReasonCode == "local_underlay_unverified" &&
			operation != "link_remove" && evidence.HostMutation == "not_attempted" && (evidence.Stage == "preflight" || evidence.Stage == "plan" || evidence.Stage == "validate"):
			if errors.Is(observed, linux.ErrOutputLimit) || errors.Is(observed, ipsecbackend.ErrBoundedOutput) {
				safe.ReasonCode = "local_underlay_capture_limited"
				safe.NextStep = "The bounded local IPv4 inventory output exceeded its capture limit. Inspect ip -json address show on THIS server and restore reliable read-only inventory before importing; no backend Apply was attempted."
			} else {
				safe.ReasonCode = "local_underlay_unverified"
				safe.NextStep = "Inspect ip -json address show on THIS server. Choose a uniquely assigned local IPv4/interface in the menu or correct the request's local underlay IP. Creating or importing does not require peer reachability; no host Apply was invoked."
			}
		case observedPublic != nil && evidence.Stage == "validate" &&
			evidence.HostMutation == "not_attempted" &&
			(observedPublic.Backend == string(domain.BackendWireGuardWSS) ||
				observedPublic.Backend == string(domain.BackendWireGuardQUIC)) &&
			(observedPublic.ReasonCode == "wg_firewall_pre_guard_conflict" ||
				observedPublic.ReasonCode == "wg_firewall_inventory_unverified"):
			// These fields originate in the typed, sanitized shared firewall
			// verifier. Preserve evidence and the legacy top-level category.
			safe.ReasonCode = observedPublic.ReasonCode
			safe.Detail = observedPublic.Detail
			safe.NextStep = observedPublic.NextStep
		case evidence.HostMutation == "not_attempted":
			safe.ReasonCode = "rejected_before_host_apply"
			safe.NextStep = "Correct prerequisites or conflicting intent, then inspect Link state read-only before retrying; Engine did not invoke host Apply."
		}
		// Report the specific trust/check boundary without disclosing a
		// raw OS error, unit payload, path or subprocess output. The rollback
		// outcome remains separately visible in the evidence and reason code.
		if evidence.Stage == "persistence" {
			if kind, ok := linux.RestoreFailureOf(observed); ok {
				safe.NextStep = restoreFailureGuidance(kind) + " " + safe.NextStep
			}
		}
		if evidence.CredentialProvision == "attempted" && evidence.Stage != "credential_provision" {
			safe.NextStep += " A protected key write was also attempted; verify its exact identity before any retry or replacement."
		}
	}
	// GRE Plan has a narrow allowlist of typed, authored and secret-safe
	// backend reasons. Preserve the precise failed pre-Apply prerequisite
	// instead of overwriting it with the generic rejected_before_host_apply.
	if observedPublic != nil && evidence != nil &&
		evidence.Stage == "plan" && evidence.HostMutation == "not_attempted" &&
		observedPublic.Backend == string(domain.BackendGRE) && operation != "link_remove" &&
		!errors.Is(observed, context.DeadlineExceeded) && !errors.Is(observed, context.Canceled) {
		// An actual interruption must never be overwritten by an advisory
		// GRE route/source reason from an earlier planning observation.
		switch observedPublic.ReasonCode {
		case "gre_underlay_route_unverified", "gre_underlay_source_mismatch",
			"gre_firewall_readback_unverified", "gre_firewall_ownership_unverified",
			"gre_firewall_route_drift", "gre_receive_port_occupied":
			if observedPublic.NextStep != "" {
				safe.ReasonCode = observedPublic.ReasonCode
				safe.NextStep = observedPublic.NextStep
			}
		}
	}
	// An independently verified local inventory can distinguish a wrong
	// receiver address from ambiguous assignment and an unknown observation.
	// Share this classification across every native/managed backend that uses
	// ResolveConfiguredUnderlay. Do not parse raw kernel text or infer that a
	// mismatching Setup Link was intentionally addressed to another host.
	if observedPublic != nil && observedPublic.ReasonCode == "local_underlay_unverified" &&
		evidence != nil && (evidence.Stage == "preflight" || evidence.Stage == "plan" || evidence.Stage == "validate") && evidence.HostMutation == "not_attempted" &&
		evidence.CredentialProvision != "attempted" && operation != "link_remove" &&
		!errors.Is(observed, context.DeadlineExceeded) && !errors.Is(observed, context.Canceled) {
		switch {
		case errors.Is(observed, linux.ErrUnderlayLocalNotAssigned):
			safe.ReasonCode = "local_underlay_not_assigned"
			safe.NextStep = "The configured local receiver IPv4 is not assigned to THIS host. Inspect ip -json address show; verify BOTH endpoints on the sender and create a fresh Setup Link if the recipient or IP was mistaken. No backend Apply was attempted."
		case errors.Is(observed, linux.ErrUnderlayLocalAmbiguous):
			safe.ReasonCode = "local_underlay_ambiguous"
			safe.NextStep = "The receiver IPv4 is assigned on multiple local interfaces. Inspect ip -json address show and resolve the ambiguity before retrying. This does not prove which host was intended; no backend Apply was attempted."
		}
	}
	// The IPsec backend can perform one final local IPv4 read inside Apply,
	// AFTER the Engine has durably prepared the owner-scoped XFRM journal.
	// Preserve the typed interruption/assignment cause, but never imply
	// Host Apply or protected staging was not entered at this point.
	if evidence != nil && evidence.Stage == "apply" &&
		evidence.HostMutation == "attempted" &&
		(evidence.Rollback == "unavailable" || evidence.Rollback == "not_required") &&
		observedPublic != nil && observedPublic.Backend == string(domain.BackendIPsec) &&
		errors.Is(observed, ipsecbackend.ErrCreateDeviceUnderlayRecheck) {
		safe.NextStep = "IPsec Apply was entered, but the final local IPv4 check failed before XFRM device creation. Inspect ip -json address show and this Link's exact protected PSK, pending State and XFRM/VICI journals. Do not blindly retry, delete staged material or adopt foreign resources; reconcile first."
		switch {
		case errors.Is(observed, context.Canceled):
			safe.ReasonCode = "ipsec_xfrm_underlay_cancelled"
		case errors.Is(observed, context.DeadlineExceeded):
			safe.ReasonCode = "ipsec_xfrm_underlay_timed_out"
		case errors.Is(observed, ipsecbackend.ErrBoundedOutput):
			safe.ReasonCode = "ipsec_xfrm_underlay_capture_limited"
		case errors.Is(observed, linux.ErrUnderlayLocalNotAssigned):
			safe.ReasonCode = "ipsec_xfrm_underlay_not_assigned"
		case errors.Is(observed, linux.ErrUnderlayLocalAmbiguous):
			safe.ReasonCode = "ipsec_xfrm_underlay_ambiguous"
		default:
			// Malformed or unavailable inventory never proves a wrong host.
			safe.ReasonCode = "ipsec_xfrm_underlay_unverified"
		}
	}
	// Only explicitly typed Engine WSS identity/journal denials get a
	// specific operator action. Never parse raw backend text or infer
	// absence from a failed inspection, and never override a post-Apply
	// ambiguity with an apparently safe retry instruction.
	if observedPublic != nil && observedPublic.Code == stlerr.CodeConflict &&
		observedPublic.Backend == string(domain.BackendWireGuardWSS) &&
		domain.LinkID(observedPublic.ObjectID).Validate() == nil &&
		(evidence == nil || evidence.HostMutation == "not_attempted") {
		switch observedPublic.ReasonCode {
		case "wss_original_superseded":
			safe.ReasonCode = "wss_original_superseded"
			safe.NextStep = "This WSS original was explicitly superseded and cannot be automatically restored or re-ensured. Inspect stl link plan-wss-replacement " +
				observedPublic.ObjectID + " --json and check the new Link on both peers. Preserve old resource claims and credentials pending exact proven retirement."
		case "wss_crash_quarantined", "wss_original_unverified":
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = "The old original may remain active in another network namespace. Do not repeat blocked Ensure/Remove or erase the original State, journal, guard or credentials. Run stl link plan-wss-replacement " +
				observedPublic.ObjectID + " --json for safe original reconciliation or a new independent WSS peer pair with disjoint resources; no reboot is required for that separate Link when host admission succeeds."
		}
	}
	// Recovery guidance is authored by the Engine from the durable
	// Link-specific journal, not inferred from daemon error text.
	if observedPublic != nil && (observedPublic.Backend == string(domain.BackendIPsec) || observedPublic.Backend == string(domain.BackendWireGuardWSS)) &&
		domain.LinkID(observedPublic.ObjectID).Validate() == nil && observedPublic.NextStep != "" {
		switch observedPublic.ReasonCode {
		case "wss_activation_journal_not_published", "wss_activation_journal_publication_unverified":
			if observedPublic.Backend == string(domain.BackendWireGuardWSS) && evidence != nil && evidence.Stage == "wss_prepare" && evidence.HostMutation == "not_attempted" {
				safe.ReasonCode = observedPublic.ReasonCode
				safe.NextStep = observedPublic.NextStep
			}
		case "wss_activation_recovery_required", "ipsec_paused_reapply_recovery_required", "ipsec_reapply_owner_verification_required",
			"ipsec_xfrm_recovery_required", "ipsec_remove_recovery_required", "ipsec_remove_generation_unverified", "ipsec_handoff_cleanup_incomplete":
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = observedPublic.NextStep
			if evidence != nil && evidence.DesiredState == "visible_unconfirmed" {
				safe.ReasonCode = "state_publication_uncertain"
				safe.NextStep = "Inspect visible saved State and journals before any further action. " + safe.NextStep
			}
		}
	}
	if observedPublic != nil && observedPublic.Backend == string(domain.BackendWireGuardQUIC) &&
		domain.LinkID(observedPublic.ObjectID).Validate() == nil && observedPublic.NextStep != "" {
		switch observedPublic.ReasonCode {
		case "quic_activation_recovery_required":
			safe.ReasonCode, safe.NextStep = observedPublic.ReasonCode, observedPublic.NextStep
			if evidence != nil && evidence.DesiredState == "visible_unconfirmed" {
				safe.ReasonCode = "state_publication_uncertain"
			}
		case "quic_manager_environment_unverified":
			if evidence != nil && evidence.HostMutation == "not_attempted" && evidence.DesiredState == "no_commit_attempted" && evidence.Rollback == "not_required" &&
				!errors.Is(observed, context.DeadlineExceeded) && !errors.Is(observed, context.Canceled) {
				safe.ReasonCode, safe.Detail, safe.NextStep = observedPublic.ReasonCode, observedPublic.Detail, observedPublic.NextStep
			}
		case "quic_activation_journal_not_published", "quic_activation_journal_publication_unverified", "quic_helper_udp_occupied":
			if evidence != nil && evidence.HostMutation == "not_attempted" {
				safe.ReasonCode, safe.NextStep = observedPublic.ReasonCode, observedPublic.NextStep
			}
		}
	}
	// Only these typed, pre-effect saved-lifecycle reasons carry dedicated
	// guidance. Do not expose private desired State or infer a safe retry.
	if observedPublic != nil && evidence != nil && evidence.HostMutation == "not_attempted" {
		switch observedPublic.ReasonCode {
		case "ipsec_import_intent_conflict", "ipsec_import_psk_conflict":
			if observedPublic.Backend == string(domain.BackendIPsec) && operation == "link_import" &&
				evidence.Stage == "preflight" && evidence.DesiredState == "no_commit_attempted" && evidence.Rollback == "not_required" {
				safe.ReasonCode, safe.Detail, safe.NextStep = observedPublic.ReasonCode, observedPublic.Detail, observedPublic.NextStep
			}
		case "wss_forward_udp_occupied":
			if observedPublic.Backend == string(domain.BackendWireGuardWSS) &&
				domain.LinkID(observedPublic.ObjectID).Validate() == nil && evidence.Stage == "validate" {
				safe.ReasonCode = observedPublic.ReasonCode
				safe.NextStep = observedPublic.NextStep
			}
		case "link_paused":
			if operation == "link_connect-ipsec" {
				safe.Detail = "IPsec Connect denied by saved paused intent; no IKE initiation attempted"
			}
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = "Link is intentionally paused. Inspect status and explicitly resume the selected Link before requesting activation."
		case "local_activation_unsupported":
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = "No qualified local lifecycle transition for this backend. Use supported operations only."
		case "local_activation_dependents":
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = "Review the reported dependent Links and other consumers. Repeat with --allow-dependent only if disruption is intended."

		case "saved_link_precondition_failed":
			// An optimistic guard denial is a distinct machine outcome, not
			// a generic failed operation. Admit only canonical preflight
			// evidence; never mask a partial effect or forward arbitrary text.
			if code == stlerr.CodeConflict && domain.LinkID(safe.ObjectID).Validate() == nil &&
				evidence.Stage == "preflight" && evidence.DesiredState == "no_commit_attempted" &&
				evidence.Rollback == "not_required" && evidence.CredentialProvision == "" &&
				!errors.Is(observed, context.Canceled) && !errors.Is(observed, context.DeadlineExceeded) {
				safe.ReasonCode = "saved_link_precondition_failed"
				safe.Detail = "Saved Link precondition no longer matches; no host mutation attempted"
				safe.NextStep = "Read stl link intent " + safe.ObjectID + " --json and reconcile the requested operation before retrying."
			}
		case "saved_link_not_committed":
			safe.ReasonCode = observedPublic.ReasonCode
			if operation == "link_remove" {
				safe.Detail = "No committed Link with this ID; no removal or host cleanup was attempted"
				safe.NextStep = "Inspect stl link intent " + safe.ObjectID + " --json for saved state, pending operations or removal receipts. If already removed, no repeat Remove is needed. Complete any exact receipt-bound cleanup separately; do not erase State or unrelated resources."
			} else {
				safe.NextStep = "Select an existing Link from stl link list --json. Repair and Edit never create a new saved Link."
			}
		case "saved_link_preview_changed":
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = "Return to My tunnels and review the latest saved settings before confirming again."
			if jsonOutput {
				safe.NextStep = "Read stl link intent " + safe.ObjectID + " --json; review the current saved intent and known_dependent_links, then explicitly reconcile expected values and any disruption consent before retrying."
			}
		case "local_mtu_edit_unsupported":
			safe.ReasonCode = observedPublic.ReasonCode
			safe.NextStep = "This backend binds MTU or configuration to its original protected generation. No in-place edit is implemented; preserve the original Link and plan a replacement or an explicit supported transition."
		}
	}
	// Only the canonical typed freshness error grants this diagnostic hint.
	// Keep the existing outcome, reason code and stage-specific recovery advice,
	// especially when the initiating failure or rollback left uncertain effects.
	if errors.Is(observed, systemdunit.ErrDefinitionReloadUnverified) && !strings.Contains(safe.NextStep, systemdunit.DefinitionReloadGuidance) {
		safe.NextStep += " " + systemdunit.DefinitionReloadGuidance
	}
	if check, ok := diagnostics.IPsecStaleExecutableCheck(observed); ok {
		// Preserve all existing effect/rollback recovery semantics.
		// Only a pre-admission refusal can use the new primary reason.
		if evidence == nil && code == stlerr.CodeUnsupported {
			safe.ReasonCode = check.ReasonCode
			safe.Backend = string(domain.BackendIPsec)
			safe.Detail += " " + check.Summary
		}
		safe.NextStep += " " + check.NextStep
	}
	out := lifecycleFailureResponse{
		SchemaVersion:          jsonSchemaVersion,
		Error:                  safe,
		Outcome:                "unconfirmed",
		ReconciliationRequired: true,
	}
	if result != nil {
		out.DependentLinks = result.DependentLinks
	}
	// A failed post-commit receiver-offer cleanup is NOT uncertainty about
	// the already verified Link removal. Distinguish this bounded leftover
	// from a failed Engine Remove for machine callers and operators.
	if result != nil && result.Removed &&
		(committedMASQUEMaterial || evidence != nil && evidence.Stage == "protected_handoff_cleanup" &&
			evidence.DesiredState == "committed") {
		out.Outcome = "removed_cleanup_incomplete"
	}
	if result != nil && result.LinkID.Validate() == nil {
		// Engine's partial return is evidence for reconciliation, not a
		// successful or durable state transition. Never marshal app.Result
		// directly: its Go field names are not the machine JSON contract.
		out.PartialResult = &lifecyclePartialResult{
			LinkID: result.LinkID, Changed: result.Changed, Removed: result.Removed,
		}
	}
	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(out); err != nil {
			fmt.Fprintln(stderr, "Link outcome uncertain and error response could not be written; inspect before retry")
			return 1
		}
	} else if menuSessionErrorTTY(stdout, stderr) {
		renderTerminalLifecycleFailure(stderr, safe, evidence, out.DependentLinks...)
	} else {
		fmt.Fprintln(stderr, safe.Error())
		fmt.Fprintf(stderr, "Reason: %s\nNext: %s\n", safe.ReasonCode, safe.NextStep)
		for _, dependent := range out.DependentLinks {
			fmt.Fprintf(stderr, "Known dependent Link: %s\n", dependent)
		}
		if evidence != nil {
			fmt.Fprintf(stderr, "Evidence: stage=%s host_mutation=%s desired_state=%s rollback=%s\n",
				evidence.Stage, evidence.HostMutation, evidence.DesiredState, evidence.Rollback)
			if evidence.InitiatingStage != "" {
				fmt.Fprintf(stderr, "Initiating failure: stage=%s reason=%s\n", evidence.InitiatingStage, evidence.InitiatingReason)
			}
			if evidence.CredentialProvision != "" {
				fmt.Fprintf(stderr, "Credential provision: %s (the exact protected key may remain)\n",
					evidence.CredentialProvision)
			}
		}
		if result != nil && result.LinkID != "" {
			if out.Outcome == "removed_cleanup_incomplete" {
				if evidence != nil && evidence.Stage == "credential_retirement" {
					fmt.Fprintf(stderr, "Link %s already removed; MASQUE mTLS material retirement is incomplete and receiver Setup Link cleanup is pending. Do not repeat Remove.\n", result.LinkID)
				} else {
					fmt.Fprintf(stderr, "Link %s already removed; only protected receiver Setup Link cleanup is incomplete. Do not repeat Remove.\n", result.LinkID)
				}
			} else {
				fmt.Fprintf(stderr, "Partial operation result for Link %s; reconcile current host/state before retry\n", result.LinkID)
			}
		}
	}
	switch code {
	case stlerr.CodeInvalid:
		return 2
	case stlerr.CodeUnsupported:
		return 4
	default:
		return 1
	}
}

// The v1 automation wire contract is intentionally frozen at EVERY nesting
// level. Never put domain.* structs in these JSON-decoded types: adding a
// domain field must not silently expand the public schema_version:1 input.
// Only stable primitives and standard-library IP value types are allowed.
// Introducing a new public input field needs an explicit schema decision.
type desiredLinkRequestV1 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV1 `json:"link"`
}

// Input schema v2 intentionally extends only the pinned v1 Link object by
// one endpoint-local MTU field. The v1 nested allowlist remains immutable.
type desiredLinkRequestV2 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV2 `json:"link"`
}

// Input schema v4 adds only the explicit authenticated QUIC composition.
// Legacy native/WSS requests cannot silently acquire this capability.
type desiredLinkRequestV4 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV4 `json:"link"`
}
type desiredLinkV4 struct {
	desiredLinkV2
	WireGuard domain.WireGuardOptions `json:"wireguard"`
	QUIC      desiredQUICOptionsV1    `json:"quic"`
}

func (d desiredLinkV4) link() domain.Link {
	link := d.desiredLinkV2.link()
	link.WireGuard, link.QUIC = d.WireGuard, d.QUIC.options()
	return link
}

// Freeze the original QUIC wire fields independently of the internal domain.
// A new domain field must never widen schema v4 or private offer v1.
type desiredQUICOptionsV1 struct {
	Role           string `json:"role"`
	UDPPort        uint16 `json:"udp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port,omitempty"`
	TLSServerName  string `json:"tls_server_name,omitempty"`
}

func (q desiredQUICOptionsV1) options() domain.QUICOptions {
	return domain.QUICOptions{Role: q.Role, UDPPort: q.UDPPort, ForwardUDPPort: q.ForwardUDPPort, TLSServerName: q.TLSServerName}
}

type desiredQUICOptionsV2 struct {
	desiredQUICOptionsV1
	Obfuscation string `json:"obfuscation,omitempty"`
	PublicHTTP3 bool   `json:"public_http3,omitempty"`
}

func (q desiredQUICOptionsV2) options() (domain.QUICOptions, error) {
	mode, err := normalizeQUICObfuscation(q.Obfuscation)
	if err != nil {
		return domain.QUICOptions{}, err
	}
	options := q.desiredQUICOptionsV1.options()
	options.Obfuscation = mode
	if q.PublicHTTP3 && mode != domain.QUICObfuscationPlain {
		return domain.QUICOptions{}, fmt.Errorf("public HTTP/3 requires plain QUIC")
	}
	options.PublicHTTP3 = q.PublicHTTP3
	return options, nil
}

type desiredLinkRequestV5 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV5 `json:"link"`
}
type desiredLinkV5 struct {
	desiredLinkV4
	QUIC desiredQUICOptionsV2 `json:"quic"`
}

func (d desiredLinkV5) link() (domain.Link, error) {
	link := d.desiredLinkV4.link()
	var err error
	link.QUIC, err = d.QUIC.options()
	return link, err
}

// Schema v6 is separate from the frozen native/WG/WSS/QUIC contracts.
// Only explicit MASQUE typed public parameters are accepted here.
type desiredLinkRequestV6 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV6 `json:"link"`
}
type desiredLinkV6 struct {
	desiredLinkV2
	MASQUE desiredMASQUEOptionsV1 `json:"masque"`
}
type desiredMASQUEOptionsV1 struct {
	ServerTrust    string `json:"server_trust,omitempty"`
	Role           string `json:"role"`
	TCPPort        uint16 `json:"tcp_port,omitempty"`
	UDPPort        uint16 `json:"udp_port,omitempty"`
	Transport      string `json:"transport,omitempty"`
	TLSServerName  string `json:"tls_server_name"`
	PublicTLS      bool   `json:"public_tls,omitempty"`
	MaterialSHA256 string `json:"material_sha256"`
}

func (d desiredLinkV6) link() domain.Link {
	result := d.desiredLinkV2.link()
	result.MASQUE = domain.MASQUEOptions{Role: d.MASQUE.Role, TCPPort: d.MASQUE.TCPPort, UDPPort: d.MASQUE.UDPPort, Transport: d.MASQUE.Transport,
		TLSServerName: d.MASQUE.TLSServerName, PublicTLS: d.MASQUE.PublicTLS,
		MaterialSHA256: d.MASQUE.MaterialSHA256, ServerTrust: d.MASQUE.ServerTrust}
	return result
}

// Input schema v7 extends frozen v2 only for explicit IPIP FOU/GUE ports.
type desiredLinkRequestV7 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV7 `json:"link"`
}
type desiredLinkV7 struct {
	desiredLinkV2
	IPIP desiredIPIPOptionsV1 `json:"ipip"`
}
type desiredIPIPOptionsV1 struct {
	UDPPort uint16 `json:"udp_port"`
}

func (d desiredLinkV7) link() domain.Link {
	link := d.desiredLinkV2.link()
	link.IPIP.UDPPort = d.IPIP.UDPPort
	return link
}

// Input schema v3 adds ONLY the authenticated WireGuard-over-WSS public
// settings. Frozen v1/v2 requests never acquire new mutation capabilities.
type desiredLinkRequestV3 struct {
	SchemaVersion int           `json:"schema_version"`
	Link          desiredLinkV3 `json:"link"`
}
type desiredLinkV3 struct {
	desiredLinkV2
	WireGuard domain.WireGuardOptions `json:"wireguard"`
	WSS       domain.WSSOptions       `json:"wss"`
}

func (d desiredLinkV3) link() domain.Link {
	link := d.desiredLinkV2.link()
	link.WireGuard = d.WireGuard
	link.WSS = d.WSS
	return link
}

type desiredLinkV2 struct {
	desiredLinkV1
	MTU domain.MTUPolicy `json:"mtu,omitzero"`
}

func (d desiredLinkV2) link() domain.Link {
	link := d.desiredLinkV1.link()
	link.MTU = d.MTU
	return link
}

type desiredLinkV1 struct {
	ID            domain.LinkID          `json:"id"`
	DisplayName   string                 `json:"display_name,omitempty"`
	Underlay      desiredUnderlayV1      `json:"underlay"`
	Addresses     desiredLinkAddressesV1 `json:"addresses"`
	Backend       domain.Backend         `json:"backend"`
	Encapsulation domain.Encapsulation   `json:"encapsulation"`
	GRE           desiredGREOptionsV1    `json:"gre,omitempty"`
}

type desiredUnderlayV1 struct {
	Local netip.Addr `json:"local"`
	Peer  netip.Addr `json:"peer"`
}

type desiredLinkAddressesV1 struct {
	Local netip.Prefix `json:"local"`
	Peer  netip.Prefix `json:"peer"`
}

// Keep the exact GRE v1 option set here. KeyEnabled must remain separate
// from Key so a present key value of zero is not confused with no GRE key.
type desiredGREOptionsV1 struct {
	KeyEnabled   bool   `json:"key_enabled,omitempty"`
	Key          uint32 `json:"key,omitempty"`
	TTL          uint8  `json:"ttl,omitempty"`
	TOS          uint8  `json:"tos,omitempty"`
	DisablePMTUD bool   `json:"disable_pmtud,omitempty"`
	Checksum     bool   `json:"checksum,omitempty"`
	Sequence     bool   `json:"sequence,omitempty"`
	UDPPort      uint16 `json:"udp_port,omitempty"`
}

// Explicit v1-to-domain mapping is the compatibility boundary. Do not
// reflect/round-trip JSON here: new internal fields must take their default
// until a consciously versioned public input supports them.
func (d desiredLinkV1) link() domain.Link {
	return domain.Link{
		ID: d.ID, DisplayName: d.DisplayName,
		Underlay: domain.Underlay{
			Local: d.Underlay.Local, Peer: d.Underlay.Peer,
		},
		Addresses: domain.LinkAddresses{
			Local: d.Addresses.Local, Peer: d.Addresses.Peer,
		},
		Backend: d.Backend, Encapsulation: d.Encapsulation,
		GRE: domain.GREOptions{
			KeyEnabled: d.GRE.KeyEnabled, Key: d.GRE.Key,
			TTL: d.GRE.TTL, TOS: d.GRE.TOS,
			DisablePMTUD: d.GRE.DisablePMTUD,
			Checksum:     d.GRE.Checksum, Sequence: d.GRE.Sequence,
			UDPPort: d.GRE.UDPPort,
		},
	}
}

// Decode from a small, bounded, versioned data-only JSON object. A setup link
// is NOT accepted here; credential-bearing pairing needs separately reviewed
// import/secret storage, never a silent conversion to desired Link.
func decodeDesiredLink(reader io.Reader) (domain.Link, error) {
	if reader == nil {
		return domain.Link{}, fmt.Errorf("Link input is required")
	}
	input, err := io.ReadAll(io.LimitReader(reader, maxDesiredLinkBytes+1))
	if err != nil || len(input) == 0 || len(input) > maxDesiredLinkBytes || !utf8.Valid(input) {
		return domain.Link{}, fmt.Errorf("invalid or oversized Link input")
	}
	if err := ensureUnambiguousJSON(input); err != nil {
		return domain.Link{}, err
	}
	var version struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(input, &version); err != nil || version.SchemaVersion <= 0 {
		return domain.Link{}, fmt.Errorf("missing or invalid desired Link schema_version")
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	var link domain.Link
	switch version.SchemaVersion {
	case desiredLinkSchemaVersion:
		var request desiredLinkRequestV1
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired Link v1 request")
		}
		link = request.Link.link()
	case managedMTUSchemaVersion:
		var request desiredLinkRequestV2
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired Link v2 request")
		}
		link = request.Link.link()
	case desiredWSSSchemaVersion:
		var request desiredLinkRequestV3
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired WSS Link v3 request")
		}
		link = request.Link.link()
		if link.Backend != domain.BackendWireGuardWSS {
			return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "decode_link", "", "",
				"desired Link v3 is reserved for wireguard-wss")
		}
	case desiredQUICSchemaVersion:
		var request desiredLinkRequestV4
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired QUIC Link v4 request")
		}
		link = request.Link.link()
		if link.Backend != domain.BackendWireGuardQUIC {
			return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "decode_link", "", "",
				"desired Link v4 is reserved for wireguard-quic")
		}
	case desiredQUICObfuscationSchemaVersion:
		var request desiredLinkRequestV5
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired QUIC Link v5 request")
		}
		link, err = request.Link.link()
		if err != nil {
			return domain.Link{}, err
		}
		if link.Backend != domain.BackendWireGuardQUIC {
			return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "decode_link", "", "",
				"desired Link v5 is reserved for wireguard-quic")
		}
	case desiredIPIPPortSchemaVersion:
		var request desiredLinkRequestV7
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired IPIP Link v7 request")
		}
		link = request.Link.link()
		if link.Backend != domain.BackendIPIP || link.Encapsulation == domain.EncapNative || link.IPIP.UDPPort == 0 {
			return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "decode_link", "", "", "desired Link v7 requires custom IPIP FOU/GUE UDP receive port")
		}
	case desiredMASQUESchemaVersion:
		var request desiredLinkRequestV6
		if err := decoder.Decode(&request); err != nil {
			return domain.Link{}, fmt.Errorf("invalid desired MASQUE Link v6 request")
		}
		link = request.Link.link()
		if link.Backend != domain.BackendMASQUE {
			return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "decode_link", "", "",
				"desired Link v6 is reserved for masque")
		}
	default:
		return domain.Link{}, stlerr.New(stlerr.CodeUnsupported, "decode_link", "", "",
			"unsupported desired Link schema version")
	}
	if err := link.Validate(); err != nil {
		// Keep the existing typed CodeUnsupported (IPv6 Link Addresses,
		// unsupported GRE encapsulations); the caller projects only its code.
		return domain.Link{}, err
	}
	return link, nil
}

// No duplicate JSON object keys, null values or unbounded nested objects.
// Multiple top-level JSON values, arrays and case-variant duplicate fields
// are rejected; all Link field types are subsequently checked by decoding.
func ensureUnambiguousJSON(input []byte) error {
	return validateJSONShape(input, false)
}

// The versioned routed creator alone accepts string arrays. Older schemas
// retain their object/primitive shape and strict unknown-field rejection.
func validateJSONShape(input []byte, stringArrays bool) error {
	decoder := json.NewDecoder(bytes.NewReader(input))
	if err := walkJSONValue(decoder, 0, stringArrays); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON content")
	}
	return nil
}

func walkJSONValue(decoder *json.Decoder, depth int, stringArrays bool) error {
	if depth > maxLinkJSONNesting {
		return fmt.Errorf("JSON nesting too deep")
	}
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON token")
	}
	if token == nil {
		return fmt.Errorf("JSON null fields are unsupported")
	}
	switch d := token.(type) {
	case json.Delim:
		if d == '[' && stringArrays {
			for decoder.More() {
				element, err := decoder.Token()
				if _, ok := element.(string); err != nil || !ok {
					return fmt.Errorf("string array required")
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("invalid JSON array end")
			}
			return nil
		}
		if d != '{' {
			return fmt.Errorf("JSON objects required")
		}
		seen := make(map[string]struct{})
		for decoder.More() {
			field, err := decoder.Token()
			if err != nil {
				return fmt.Errorf("invalid JSON field")
			}
			key, ok := field.(string)
			if !ok {
				return fmt.Errorf("invalid JSON field name")
			}
			// Go's struct decoder matches field names case-insensitively.
			// Fold duplicate field names to avoid two different meanings.
			folded := strings.ToLower(key)
			if _, exists := seen[folded]; exists {
				return fmt.Errorf("duplicate JSON field")
			}
			seen[folded] = struct{}{}
			if err := walkJSONValue(decoder, depth+1, stringArrays); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return fmt.Errorf("invalid JSON object end")
		}
	default:
		// Primitive Link JSON fields are validated by typed decode and
		// domain validation after duplicate/shape checks.
	}
	return nil
}

// These are manually authored, secret-free operational instructions.
// Never classify a failure by searching OS stderr text or imply a check has
// proved more than it did. Do not weaken systemd ownership/identity gates.
func restoreFailureGuidance(kind linux.RestoreFailureKind) string {
	switch kind {
	case linux.RestoreExecutableUntrusted:
		return "Persistence check: restore_executable_untrusted. Read-only: inspect ownership and symlinks with namei -l /usr/local/bin/stl; the boot executable and all parents must be trusted root-owned paths."
	case linux.RestoreUnitPathUntrusted:
		return "Persistence check: restore_unit_path_untrusted. Read-only: inspect namei -l /etc/systemd/system/simple-tun-link-restore.service. Do not delete or rewrite an untrusted unit."
	case linux.RestoreUnitConflict:
		return "Persistence check: restore_unit_identity_conflict. Read-only: inspect systemctl cat simple-tun-link-restore.service and systemctl is-enabled; this unit may be foreign or ambiguously owned. Never adopt/remove it blindly."
	case linux.RestoreEnablementUnknown:
		return "Persistence check: restore_enablement_unverified. Read-only: inspect ps -p 1 -o comm= and systemctl is-enabled simple-tun-link-restore.service; systemd availability, ownership or its actual status is not yet verified."
	case linux.RestoreDaemonReloadFailed:
		return "Persistence check: restore_daemon_reload_failed. Read-only: inspect systemctl status simple-tun-link-restore.service and journalctl -b -u simple-tun-link-restore.service --no-pager. Do not assume the unit was published."
	case linux.RestoreEnableFailed:
		return "Persistence check: restore_enable_failed. Read-only: inspect systemctl is-enabled simple-tun-link-restore.service and systemctl status simple-tun-link-restore.service; do not try manual enablement until ownership is reconciled."
	default:
		return ""
	}
}

// productionSavedRuntimeOptions is deliberately scoped to the saved
// backend. The initial read selects construction only; the canonical
// Engine re-loads State under its maintenance and Link locks before
// any mutation, rejecting concurrent changes instead of adopting them.
func productionSavedRuntimeOptions(id domain.LinkID, guards ...*app.SavedPrecondition) (*runtimeOptions, error) {
	return savedRuntimeOptionsForState(state.DefaultRoot, id, guards...)
}

// This first State read selects only the backend constructor; it is never
// used as mutation authority and is always refreshed under Engine locks.
func savedRuntimeOptionsForState(root string, id domain.LinkID, guards ...*app.SavedPrecondition) (*runtimeOptions, error) {
	return savedRuntimeOptionsForMutation(root, id, false, guards...)
}

func savedRuntimeOptionsForMutation(root string, id domain.LinkID, removing bool, guards ...*app.SavedPrecondition) (*runtimeOptions, error) {
	if err := id.Validate(); err != nil {
		return nil, err
	}
	kind, err := savedBackendForRuntime(root, id)
	// A missing record can itself be the stale observation the caller
	// guarded against. Let the canonical locked Engine classify it; do
	// not use this initial lookup as the mutation authority. An empty
	// registry cannot mutate a Link that appears during this interval.
	if errors.Is(err, state.ErrNotFound) && (removing || len(guards) != 0 && guards[0] != nil && !guards[0].Absent) {
		return &runtimeOptions{stateRoot: root}, nil
	}
	if err != nil {
		return nil, err
	}
	return assembleRuntimeOptionsForBackendsMode(root, removing, kind)
}

// A saved backend is a construction hint, not mutation authority. The
// canonical Engine always reloads and validates State under its locks.
func savedBackendForRuntime(root string, id domain.LinkID) (domain.Backend, error) {
	if err := id.Validate(); err != nil {
		return "", err
	}
	snapshot, err := state.NewFileStore(root).Load(context.Background())
	if err != nil {
		return "", err
	}
	saved, exists := snapshot.Find(id)
	if !exists {
		return "", state.ErrNotFound
	}
	return saved.Desired.Backend, nil
}
