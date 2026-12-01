package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Terminal publication failures and State-only recovery use the same
// structured result. A terminal outcome describes the canonical effects
// reached, while completed describes whether this action was confirmed.
type replacementTerminalResponse struct {
	SchemaVersion    int                     `json:"schema_version"`
	Operation        string                  `json:"operation"`
	Terminal         app.ReplacementTerminal `json:"terminal"`
	Completed        bool                    `json:"completed"`
	LocalVerified    bool                    `json:"local_verified"`
	PeerConnectivity string                  `json:"peer_connectivity"`
	ActionImpact     string                  `json:"action_impact"`
	Error            *stlerr.Error           `json:"error,omitempty"`
}

func replacementTerminalGuidance(t app.ReplacementTerminal) string {
	id := string(t.Original)
	recordedAction := "continue"
	if t.Phase == state.ReplacementStaged {
		recordedAction = "rollback"
	}
	step := "If the journal is present, use stl link replace status " + id + " --json and its recorded " + recordedAction + " action. If the journal is absent, use stl link replace continue " + id + " --confirm " + t.RecoveryToken + " --json to re-attest the exact terminal State. Do not replay host effects."
	if t.ProtectedHandoffPending {
		step += " Original material is retired; after State re-attestation, use stl link retire-masque " + id + " --confirm " + id + " if original receiver-offer cleanup remains outstanding."
	}
	return step
}

func reportReplacementTerminal(out, errOut io.Writer, jsonOutput bool, action, impact string, t app.ReplacementTerminal, localVerified bool, public *stlerr.Error) int {
	if public != nil {
		public = stlerr.WithGuidance(public)
	}
	r := replacementTerminalResponse{SchemaVersion: jsonSchemaVersion, Operation: action, Terminal: t,
		Completed: public == nil && t.Publication == "confirmed", LocalVerified: localVerified, PeerConnectivity: "not_measured", ActionImpact: impact, Error: public}
	if jsonOutput {
		if err := json.NewEncoder(out).Encode(r); err != nil {
			fmt.Fprintln(errOut, "Terminal result output unavailable; inspect exact current State before retry.")
			return 1
		}
	} else {
		menuField(out, "Original", string(t.Original)+" ("+t.OriginalLifecycle+")")
		menuField(out, "Successor", string(t.Successor)+" ("+t.SuccessorLifecycle+")")
		menuField(out, "Terminal outcome", t.Outcome)
		menuField(out, "State publication", t.Publication)
		if t.ProtectedHandoffPending {
			menuNotice(out, "WARNING", "Original receiver-offer cleanup has not been confirmed.")
		}
		if r.Completed {
			menuNotice(out, "OK", "Exact terminal State re-attested; no current host or peer connectivity asserted.")
		}
		if public != nil {
			return readCommandPublicError(out, errOut, false, public)
		}
	}
	if public != nil {
		return 1
	}
	return 0
}

func terminalPublicationFailure(out, errOut io.Writer, jsonOutput bool, action string, t app.ReplacementTerminal, localVerified, stateOnly bool) int {
	public := stlerr.New(stlerr.CodeState, "link_replace_"+action, string(t.Original), "", "terminal State publication is unconfirmed; canonical terminal outcome retained, not a confirmed completion")
	public.ReasonCode = "replacement_terminal_publication_unconfirmed"
	public.NextStep = replacementTerminalGuidance(t)
	impact := replacementActionImpact(action, t.Phase)
	host := "attempted"
	if stateOnly {
		impact = "state_only"
	}
	if stateOnly || t.Phase == state.ReplacementStaged {
		host = "not_attempted"
	}
	desired := "publication_unconfirmed"
	if t.Publication == "not_published" {
		desired = "terminal_journal_not_deleted"
	}
	public.Evidence = &stlerr.OperationEvidence{Stage: "replacement_terminal_publication", HostMutation: host, DesiredState: desired, Rollback: "not_required"}
	return reportReplacementTerminal(out, errOut, jsonOutput, action, impact, t, localVerified, public)
}

// Reuse receipt-bound menu-offer cleanup for normal commit and terminal
// State re-attestation. The existing original-identity checks remain the
// only authority to remove protected files.
func retireReplacementHandoff(options *runtimeOptions, id domain.LinkID) error {
	prepared, removed, err := prepareProtectedHandoffForMASQUERetirement(options, id)
	if err == nil && removed {
		err = prepared.retireAfterRemove(options)
	}
	if err != nil || !removed {
		return stlerr.WithEvidence(stlerr.New(stlerr.CodeState, "replacement", string(id), "masque", "Replacement committed; original receiver-offer cleanup remains unconfirmed. Use retire-masque with the original ID."),
			stlerr.OperationEvidence{Stage: "protected_handoff_cleanup", HostMutation: "attempted", DesiredState: "committed", Rollback: "not_required"})
	}
	return nil
}

func recoverReplacementTerminal(ctx context.Context, options *runtimeOptions, out, errOut io.Writer, jsonOutput bool, id domain.LinkID, token string) int {
	// No adapter is required for State-only re-attestation. Use the same
	// canonical Store, Link locks and maintenance guard as every mutation.
	if options == nil {
		options = &runtimeOptions{stateRoot: state.DefaultRoot}
	}
	engine, err := buildRuntimeEngine(*options)
	if err != nil {
		return replacementFailure(out, errOut, jsonOutput, "continue", id, err)
	}
	t, err := engine.ReattestReplacementTerminal(ctx, id, token)
	if err != nil {
		if t.RecoveryToken != "" {
			return terminalPublicationFailure(out, errOut, jsonOutput, "continue", t, false, true)
		}
		code := stlerr.CodeOf(err)
		if code == stlerr.CodeInternal {
			code = stlerr.CodeState
		}
		public := stlerr.New(code, "link_replace_continue", string(id), "", "terminal State re-attestation not confirmed")
		if observed := stlerr.Public(err); observed.Operation == "replacement" {
			public.Detail = observed.Detail
		}
		public.NextStep = "Inspect stl link list --json. If the replacement journal is present, inspect its status and use its recorded confirmation and action. Otherwise retry only the supplied terminal recovery token after resolving State errors; if participant State changed, inspect it without replaying host effects."
		return readCommandPublicError(out, errOut, jsonOutput, public)
	}
	if t.ProtectedHandoffPending {
		if err := retireReplacementHandoff(options, id); err != nil {
			public := stlerr.Public(err)
			public.NextStep = "Use stl link retire-masque " + string(id) + " --confirm " + string(id) + " to retry exact original cleanup; do not repeat cutover or commit."
			return reportReplacementTerminal(out, errOut, jsonOutput, "continue", "state_only", t, false, public)
		}
		t.ProtectedHandoffPending = false
	}
	return reportReplacementTerminal(out, errOut, jsonOutput, "continue", "state_only", t, false, nil)
}
