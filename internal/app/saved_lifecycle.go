package app

import (
	"context"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Repair re-applies only the currently committed local Link. It never creates
// a missing desired Link, regenerates credentials, or claims peer traffic.
// A nil expected selects the latest saved intent; the TUI passes its preview.
func (e *Engine) Repair(ctx context.Context, id domain.LinkID, expected *domain.Link) (Result, error) {
	return e.withSavedLink(ctx, id, "repair", expected, func(record state.LinkRecord, snapshot state.Snapshot) (Result, error) {
		if record.Paused {
			return Result{}, pausedLinkError("repair", record.Desired)
		}
		return e.executeEnsureLocked(ctx, record.Desired, snapshot, false, nil, nil)
	})
}

func (e *Engine) SetMTU(ctx context.Context, id domain.LinkID, expected *domain.Link, policy domain.MTUPolicy) (Result, error) {
	return e.SetMTUWithActivation(ctx, id, policy, ActivationRequest{Expected: expected})
}

func (e *Engine) SetMTUWithActivation(ctx context.Context, id domain.LinkID, policy domain.MTUPolicy, choice ActivationRequest) (Result, error) {
	const operation = "set_mtu"
	return e.withSavedLink(ctx, id, operation, choice.Expected, func(record state.LinkRecord, snapshot state.Snapshot) (Result, error) {
		desired := record.Desired
		if policy.Mode == domain.MTUUnmanaged {
			return Result{}, stlerr.New(stlerr.CodeInvalid, operation, string(id), "", "select explicit MTU policy")
		}
		if err := policy.Validate(); err != nil {
			return Result{}, err
		}
		if !desired.Backend.SupportsLocalMTUEdit() {
			denied := stlerr.New(stlerr.CodeUnsupported, operation, string(id), string(desired.Backend), "this backend requires a generation-aware MTU transition; in-place edit is not implemented")
			denied.ReasonCode = "local_mtu_edit_unsupported"
			return Result{}, denied
		}
		if choice.ExpectedPaused != nil && *choice.ExpectedPaused != record.Paused {
			return Result{}, stlerr.New(stlerr.CodeConflict, operation, string(id), string(desired.Backend), "saved activation intent changed since preview")
		}
		desired, err := desired.WithLocalMTU(policy)
		if err != nil {
			return Result{}, contextualize(err, stlerr.CodeInvalid, operation, desired, "invalid saved Link configuration")
		}
		req := backend.Request{Operation: backend.OperationEnsure, Link: desired, Prior: &record.Desired,
			EditMTU: true, RestartLocal: !record.Paused && desired.Backend == domain.BackendMASQUE, AllowDependent: choice.AllowDependent, ExpectedDependents: choice.ExpectedDependents}
		var result Result
		if record.Paused {
			req.Operation = backend.OperationPause
			result, err = e.executeLocked(ctx, req, record, "")
		} else {
			result, err = e.executeEnsureLockedWithActivation(ctx, desired, snapshot, false, nil, nil, req)
		}
		if err == nil {
			result.DesiredChanged = record.Desired != desired
		}
		return result, err
	})
}

// SetTXQueue edits only the selected endpoint. Retained interfaces use the
// shared kernel writer; helper-owned MASQUE definitions retain their existing
// journaled Restart lifecycle. Paused intent remains paused.
func (e *Engine) SetTXQueue(ctx context.Context, id domain.LinkID, policy domain.TXQueuePolicy, choice ActivationRequest) (Result, error) {
	return e.withSavedLink(ctx, id, "set_tx_queue", choice.Expected, func(record state.LinkRecord, snapshot state.Snapshot) (Result, error) {
		if !record.Desired.Backend.SupportsLocalTXQueueEdit() {
			return Result{}, stlerr.New(stlerr.CodeUnsupported, "set_tx_queue", string(id), string(record.Desired.Backend), "TX queue edit not qualified for this backend")
		}
		if choice.ExpectedPaused != nil && *choice.ExpectedPaused != record.Paused {
			return Result{}, stlerr.New(stlerr.CodeConflict, "set_tx_queue", string(id), string(record.Desired.Backend), "saved activation intent changed since preview")
		}
		if err := policy.Validate(); err != nil {
			return Result{}, err
		}
		desired := record.Desired
		desired.TXQueue = policy
		if err := desired.Validate(); err != nil {
			return Result{}, contextualize(err, stlerr.CodeInvalid, "set_tx_queue", desired, "invalid saved Link configuration")
		}
		req := backend.Request{Operation: backend.OperationEnsure, Link: desired, Prior: &record.Desired,
			EditTXQueue: true, RestartLocal: !record.Paused && desired.Backend == domain.BackendMASQUE, AllowDependent: choice.AllowDependent, ExpectedDependents: choice.ExpectedDependents}
		if record.Paused {
			req.Operation = backend.OperationPause
		}
		result, err := e.executeLocked(ctx, req, record, "")
		if err == nil {
			result.DesiredChanged = desired != record.Desired
		}
		return result, err
	})
}

// One selected-Link authority boundary for all local saved-intent operations.
func (e *Engine) withSavedLink(ctx context.Context, id domain.LinkID, operation string, expected *domain.Link,
	apply func(state.LinkRecord, state.Snapshot) (Result, error)) (result Result, operationErr error) {
	defer func() {
		if operationErr != nil && stlerr.EvidenceOf(operationErr) == nil {
			operationErr = stlerr.WithEvidence(operationErr, stlerr.OperationEvidence{Stage: "preflight", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required"})
		}
	}()
	if err := id.Validate(); err != nil {
		return Result{}, contextualize(err, stlerr.CodeInvalid, operation, domain.Link{ID: id}, "invalid Link ID")
	}
	if expected != nil && expected.ID != id {
		return Result{}, stlerr.New(stlerr.CodeInvalid, operation, string(id), "", "preview Link ID does not match")
	}
	maintenanceRelease, err := e.acquireMaintenance(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, operation, string(id), "", "maintenance gate unavailable", err)
	}
	defer maintenanceRelease()
	linkRelease, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(id)})
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, operation, string(id), "", "cannot lock saved Link", err)
	}
	defer linkRelease()
	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, operation, string(id), "", "cannot load local state", err)
	}
	if err := checkSavedPrecondition(ctx, snapshot, id, operation); err != nil {
		return Result{}, err
	}
	record, exists := snapshot.Find(id)
	if !exists {
		denied := stlerr.New(stlerr.CodeConflict, operation, string(id), "", "Link is not committed; no new Link will be created")
		denied.ReasonCode = "saved_link_not_committed"
		return Result{}, denied
	}
	if expected != nil && record.Desired != *expected {
		denied := stlerr.New(stlerr.CodeConflict, operation, string(id), string(record.Desired.Backend), "saved Link changed since preview; inspect current state")
		denied.ReasonCode = "saved_link_preview_changed"
		return Result{}, denied
	}
	if record.Desired.Backend == domain.BackendIPsec && operation != "ipsec_reconcile" {
		if pending := ipsecRecoveryRequired(snapshot, id); pending != nil {
			return Result{}, pending
		}
	}
	if pending := QUICActivationRecoveryRequired(snapshot, id, operation); pending != nil {
		return Result{}, pending
	}
	if pending := WSSRecoveryRequired(snapshot, id, operation); pending != nil {
		return Result{}, pending
	}
	return apply(record, snapshot)
}

// ActivationRequest represents the selected local operation. ExpectedPaused
// and ExpectedDependents pin the interactive preview; CLI selects current
// committed intent. Neither permits provisioning a new Link ID.
type ActivationRequest struct {
	Action             string
	Expected           *domain.Link
	ExpectedPaused     *bool
	AllowDependent     bool
	ExpectedDependents *[]domain.LinkID
}

func pausedLinkError(operation string, l domain.Link) *stlerr.Error {
	out := stlerr.New(stlerr.CodeConflict, operation, string(l.ID), string(l.Backend), "Link is intentionally paused; ordinary Ensure, Repair and Edit cannot activate it")
	out.ReasonCode = "link_paused"
	out.NextStep = "Use stl link resume " + string(l.ID) + " --confirm " + string(l.ID) + " to explicitly reactivate this local Link."
	return out
}

func (e *Engine) ActivateSaved(ctx context.Context, id domain.LinkID, choice ActivationRequest) (Result, error) {
	switch choice.Action {
	case "pause", "resume", "restart":
	default:
		return Result{}, stlerr.New(stlerr.CodeInvalid, "local_activation", string(id), "", "unknown local activation operation")
	}
	return e.withSavedLink(ctx, id, choice.Action, choice.Expected, func(record state.LinkRecord, snapshot state.Snapshot) (Result, error) {
		l := record.Desired
		if !l.Backend.SupportsLocalActivation() {
			denied := stlerr.New(stlerr.CodeUnsupported, choice.Action, string(id), string(l.Backend), "this backend's local activation transition is not implemented")
			denied.ReasonCode = "local_activation_unsupported"
			return Result{}, denied
		}
		if choice.ExpectedPaused != nil && *choice.ExpectedPaused != record.Paused {
			denied := stlerr.New(stlerr.CodeConflict, choice.Action, string(id), string(l.Backend), "saved lifecycle intent changed since preview")
			denied.ReasonCode = "saved_link_preview_changed"
			return Result{}, denied
		}
		if record.Paused && choice.Action == "restart" {
			return Result{}, pausedLinkError(choice.Action, l)
		}
		req := backend.Request{Operation: backend.OperationEnsure, Link: l, Prior: &l, ResumePaused: choice.Action == "resume",
			RestartLocal: choice.Action == "restart", AllowDependent: choice.AllowDependent, ExpectedDependents: choice.ExpectedDependents}
		if choice.Action == "pause" {
			req.Operation = backend.OperationPause
		}
		var result Result
		var err error
		if req.Operation == backend.OperationPause {
			result, err = e.executeLocked(ctx, req, record, "")
		} else {
			result, err = e.executeEnsureLockedWithActivation(ctx, l, snapshot, false, nil, nil, req)
		}
		if err == nil {
			result.DesiredChanged = record.Paused != (choice.Action == "pause")
		}
		return result, err
	})
}
