package app

import (
	"context"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Repair re-applies only the currently committed local Link. It never creates
// a missing desired Link, regenerates credentials, or claims peer traffic.
// A nil expected selects the latest saved intent; the TUI passes its preview.
func (e *Engine) Repair(ctx context.Context, id domain.LinkID, expected *domain.Link) (Result, error) {
	return e.reapplySaved(ctx, id, expected, nil)
}

// SetMTU changes only endpoint-local MTU policy on adapters whose existing
// lifecycle admits that edit. All other desired fields remain authoritative.
func (e *Engine) SetMTU(ctx context.Context, id domain.LinkID, expected *domain.Link, policy domain.MTUPolicy) (Result, error) {
	return e.reapplySaved(ctx, id, expected, &policy)
}

func (e *Engine) reapplySaved(ctx context.Context, id domain.LinkID, expected *domain.Link, mtu *domain.MTUPolicy) (result Result, operationErr error) {
	operation := "repair"
	if mtu != nil {
		operation = "set_mtu"
	}
	defer func() {
		if operationErr != nil && stlerr.EvidenceOf(operationErr) == nil {
			operationErr = stlerr.WithEvidence(operationErr, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required",
			})
		}
	}()
	if err := id.Validate(); err != nil {
		return Result{}, contextualize(err, stlerr.CodeInvalid, operation, domain.Link{ID: id}, "invalid Link ID")
	}
	if expected != nil && expected.ID != id {
		return Result{}, stlerr.New(stlerr.CodeInvalid, operation, string(id), "", "preview Link ID does not match")
	}
	if mtu != nil {
		if mtu.Mode == domain.MTUUnmanaged {
			return Result{}, stlerr.New(stlerr.CodeInvalid, operation, string(id), "", "select explicit MTU policy")
		}
		if err := mtu.Validate(); err != nil {
			return Result{}, err
		}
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
	record, exists := snapshot.Find(id)
	if !exists {
		denied := stlerr.New(stlerr.CodeConflict, operation, string(id), "", "Link is not committed; no new Link will be created")
		denied.ReasonCode = "saved_link_not_committed"
		return Result{}, denied
	}
	desired := record.Desired
	if expected != nil && desired != *expected {
		denied := stlerr.New(stlerr.CodeConflict, operation, string(id), string(desired.Backend), "saved Link changed since preview; inspect current state")
		denied.ReasonCode = "saved_link_preview_changed"
		return Result{}, denied
	}
	if mtu != nil {
		if !desired.Backend.SupportsLocalMTUEdit() {
			denied := stlerr.New(stlerr.CodeUnsupported, operation, string(id), string(desired.Backend), "this backend requires a generation-aware MTU transition; in-place edit is not implemented")
			denied.ReasonCode = "local_mtu_edit_unsupported"
			return Result{}, denied
		}
		desired.MTU = *mtu
	}
	if err := desired.Validate(); err != nil {
		return Result{}, contextualize(err, stlerr.CodeInvalid, operation, desired, "invalid saved Link configuration")
	}
	// The same guards, ownership checks, journals, credentials, backend
	// transaction, persistence and rollback used by ordinary Ensure apply.
	// No unlocked snapshot is passed back into public Ensure.
	result, err = e.executeEnsureLocked(ctx, desired, snapshot, false, nil, nil)
	if err == nil {
		result.DesiredChanged = record.Desired != desired
	}
	return result, err
}
