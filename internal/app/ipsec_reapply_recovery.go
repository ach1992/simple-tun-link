package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// ipsecRecoveryRequired reports the exact Link's durable obligation before
// ordinary replay, including when Restore would otherwise skip paused intent.
func ipsecRecoveryRequired(s state.Snapshot, id domain.LinkID) *stlerr.Error {
	command := func(verb string) string {
		return "stl link " + verb + " " + string(id) + " --confirm " + string(id) + " --json"
	}
	denied := func(reason, detail, next string) *stlerr.Error {
		out := stlerr.New(stlerr.CodeConflict, "ipsec_reconcile", string(id), "ipsec", detail)
		out.ReasonCode, out.NextStep = reason, next
		return out
	}
	if _, exists := s.FindIPsecRemoveOperation(id); exists {
		return denied("ipsec_remove_recovery_required", "interrupted IPsec Remove requires exact journal reconciliation",
			"Inspect the saved Link and run "+command("reconcile-ipsec")+" to reconcile its existing Remove transaction.")
	}
	op, hasReapply := s.FindIPsecReapplyOperation(id)
	device, hasDevice := s.FindIPsecXFRMOperation(id)
	if hasDevice && (!hasReapply || op.Phase == state.IPsecVICIPrepared) {
		return denied("ipsec_xfrm_recovery_required", "unfinished XFRM creation requires explicit recovery",
			"Inspect the original indexed XFRM device and run "+command("reconcile-xfrm-ipsec")+
				" to attempt the existing pre-VICI abort. Preserve protected intent and credentials if original identity or vacancy is unverified.")
	}
	if hasReapply {
		record, found := s.Find(id)
		_, _, recoverable := pausedIPsecRecoveryIndex(s, record, op)
		if found && recoverable {
			return denied("ipsec_paused_reapply_recovery_required", "paused IPsec reconstruction has an unfinished journal",
				"Inspect saved intent and the original XFRM generation; run "+command("reconcile-ipsec")+
					" to verify the journal, retain paused intent and clear only proven completed or pre-VICI effects. Then explicitly Resume if desired. Do not repeat uncertain daemon writes.")
		}
		detail := "IPsec reapply requires owner verification; automatic replay is blocked"
		if hasDevice && device.Phase != state.IPsecXFRMConfigured {
			detail = "IPsec XFRM creation and VICI issuance are unresolved"
		}
		return ipsecOwnerVerificationRequired(id, detail)
	}
	return nil
}

func ipsecOwnerVerificationRequired(id domain.LinkID, detail string) *stlerr.Error {
	out := stlerr.New(stlerr.CodeConflict, "ipsec_reconcile", string(id), "ipsec", detail)
	out.ReasonCode = "ipsec_reapply_owner_verification_required"
	out.NextStep = "Preserve State, the exact VICI/XFRM journal and protected PSK. Inspect stl doctor ipsec --json, stl link status " + string(id) +
		" --json and ip -details -json link show. The owner must establish the private daemon origin, scoped credential/connection issuance outcome, original indexed XFRM configuration and whether State publication occurred. No automatic clearance is supported for uncertain issuing phases or missing original-generation proof; obtain owner-scoped reconciliation before further mutation. Do not erase journals, replace matching names, or unload/reload daemon objects blindly."
	return out
}

// Only the new exact paused-Resume provenance can authorize this disposition.
// An issued-but-unobserved VICI write is not replayable, even if names exist.
func pausedIPsecRecoveryIndex(s state.Snapshot, record state.LinkRecord, op state.IPsecReapplyOperation) (int, bool, bool) {
	if !record.Paused || record.Desired != op.Intent || op.PausedPSKSHA256 == "" {
		return 0, false, false
	}
	switch op.Phase {
	case state.IPsecVICIPrepared:
		if _, creates := s.FindIPsecXFRMOperation(op.Intent.ID); !creates && op.RetainedIfIndex > 0 {
			return op.RetainedIfIndex, false, true
		}
	case state.IPsecVICIConnectionSeen:
		if op.RetainedIfIndex > 0 {
			if _, creates := s.FindIPsecXFRMOperation(op.Intent.ID); !creates {
				return op.RetainedIfIndex, true, true
			}
		} else if device, ok := configuredIPsecJournal(s, op.Intent); ok {
			return device.IfIndex, true, true
		}
	}
	return 0, false, false
}

func withIPsecRecoveryGuidance(err error, guidance *stlerr.Error) error {
	if err == nil || guidance == nil {
		return err
	}
	p := stlerr.Public(err)
	wrapped := stlerr.Wrap(p.Code, p.Operation, guidance.ObjectID, "ipsec", p.Detail, err)
	wrapped.ReasonCode, wrapped.NextStep, wrapped.Evidence = guidance.ReasonCode, guidance.NextStep, p.Evidence
	return wrapped
}

// ReconcileIPsec dispatches the existing exact-confirmation command by the
// durable transaction kind; a reapply journal never authorizes Remove.
func (e *Engine) ReconcileIPsec(ctx context.Context, id domain.LinkID) (Result, error) {
	if e == nil || ctx == nil || id.Validate() != nil {
		return Result{}, stlerr.New(stlerr.CodeInvalid, "ipsec_reconcile", string(id), "ipsec", "invalid Link identity")
	}
	first, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "ipsec_reconcile", string(id), "ipsec", "cannot inspect durable IPsec transaction", err)
	}
	if _, removing := first.FindIPsecRemoveOperation(id); removing {
		return e.ReconcileIPsecRemove(ctx, id)
	}
	expected, exists := first.FindIPsecReapplyOperation(id)
	if !exists {
		if pending := ipsecRecoveryRequired(first, id); pending != nil {
			return Result{}, pending
		}
		return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_reconcile", string(id), "ipsec", "no interrupted committed IPsec transaction exists")
	}
	return e.withSavedLink(ctx, id, "ipsec_reconcile", &expected.Intent, func(record state.LinkRecord, initial state.Snapshot) (Result, error) {
		current, found := initial.FindIPsecReapplyOperation(id)
		index, expectVICI, eligible := pausedIPsecRecoveryIndex(initial, record, current)
		if !found || current != expected || !eligible {
			if pending := ipsecRecoveryRequired(initial, id); pending != nil {
				return Result{}, pending
			}
			return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_reconcile", string(id), "ipsec", "exact paused recovery journal changed")
		}
		profile, err := ipsec.NewProfile(record.Desired)
		if err != nil || !ipsecClaimsRecordedEngine(record.OwnedResources, profile) {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_reconcile", string(id), "ipsec", "committed IPsec owner claims are unverified")
		}
		locks, err := resourceLockClaims(record.OwnedResources)
		if err != nil {
			return Result{}, err
		}
		release, err := e.locks.Acquire(ctx, locks)
		if err != nil {
			return Result{}, err
		}
		defer release()
		fresh, err := e.store.Load(ctx)
		if err != nil {
			return Result{}, err
		}
		device, creates := initial.FindIPsecXFRMOperation(id)
		matches := func(s state.Snapshot) bool {
			op, ok := s.FindIPsecReapplyOperation(id)
			xfrm, creating := s.FindIPsecXFRMOperation(id)
			return ok && op == expected && creating == creates && (!creates || xfrm == device) && stateMatchesPrior(s, id, record)
		}
		if !matches(fresh) {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_reconcile", string(id), "ipsec", "paused recovery identity changed under resource locks")
		}
		impl, ok := e.backends.Get(domain.BackendIPsec)
		reconciler, supported := impl.(interface {
			ReconcilePausedReapply(context.Context, domain.Link, []domain.ResourceClaim, int, string, bool) (bool, error)
		})
		if !ok || !supported {
			return Result{}, stlerr.New(stlerr.CodeUnsupported, "ipsec_reconcile", string(id), "ipsec", "admitted IPsec paused-recovery backend unavailable")
		}
		evidence := stlerr.OperationEvidence{Stage: "verify", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required"}
		guidance := ipsecRecoveryRequired(fresh, id)
		fail := func(code stlerr.Code, detail string, cause error) (Result, error) {
			return Result{}, stlerr.WithEvidence(withIPsecRecoveryGuidance(
				stlerr.Wrap(code, "ipsec_reconcile", string(id), "ipsec", detail, cause), guidance), evidence)
		}
		changed, err := reconciler.ReconcilePausedReapply(ctx, record.Desired, record.OwnedResources, index, expected.PausedPSKSHA256, expectVICI)
		if changed {
			evidence.HostMutation = "attempted"
			evidence.Rollback = "not_attempted"
		}
		if err != nil {
			if !changed {
				guidance = ipsecOwnerVerificationRequired(id, "paused reconstruction identity or issuance could not be verified")
			}
			return fail(stlerr.CodeVerify, "original paused XFRM/credential/VICI disposition is unverified; journal retained", err)
		}
		// A newly created XFRM may not have reached its MTU stage before
		// interruption. Reconcile its saved policy on the same down device
		// before clearing the creation journal. Retained devices keep MTU.
		link := record.Desired
		if creates && (link.MTU.Mode == domain.MTUManual || link.MTU.Mode == domain.MTUAuto) {
			evidence.Stage = "mtu_apply"
			if e.mtuManager == nil {
				return fail(stlerr.CodeUnsupported, "managed MTU reconciliation unavailable", nil)
			}
			_, mtuChanged, mtuErr := e.mtuManager.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link, Prior: &link}, true, record.OwnedResources, index)
			if mtuChanged {
				changed = true
				evidence.HostMutation = "attempted"
				evidence.Rollback = "not_attempted"
			}
			if mtuErr != nil {
				if errors.Is(mtuErr, backend.ErrIndeterminateHostEffect) {
					guidance = ipsecOwnerVerificationRequired(id, "reconstructed XFRM generation differs from its MTU target")
				} else {
					guidance.NextStep = "Verify the original XFRM generation, configured local underlay source/route and saved MTU policy before retrying reconciliation. " + guidance.NextStep
				}
				// Do not re-enable a saved paused interface or undo an
				// uncertain reconstruction. The exact journal permits
				// another verified attempt, not blind daemon replay.
				return fail(stlerr.CodeApply, "original reconstructed XFRM MTU is unverified; journal retained", mtuErr)
			}
			moved, verifyErr := reconciler.ReconcilePausedReapply(ctx, link, record.OwnedResources, index, expected.PausedPSKSHA256, expectVICI)
			if moved {
				changed = true
				evidence.HostMutation = "attempted"
				evidence.Rollback = "not_attempted"
			}
			if verifyErr != nil {
				guidance = ipsecOwnerVerificationRequired(id, "original paused XFRM or scoped daemon inventory changed during reconciliation")
				return fail(stlerr.CodeVerify, "original paused XFRM changed after MTU reconciliation", verifyErr)
			}
		}
		evidence.Stage = "state_commit"
		evidence.DesiredState = "commit_attempted"
		if err := e.store.Update(ctx, func(s *state.Snapshot) error {
			if !matches(*s) || !s.DeleteIPsecReapplyOperation(id) || (creates && !s.DeleteIPsecXFRMOperation(id)) {
				return fmt.Errorf("exact paused reapply journal changed before consumption")
			}
			return nil
		}); err != nil {
			// Publication may have reached disk. Never undo the down
			// disposition; it matches the saved intent on either outcome.
			readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			visible, readErr := e.store.Load(readCtx)
			var publication *state.PublicationError
			if readErr == nil && matches(visible) && !errors.As(err, &publication) {
				evidence.DesiredState = "prior_verified"
				return fail(stlerr.CodeState, "paused recovery journal was not consumed; saved intent remains paused", err)
			}
			evidence.DesiredState = "visible_unconfirmed"
			return fail(stlerr.CodeState, "paused reconciliation State publication is unconfirmed; inspect saved intent and journals", errors.Join(err, readErr))
		}
		return Result{LinkID: id, Changed: changed, LocalActivation: &backend.LocalActivation{State: "down", IfIndex: index}}, nil
	})
}
