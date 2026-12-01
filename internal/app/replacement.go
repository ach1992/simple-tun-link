package app

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// ReplacementProgress describes only local Engine evidence. Peer connectivity
// remains a separate operator verification, never inferred from local Apply.
type ReplacementProgress struct {
	Original        domain.LinkID
	Successor       domain.LinkID
	FromPhase       state.ReplacementPhase
	Phase           state.ReplacementPhase
	LocalVerified   bool
	Completed       bool
	KnownDependents []domain.LinkID
}

// StageReplacement publishes the exact confirmed intent before any host
// effect. Both Link locks remain held across canonical lifecycle operations;
// durable claims cover the gap between their existing resource lock scopes.
func (e *Engine) StageReplacement(ctx context.Context, original domain.LinkID, successor domain.Link, confirmation string, allowDependent bool) (out ReplacementProgress, err error) {
	err = e.withReplacementLinks(ctx, original, successor.ID, func() error {
		var op state.ReplacementOperation
		_, err := e.previewReplacementLocked(ctx, original, successor, nil, func(p ReplacementPlan) error {
			if confirmation == "" || p.Confirmation != confirmation {
				return replacementError(stlerr.CodeConflict, original, "replacement preview changed; review and confirm again")
			}
			if !p.Original.Paused && len(p.Dependents) != 0 && !allowDependent {
				return replacementError(stlerr.CodeConflict, original, "replacement can interrupt configured dependents; explicit confirmation required")
			}
			op = state.ReplacementOperation{
				Original: p.Original, Successor: p.Successor, SuccessorClaims: slices.Clone(p.SuccessorClaims),
				ReleasedAddresses: slices.Clone(p.Release.Claims), ConfirmedDependents: slices.Clone(p.Dependents),
				Confirmation: confirmation, Phase: state.ReplacementStaged,
			}
			return e.store.Update(ctx, func(s *state.Snapshot) error {
				if !stateMatchesPrior(*s, original, p.Original) || replacementIdentityOccupied(*s, successor.ID) ||
					!slices.Equal(KnownLocalDependents(*s, original), p.Dependents) {
					return replacementError(stlerr.CodeConflict, original, "replacement participants changed before publication")
				}
				if _, pending := s.FindReplacement(original); pending {
					return replacementBusy(original)
				}
				if _, pending := s.FindMASQUEOperation(original); pending {
					return replacementBusy(original)
				}
				if err := visitResourceConflicts(*s, original, p.Release.Claims, func(c resourceConflict) error { return c.rejection(original) }); err != nil {
					return err
				}
				if err := visitResourceConflicts(*s, successor.ID, p.SuccessorClaims, func(c resourceConflict) error {
					if c.Origin == committedReservation && p.Release.Contains(c.Owner, c.Reserved) {
						return nil
					}
					return c.rejection(successor.ID)
				}); err != nil {
					return err
				}
				s.UpdateReplacement(op)
				return nil
			})
		})
		if err != nil {
			return err
		}
		out = ReplacementProgress{Original: original, Successor: successor.ID, Phase: op.Phase, KnownDependents: slices.Clone(op.ConfirmedDependents)}
		return nil
	})
	return out, err
}

// AdvanceReplacement resumes only the recorded handover. A commit decision is
// explicit and durable before retirement; rollback cannot undo that decision.
// Confirmation is the original preview digest, not a newly supplied intent.
func (e *Engine) AdvanceReplacement(ctx context.Context, original domain.LinkID, confirmation, action string, peerConfirmed bool) (ReplacementProgress, error) {
	return e.AdvanceReplacementAtPhase(ctx, original, confirmation, action, peerConfirmed, "")
}

// An empty expected phase is the ordinary explicit CLI current-phase action.
// Interactive callers bind the phase reviewed before human confirmation.
func (e *Engine) AdvanceReplacementAtPhase(ctx context.Context, original domain.LinkID, confirmation, action string, peerConfirmed bool, expected state.ReplacementPhase) (out ReplacementProgress, err error) {
	switch action {
	case "cutover", "continue", "verify", "commit", "rollback":
	default:
		return out, replacementError(stlerr.CodeInvalid, original, "unknown replacement action")
	}
	first, err := e.store.Load(ctx)
	if err != nil {
		return out, err
	}
	op, ok := first.FindReplacement(original)
	if !ok || op.Original.Desired.ID != original || confirmation == "" || op.Confirmation != confirmation {
		if expected != "" {
			return out, StaleReplacementConfirmation(original)
		}
		return out, replacementError(stlerr.CodeConflict, original, "exact recorded replacement confirmation required")
	}
	err = e.withReplacementLinks(ctx, original, op.Successor.ID, func() error {
		s, err := e.store.Load(ctx)
		if err != nil {
			return err
		}
		current, ok := s.FindReplacement(original)
		if !ok || !reflect.DeepEqual(op, current) || expected != "" && current.Phase != expected {
			if expected != "" {
				return StaleReplacementConfirmation(original)
			}
			return replacementBusy(original)
		}
		out, err = e.advanceReplacementLocked(ctx, current, action, peerConfirmed)
		return err
	})
	return out, err
}

func StaleReplacementConfirmation(id domain.LinkID) *stlerr.Error {
	err := stlerr.New(stlerr.CodeConflict, "replacement", string(id), "", "replacement changed since review; refresh and confirm the current action")
	err.ReasonCode = "replacement_confirmation_stale"
	return err
}

func (e *Engine) replacementPhase(ctx context.Context, op *state.ReplacementOperation, next state.ReplacementPhase) error {
	updated := *op
	updated.Phase = next
	if err := e.store.Update(ctx, func(s *state.Snapshot) error {
		current, ok := s.FindReplacement(op.Original.Desired.ID)
		if !ok || !reflect.DeepEqual(current, *op) {
			return replacementBusy(op.Original.Desired.ID)
		}
		s.UpdateReplacement(updated)
		return nil
	}); err != nil {
		return err
	}
	*op = updated
	return nil
}

func (e *Engine) confirmReplacement(ctx context.Context, op state.ReplacementOperation) error {
	return e.store.Update(ctx, func(s *state.Snapshot) error {
		current, ok := s.FindReplacement(op.Original.Desired.ID)
		if !ok || !reflect.DeepEqual(current, op) {
			return replacementBusy(op.Original.Desired.ID)
		}
		return nil
	})
}

func (e *Engine) advanceReplacementLocked(ctx context.Context, op state.ReplacementOperation, action string, peerConfirmed bool) (out ReplacementProgress, err error) {
	out = ReplacementProgress{Original: op.Original.Desired.ID, Successor: op.Successor.ID, FromPhase: op.Phase, Phase: op.Phase, KnownDependents: slices.Clone(op.ConfirmedDependents)}
	defer func() {
		out.Phase = op.Phase
		var terminal *ReplacementTerminalPublicationError
		if errors.As(err, &terminal) {
			out.LocalVerified = terminal.LocalVerified
		}
	}()
	if op.Phase == state.ReplacementStaged {
		switch action {
		case "rollback":
			// Nothing was applied: cancel only the durable reservation.
			if err := e.finishReplacement(ctx, op); err != nil {
				return out, err
			}
			out.Completed = true
			return out, nil
		case "cutover":
			_, err := e.previewReplacementLocked(ctx, out.Original, op.Successor, &op, func(p ReplacementPlan) error {
				if !op.MatchesOriginal(p.Original) || p.Original.Paused != op.Original.Paused ||
					!slices.Equal(p.SuccessorClaims, op.SuccessorClaims) || !slices.Equal(p.Release.Claims, op.ReleasedAddresses) ||
					!slices.Equal(p.Dependents, op.ConfirmedDependents) {
					return replacementError(stlerr.CodeConflict, out.Original, "staged plan changed; cancel and preview again")
				}
				return e.replacementPhase(ctx, &op, state.ReplacementSwitching)
			})
			if err != nil {
				return out, err
			}
		default:
			return out, replacementError(stlerr.CodeConflict, out.Original, "staged replacement awaits explicit cutover or cancellation")
		}
	} else if action == "cutover" {
		return out, replacementBusy(out.Original)
	}
	// A prior rename may have been visible without durable publication.
	// Before repeating an effect from a recorded phase, confirm the exact
	// current reservation using the same atomic State writer.
	if action == "continue" || action == "commit" && op.Phase == state.ReplacementCommitting || action == "rollback" && op.Phase == state.ReplacementRollingBack {
		if err := e.confirmReplacement(ctx, op); err != nil {
			return out, err
		}
	}
	if action == "verify" {
		if op.Phase != state.ReplacementTrial {
			return out, replacementBusy(out.Original)
		}
		err = e.verifyReplacementTrial(ctx, op)
		out.LocalVerified = err == nil
		return out, err
	}
	if action == "commit" && op.Phase != state.ReplacementCommitting {
		if op.Phase != state.ReplacementTrial || !peerConfirmed {
			return out, replacementError(stlerr.CodeConflict, out.Original, "commit requires a verified trial and explicit peer-connectivity confirmation")
		}
		if err := e.verifyReplacementTrial(ctx, op); err != nil {
			return out, err
		}
		if err := e.replacementPhase(ctx, &op, state.ReplacementCommitting); err != nil {
			return out, err
		}
	}
	if action == "rollback" && op.Phase != state.ReplacementRollingBack {
		if op.Phase != state.ReplacementSwitching && op.Phase != state.ReplacementTrial {
			return out, replacementBusy(out.Original)
		}
		if err := e.replacementPhase(ctx, &op, state.ReplacementRollingBack); err != nil {
			return out, err
		}
	}
	switch op.Phase {
	case state.ReplacementSwitching:
		if err := e.switchReplacement(ctx, op); err != nil {
			return out, err
		}
		if err := e.verifyReplacementTrial(ctx, op); err != nil {
			return out, err
		}
		if err := e.replacementPhase(ctx, &op, state.ReplacementTrial); err != nil {
			return out, err
		}
		out.LocalVerified = true
	case state.ReplacementTrial:
		s, loadErr := e.store.Load(ctx)
		if loadErr != nil {
			return out, loadErr
		}
		if _, err := e.executeEnsureLocked(replacementContext(ctx, op, op.Successor.ID, backend.OperationEnsure), op.Successor, s, true, nil, nil); err != nil {
			return out, err
		}
		err = e.verifyReplacementTrial(ctx, op)
		out.LocalVerified = err == nil
	case state.ReplacementCommitting:
		if err := e.commitReplacement(ctx, op); err != nil {
			return out, err
		}
		out.Completed, out.LocalVerified = true, true
	case state.ReplacementRollingBack:
		if err := e.rollbackReplacement(ctx, op); err != nil {
			return out, err
		}
		out.Completed, out.LocalVerified = true, true
	default:
		return out, fmt.Errorf("invalid recorded replacement phase")
	}
	return out, err
}

func (e *Engine) switchReplacement(ctx context.Context, op state.ReplacementOperation) error {
	s, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	old, ok := s.Find(op.Original.Desired.ID)
	if !ok || !op.MatchesOriginal(old) {
		return replacementBusy(op.Original.Desired.ID)
	}
	if !old.Paused {
		req := replacementPauseRequest(old)
		req.AllowDependent = len(op.ConfirmedDependents) != 0
		req.ExpectedDependents = &op.ConfirmedDependents
		if _, err := e.executeLocked(replacementContext(ctx, op, old.Desired.ID, backend.OperationPause), req, old, ""); err != nil {
			return err
		}
	}
	s, err = e.store.Load(ctx)
	if err != nil {
		return err
	}

	_, err = e.executeEnsureLocked(replacementContext(ctx, op, op.Successor.ID, backend.OperationEnsure), op.Successor, s, true, nil, nil)
	return err
}

// Verify uses the existing adapter's positive local readback and the exact
// original-release proof. Neither receipt nor a paused flag proves vacancy.
func (e *Engine) verifyReplacementTrial(ctx context.Context, op state.ReplacementOperation) error {
	_, releaser, target, _, err := e.replacementAdapters(op.Original.Desired, op.Successor)
	if err != nil {
		return err
	}
	claims, err := resourceLockClaims(op.Original.OwnedResources, op.SuccessorClaims)
	if err != nil {
		return err
	}
	unlock, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	current, ok := s.FindReplacement(op.Original.Desired.ID)
	if !ok || !reflect.DeepEqual(current, op) {
		return replacementBusy(op.Original.Desired.ID)
	}
	old, present := s.Find(op.Original.Desired.ID)
	if !present && op.Phase == state.ReplacementCommitting {
		old = op.Original
		old.Paused = true
	}
	if !old.Paused || !op.MatchesOriginal(old) {
		return replacementBusy(op.Original.Desired.ID)
	}
	if _, pending := s.FindMASQUEOperation(old.Desired.ID); pending {
		return replacementBusy(old.Desired.ID)
	}
	next, ok := s.Find(op.Successor.ID)
	if !ok || !op.MatchesSuccessor(next) {
		return replacementBusy(op.Successor.ID)
	}
	if err := releaser.VerifyReplacementRelease(ctx, replacementPauseRequest(old)); err != nil {
		return err
	}
	l := next.Desired
	req := backend.Request{Operation: backend.OperationEnsure, Link: l, Prior: &l, OwnedResources: next.OwnedResources}
	observed, err := target.Verify(ctx, req)
	if err != nil {
		return err
	}
	if l.MTU.Mode == domain.MTUManual || l.MTU.Mode == domain.MTUAuto {
		manager, ok := e.mtuManager.(interface {
			Verify(context.Context, backend.Request, []domain.ResourceClaim, int) error
		})
		activation, available := observed.(interface {
			LocalActivation() backend.LocalActivation
		})
		if !ok || !available {
			return replacementError(stlerr.CodeUnsupported, l.ID, "successor managed MTU readback unavailable")
		}
		if err := manager.Verify(ctx, req, next.OwnedResources, activation.LocalActivation().IfIndex); err != nil {
			return err
		}
	}
	if l.Backend.UsesKernelTXQueue() && l.TXQueue.Managed {
		witness, available := observed.(interface {
			LocalActivation() backend.LocalActivation
		})
		observer, supported := target.(backend.LocalActivationObserver)
		if !available || !supported {
			return replacementError(stlerr.CodeUnsupported, l.ID, "successor managed TX queue readback unavailable")
		}
		value, err := e.queueIO.ObserveQueue(ctx, witness.LocalActivation(), func(c context.Context) (backend.LocalActivation, error) {
			return observer.ObserveLocalActivation(c, l, next.OwnedResources)
		})
		if err != nil {
			return err
		}
		if value != l.TXQueue.Packets {
			return replacementError(stlerr.CodeVerify, l.ID, "successor managed TX queue differs from saved policy")
		}
	}

	return nil
}

func (e *Engine) commitReplacement(ctx context.Context, op state.ReplacementOperation) error {
	// A continuation after reboot can re-establish only the already committed
	// successor, not reverse the durable retirement decision.
	s, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	if _, err := e.executeEnsureLocked(replacementContext(ctx, op, op.Successor.ID, backend.OperationEnsure), op.Successor, s, true, nil, nil); err != nil {
		return err
	}
	if err := e.verifyReplacementTrial(ctx, op); err != nil {
		return err
	}
	s, err = e.store.Load(ctx)
	if err != nil {
		return err
	}
	old := op.Original.Desired
	if _, present := s.Find(old.ID); present {
		if _, err := e.removeLocked(replacementContext(ctx, op, old.ID, backend.OperationRemove), old.ID, &old, false, s); err != nil {
			return err
		}
	} else {
		// Exact canonical receipt-bound post-Remove cleanup is retryable.
		if _, err := e.finishRemovalLocked(ctx, old, Result{LinkID: old.ID, Removed: true}); err != nil {
			return err
		}
	}
	return e.finishReplacement(ctx, op)
}

func (e *Engine) rollbackReplacement(ctx context.Context, op state.ReplacementOperation) error {
	_, releaser, _, receiver, err := e.replacementAdapters(op.Original.Desired, op.Successor)
	if err != nil {
		return err
	}
	s, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	if _, committed := s.Find(op.Successor.ID); committed {
		if _, err := e.removeLocked(replacementContext(ctx, op, op.Successor.ID, backend.OperationRemove), op.Successor.ID, &op.Successor, false, s); err != nil {
			return err
		}
	}
	// An uncommitted partial target is never automatically removed/adopted.
	if err := receiver.VerifyReplacementVacancy(ctx, op.Successor); err != nil {
		return err
	}
	s, err = e.store.Load(ctx)
	if err != nil {
		return err
	}
	old, ok := s.Find(op.Original.Desired.ID)
	if !ok || !op.MatchesOriginal(old) {
		return replacementBusy(op.Original.Desired.ID)
	}
	if op.Original.Paused {
		if !old.Paused {
			return replacementBusy(old.Desired.ID)
		}
		if err := releaser.VerifyReplacementRelease(ctx, replacementPauseRequest(old)); err != nil {
			return err
		}
	} else {
		if _, err := e.executeEnsureLockedWithActivation(replacementContext(ctx, op, old.Desired.ID, backend.OperationEnsure),
			old.Desired, s, true, nil, nil, backend.Request{ResumePaused: old.Paused}); err != nil {
			return err
		}
	}
	return e.finishReplacement(ctx, op)
}
