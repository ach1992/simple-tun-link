package app

import (
	"context"
	"fmt"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// An unexported permit identifies one exact canonical sub-operation of a
// durable handover. Neither CLI input nor a preview can authorize a generic
// conflict bypass. Every use revalidates the journal and committed intent.
type replacementPermitKey struct{}
type replacementPermit struct {
	original, successor, subject domain.LinkID
	confirmation                 string
	phase                        state.ReplacementPhase
	operation                    backend.Operation
}

func replacementContext(ctx context.Context, op state.ReplacementOperation, subject domain.LinkID, operation backend.Operation) context.Context {
	return context.WithValue(ctx, replacementPermitKey{}, replacementPermit{
		original: op.Original.Desired.ID, successor: op.Successor.ID, subject: subject,
		confirmation: op.Confirmation, phase: op.Phase, operation: operation,
	})
}

func replacementBusy(id domain.LinkID) error {
	err := stlerr.New(stlerr.CodeConflict, "replacement", string(id), "", "Link participates in an unfinished replacement; use its recorded continuation, commit or rollback")
	err.ReasonCode = "replacement_pending"
	err.NextStep = "Inspect stl link list --json for the original replacement ID; use stl link replace status ORIGINAL_ID --json."
	return err
}

func replacementAdmission(ctx context.Context, s state.Snapshot, link domain.Link, operation backend.Operation) (state.ReplacementOperation, bool, error) {
	op, present := s.FindReplacement(link.ID)
	permit, permitted := ctx.Value(replacementPermitKey{}).(replacementPermit)
	if !present {
		if permitted {
			return op, false, replacementBusy(link.ID)
		}
		return op, false, nil
	}
	if !permitted || permit.original != op.Original.Desired.ID || permit.successor != op.Successor.ID ||
		permit.subject != link.ID || permit.confirmation != op.Confirmation || permit.phase != op.Phase || permit.operation != operation {
		return op, true, replacementBusy(link.ID)
	}
	old, oldPresent := s.Find(op.Original.Desired.ID)
	next, nextPresent := s.Find(op.Successor.ID)
	if link.ID == op.Successor.ID && link == op.Successor {
		if operation == backend.OperationEnsure && (op.Phase == state.ReplacementSwitching || op.Phase == state.ReplacementTrial) &&
			oldPresent && old.Paused && op.MatchesOriginal(old) && (!nextPresent || op.MatchesSuccessor(next)) {
			return op, true, nil
		}
		if operation == backend.OperationEnsure && op.Phase == state.ReplacementCommitting &&
			nextPresent && op.MatchesSuccessor(next) && (!oldPresent || old.Paused && op.MatchesOriginal(old)) {
			return op, true, nil
		}
		if operation == backend.OperationRemove && op.Phase == state.ReplacementRollingBack && nextPresent && op.MatchesSuccessor(next) && oldPresent && old.Paused {
			return op, true, nil
		}
	}
	if link.ID == op.Original.Desired.ID && link == op.Original.Desired && oldPresent && op.MatchesOriginal(old) {
		if operation == backend.OperationPause && op.Phase == state.ReplacementSwitching && !nextPresent {
			return op, true, nil
		}
		if operation == backend.OperationEnsure && (op.Phase == state.ReplacementRollingBack || op.Phase == state.ReplacementStaged) && !nextPresent && !op.Original.Paused {
			return op, true, nil
		}
		if operation == backend.OperationRemove && op.Phase == state.ReplacementCommitting && old.Paused && nextPresent && op.MatchesSuccessor(next) {
			return op, true, nil
		}
	}
	return op, true, replacementBusy(link.ID)
}

func replacementRelease(op state.ReplacementOperation) backend.AddressRelease {
	return backend.AddressRelease{Owner: op.Original.Desired.ID, Claims: op.ReleasedAddresses}
}

// Common Ensure conflict check, including final State publication. Only the
// exact two participants' address intersection is transferable, and only
// in the direction authorized by the recorded phase. All other reservations
// (including unrelated pre-effect journals) retain the ordinary semantics.
func rejectEnsureResourceConflicts(ctx context.Context, s state.Snapshot, link domain.Link, wanted []domain.ResourceClaim) error {
	op, transferring, err := replacementAdmission(ctx, s, link, backend.OperationEnsure)
	if err != nil {
		return err
	}
	if !transferring {
		return rejectResourceConflicts(s, link.ID, wanted)
	}
	release := replacementRelease(op)
	return visitResourceConflicts(s, link.ID, wanted, func(c resourceConflict) error {
		if link.ID == op.Successor.ID && (c.Origin == committedReservation || c.Origin == replacementReservation) && release.Contains(c.Owner, c.Reserved) {
			return nil
		}
		if link.ID == op.Original.Desired.ID && c.Origin == replacementReservation && c.Owner == op.Successor.ID && release.Contains(link.ID, c.Wanted) {
			return nil
		}
		return c.rejection(link.ID)
	})
}

// This is called inside the canonical Engine's resource locks immediately
// before its normal backend validation. Preview never grants effect-time
// permission to ignore a host collision. The original/target's actual
// vacancy must be re-read, including after any process restart.
func (e *Engine) validateReplacementEffect(ctx context.Context, s state.Snapshot, req backend.Request, impl backend.Backend, observed backend.Observation, plan backend.Plan, resources []domain.ResourceClaim) error {
	op, transferring, err := replacementAdmission(ctx, s, req.Link, req.Operation)
	if err != nil {
		return err
	}
	if !transferring {
		return impl.Validate(ctx, req, observed, plan)
	}
	if req.Operation == backend.OperationEnsure {
		_, releaser, _, receiver, err := e.replacementAdapters(op.Original.Desired, op.Successor)
		if err != nil {
			return err
		}
		projection, err := releaser.ReleaseProjection(replacementPauseRequest(op.Original))
		if err != nil {
			return err
		}
		claims, err := validatedClaims(projection.Claims)
		if err != nil || projection.Owner != op.Original.Desired.ID || !slices.Equal(claims, op.ReleasedAddresses) {
			return fmt.Errorf("replacement source release projection changed")
		}
		if req.Link.ID == op.Successor.ID {
			if !slices.Equal(resources, op.SuccessorClaims) {
				return fmt.Errorf("replacement successor resource plan changed")
			}
			old, present := s.Find(op.Original.Desired.ID)
			if !present && op.Phase == state.ReplacementCommitting {
				old = op.Original
				old.Paused = true
				present = true
			}
			if !present || !old.Paused || !op.MatchesOriginal(old) {
				return replacementBusy(req.Link.ID)
			}
			if _, pending := s.FindMASQUEOperation(old.Desired.ID); pending {
				return replacementBusy(req.Link.ID)
			}
			if err := releaser.VerifyReplacementRelease(ctx, replacementPauseRequest(old)); err != nil {
				return err
			}
			if _, committed := s.Find(req.Link.ID); !committed {
				// Fresh target admission is stricter than ordinary Ensure's
				// convergence path, but it reuses the same adapter validator.
				return receiver.ValidateReplacementTarget(ctx, req, observed, plan, nil)
			}
		} else {
			if !slices.Equal(resources, op.Original.OwnedResources) {
				return fmt.Errorf("replacement original resource plan changed")
			}
			if op.Phase != state.ReplacementStaged {
				if err := receiver.VerifyReplacementVacancy(ctx, op.Successor); err != nil {
					return err
				}
			}
			if err := releaser.ValidateReplacementResume(ctx, replacementPauseRequest(op.Original), observed); err != nil {
				return err
			}
		}
	}
	return impl.Validate(ctx, req, observed, plan)
}
