package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// ReplacementTerminal is a caller-retained witness of the exact terminal
// State, not a second durable journal or a claim of current host/peer health.
type ReplacementTerminal struct {
	Original                domain.LinkID          `json:"original_id"`
	Successor               domain.LinkID          `json:"successor_id"`
	Phase                   state.ReplacementPhase `json:"phase"`
	Outcome                 string                 `json:"outcome"`
	Publication             string                 `json:"publication"`
	RecoveryToken           string                 `json:"recovery_token"`
	OriginalLifecycle       string                 `json:"original_lifecycle"`
	SuccessorLifecycle      string                 `json:"successor_lifecycle"`
	OriginalMaterialRetired bool                   `json:"original_material_retired,omitempty"`
	ProtectedHandoffPending bool                   `json:"protected_handoff_pending,omitempty"`
}

// ReplacementTerminalPublicationError preserves a failed terminal write,
// including the FileStore's typed post-rename uncertainty and the already-
// verified canonical substeps.
type ReplacementTerminalPublicationError struct {
	Terminal      ReplacementTerminal
	LocalVerified bool
	Cause         error
}

func (e *ReplacementTerminalPublicationError) Error() string {
	return "replacement terminal State publication is unconfirmed"
}
func (e *ReplacementTerminalPublicationError) Unwrap() error { return e.Cause }

const terminalRecoveryPrefix = "terminal-v1:"

func IsReplacementTerminalRecovery(token string) bool {
	return strings.HasPrefix(token, terminalRecoveryPrefix)
}

// Compute a secret-free digest over the exact surviving participant record(s)
// and existing original retirement receipt. No private material is exported.
func terminalReplacementState(s state.Snapshot, original, successor domain.LinkID, phase state.ReplacementPhase) (ReplacementTerminal, error) {
	t := ReplacementTerminal{Original: original, Successor: successor, Phase: phase, Publication: "unconfirmed"}
	old, oldPresent := s.Find(original)
	next, nextPresent := s.Find(successor)
	receipt, hasReceipt := s.FindMASQUERemovalReceipt(original)
	pending, pendingOriginal := s.FindMASQUEOperation(original)
	// Cancelling a staged reservation is State-only even if the original
	// has its own unresolved restore effect. Preserve that independent
	// journal rather than imposing a new activation prerequisite.
	_, localPending := s.FindLocalHostOperation(original)
	if ((pendingOriginal || localPending) && phase != state.ReplacementStaged) || s.RetainedIdentity(successor) {
		return t, replacementBusy(original)
	}
	switch phase {
	case state.ReplacementCommitting:
		if oldPresent || !nextPresent || next.Paused {
			return t, replacementError(stlerr.CodeConflict, original, "terminal commit State differs")
		}
		if hasReceipt && (!receipt.Retired || receipt.Purpose != "removed" || receipt.Link.ID != original || receipt.Link.Backend != domain.BackendMASQUE || receipt.Link.MASQUE.MaterialSHA256 != receipt.MaterialSHA256) {
			return t, replacementError(stlerr.CodeConflict, original, "original retirement receipt not settled")
		}
		t.Outcome, t.OriginalLifecycle, t.SuccessorLifecycle = "committed", "removed", "active"
		t.OriginalMaterialRetired, t.ProtectedHandoffPending = hasReceipt, hasReceipt
	case state.ReplacementStaged, state.ReplacementRollingBack:
		if !oldPresent || nextPresent {
			return t, replacementError(stlerr.CodeConflict, original, "terminal original State differs")
		}
		t.Outcome = "rolled_back"
		if phase == state.ReplacementStaged {
			t.Outcome = "cancelled"
		}
		t.OriginalLifecycle, t.SuccessorLifecycle = "active", "discarded"
		if old.Paused {
			t.OriginalLifecycle = "paused"
		}
	default:
		return t, replacementError(stlerr.CodeInvalid, original, "invalid terminal replacement phase")
	}
	// Include IDs and phase even when one record is absent. Hash only the
	// exact participating records, never unrelated Links or mutable global State.
	data, err := json.Marshal(struct {
		Original, Successor domain.LinkID
		Phase               state.ReplacementPhase
		Old, Next           state.LinkRecord
		Receipt             state.MASQUERemovalReceipt
		OriginalPending     state.MASQUEOperation
	}{original, successor, phase, old, next, receipt, pending})
	if err != nil {
		return t, err
	}
	digest := sha256.Sum256(data)
	t.RecoveryToken = terminalRecoveryPrefix + string(phase) + ":" + string(successor) + ":" + hex.EncodeToString(digest[:])
	return t, nil
}

func (e *Engine) finishReplacement(ctx context.Context, op state.ReplacementOperation) error {
	var terminal ReplacementTerminal
	err := e.store.Update(ctx, func(s *state.Snapshot) error {
		current, ok := s.FindReplacement(op.Original.Desired.ID)
		if !ok || !reflect.DeepEqual(current, op) {
			return replacementBusy(op.Original.Desired.ID)
		}
		oldID, nextID := op.Original.Desired.ID, op.Successor.ID
		if op.Phase == state.ReplacementCommitting {
			next, ok := s.Find(nextID)
			if !ok || !op.MatchesSuccessor(next) {
				return replacementBusy(nextID)
			}
			if op.Original.Desired.Backend == domain.BackendMASQUE {
				receipt, ok := s.FindMASQUERemovalReceipt(oldID)
				if !ok || receipt.Link != op.Original.Desired || !receipt.Retired || receipt.Purpose != "removed" {
					return replacementError(stlerr.CodeConflict, oldID, "exact original retirement receipt not settled")
				}
			}
		} else {
			old, ok := s.Find(oldID)
			if !ok || !op.MatchesOriginal(old) || old.Paused != op.Original.Paused {
				return replacementBusy(oldID)
			}
		}
		var err error
		terminal, err = terminalReplacementState(*s, oldID, nextID, op.Phase)
		if err != nil {
			return err
		}
		s.DeleteReplacement(oldID)
		return nil
	})
	if terminal.RecoveryToken != "" && err != nil {
		var publication *state.PublicationError
		if !errors.As(err, &publication) {
			terminal.Publication = "not_published"
		}
		return &ReplacementTerminalPublicationError{Terminal: terminal, LocalVerified: op.Phase != state.ReplacementStaged, Cause: err}
	}
	return err
}

// ReattestReplacementTerminal only re-publishes the same current State.
// The caller's witness is not mutation authority: an extant journal must
// use normal phase-bound continuation, with its original runtime checks.
// No host mutation or journal deletion is possible through this entry point.
func (e *Engine) ReattestReplacementTerminal(ctx context.Context, original domain.LinkID, token string) (terminal ReplacementTerminal, err error) {
	parts := strings.Split(token, ":")
	if len(parts) != 4 || parts[0] != "terminal-v1" {
		return terminal, replacementError(stlerr.CodeInvalid, original, "invalid terminal recovery token")
	}
	phase, successor := state.ReplacementPhase(parts[1]), domain.LinkID(parts[2])
	hash, decodeErr := hex.DecodeString(parts[3])
	if decodeErr != nil || len(hash) != sha256.Size || hex.EncodeToString(hash) != parts[3] || successor.Validate() != nil ||
		(phase != state.ReplacementStaged && phase != state.ReplacementRollingBack && phase != state.ReplacementCommitting) {
		return terminal, replacementError(stlerr.CodeInvalid, original, "invalid terminal recovery token")
	}
	err = e.withReplacementLinks(ctx, original, successor, func() error {
		return e.store.Update(ctx, func(s *state.Snapshot) error {
			for _, id := range []domain.LinkID{original, successor} {
				if _, pending := s.FindReplacement(id); pending {
					return replacementError(stlerr.CodeConflict, original, "replacement journal is present; inspect status and use its recorded action and confirmation")
				}
			}
			t, err := terminalReplacementState(*s, original, successor, phase)
			if err != nil {
				return err
			}
			if t.RecoveryToken != token {
				return replacementError(stlerr.CodeConflict, original, "terminal State no longer matches the recovery token; inspect current participants, do not replay host effects")
			}
			terminal = t
			return nil
		})
	})
	var publication *state.PublicationError
	if err != nil {
		if terminal.RecoveryToken != "" && errors.As(err, &publication) {
			return terminal, &ReplacementTerminalPublicationError{Terminal: terminal, Cause: err}
		}
		return terminal, err
	}
	if terminal.RecoveryToken == "" {
		return terminal, fmt.Errorf("terminal State reattestation did not establish a witness")
	}
	terminal.Publication = "confirmed"
	return terminal, nil
}
