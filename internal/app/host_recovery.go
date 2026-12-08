package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// outstandingRestoreObligations keeps the one existing host-wide restore
// mechanism installed while *any* exact Link or post-commit recovery journal
// still requires it. A Spoof Remove receipt remains pending until protected
// material is durably retired, independently of whether its Link still exists.
func outstandingSpoofRecovery(s state.Snapshot) int {
	n := len(s.SpoofRPFilterClaims) + len(s.SpoofRPFilterSettings)
	for _, receipt := range s.SpoofRemovalReceipts {
		if !receipt.Retired {
			n++
		}
	}
	return n
}

func outstandingRestoreObligations(s state.Snapshot) int {
	return len(s.Links) + len(s.LocalHostOperations) + len(s.Replacements) + len(s.QUICCrashOperations) + len(s.WSSCrashOperations) +
		len(s.MASQUEOperations) + len(s.IPsecVICIOperations) + len(s.IPsecXFRMOperations) +
		len(s.IPsecReapplyOperations) + len(s.IPsecRemoveOperations) + outstandingSpoofRecovery(s)
}

// A pre-effect journal without a committed Link is still an unresolved
// recovery obligation. Report it without replaying or consuming its reservation.
func uncommittedRecoveryFailures(s state.Snapshot) []error {
	var failures []error
	seen := map[domain.LinkID]bool{}
	add := func(id domain.LinkID, failure *stlerr.Error) {
		if _, committed := s.Find(id); committed || seen[id] || failure == nil {
			return
		}
		seen[id] = true
		failures = append(failures, failure)
	}
	for _, op := range s.LocalHostOperations {
		add(op.Intent.ID, LocalHostRecoveryRequired(s, op.Intent.ID, "restore"))
	}
	for _, op := range s.WSSCrashOperations {
		add(op.Intent.ID, WSSRecoveryRequired(s, op.Intent.ID, "restore"))
	}
	for _, op := range s.QUICCrashOperations {
		id := op.Plan.Local.LinkID
		add(id, quicRestoreRecoveryRequired(s, id))
	}
	for _, op := range s.MASQUEOperations {
		id := op.Intent.ID
		failure := stlerr.New(stlerr.CodeConflict, "restore", string(id), "masque", "unfinished MASQUE pre-effect journal requires reconciliation")
		failure.ReasonCode = "masque_recovery_required"
		failure.NextStep = "Inspect the exact journal and original host resources; use stl link reconcile-masque " + string(id) + " --confirm " + string(id) + " --json only after its absence requirements are satisfied."
		add(id, failure)
	}
	for _, op := range s.IPsecXFRMOperations {
		add(op.Intent.ID, ipsecRecoveryRequired(s, op.Intent.ID))
	}
	for _, op := range s.IPsecVICIOperations {
		id := op.Intent.Link.ID
		failure := stlerr.New(stlerr.CodeConflict, "restore", string(id), "ipsec", "unfinished IPsec activation journal requires reconciliation")
		failure.ReasonCode = "ipsec_activation_recovery_required"
		failure.NextStep = "Preserve the exact pending intent and protected PSK; inspect stl doctor ipsec --json and obtain original VICI issuance evidence before any further mutation. No automatic clearance is supported for uncertain issuing phases."
		add(id, failure)
	}
	return failures
}

// cleanupRestoreIfSettled is called AFTER committed post-Remove cleanup or
// an explicit receipt-bound retry. It rechecks all remaining obligations
// under the canonical host restore lock, which also serializes concurrent
// Link Ensure/Remove. It never deletes a unit solely from an absent State file.
func (e *Engine) cleanupRestoreIfSettled(ctx context.Context) error {
	if e.restorePersistence == nil {
		return nil
	}
	unlock, err := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
	if err != nil {
		return fmt.Errorf("lock host restore persistence: %w", err)
	}
	defer unlock()
	fresh, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	if outstandingRestoreObligations(fresh) > 0 {
		return nil
	}
	witness, ok := e.store.(interface {
		HasCommittedState(context.Context) (bool, error)
	})
	if !ok {
		return errors.New("cannot prove durable empty desired State before restore cleanup")
	}
	committed, err := witness.HasCommittedState(ctx)
	if err != nil {
		return err
	}
	if !committed {
		return errors.New("cannot remove restore service without committed State")
	}
	return e.restorePersistence.RemoveRestore(ctx)
}

// restorePendingSpoofRetirements resumes previously committed owner-approved
// Remove receipts (not fresh or uncommitted credentials) on host reboot.
// Every retry uses the same Link lock/Host identity as the explicit command.
// Errors are returned per original Link; unrelated persisted Links still
// restore independently and the common Restore unit stays installed.
func (e *Engine) restorePendingSpoofRetirements(ctx context.Context, snapshot state.Snapshot, perLink time.Duration) []error {
	var failures []error
	for _, receipt := range snapshot.SpoofRemovalReceipts {
		if receipt.Retired {
			continue
		}
		id := receipt.Link.ID
		stepCtx, cancel := restoreStepContext(ctx, perLink)
		unlock, err := e.locks.Acquire(stepCtx, []domain.ResourceClaim{linkLock(id)})
		if err != nil {
			err = stlerr.Wrap(stlerr.CodeState, "spoof_retire", string(id), "spoof", "cannot acquire original retirement Link lock", err)
		} else {
			err = e.retireSpoofCredentialLocked(stepCtx, id)
			if unlockErr := unlock(); unlockErr != nil {
				err = stlerr.Wrap(stlerr.CodeState, "spoof_retire", string(id), "spoof", "cannot release original retirement Link lock", errors.Join(err, unlockErr))
			}
		}
		cancel()
		if err != nil {
			failures = append(failures, fmt.Errorf("resume original Spoof credential retirement %s: %w", id, err))
			if !scopedPreliminaryRestoreFailure(err) {
				break
			}
		}
	}
	return failures
}
