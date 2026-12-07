package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// A boot witness is optional for ordinary operation, but cannot be fabricated
// by a container or a different network namespace sharing the same State.
func currentLocalHostBootID() (string, error) {
	boot, err := hostidentity.CurrentKernelBootID()
	if err != nil {
		return "", err
	}
	current, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		return "", err
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if err != nil || current != host {
		return "", fmt.Errorf("local operation is not in the initial host network namespace")
	}
	return boot, nil
}

func LocalHostRecoveryRequired(s state.Snapshot, id domain.LinkID, operation string) *stlerr.Error {
	op, ok := s.FindLocalHostOperation(id)
	if !ok {
		return nil
	}
	issue := stlerr.New(stlerr.CodeConflict, operation, string(id), string(op.Intent.Backend), "unfinished local host transaction requires verified recovery")
	issue.ReasonCode = "local_host_recovery_required"
	issue.NextStep = "Preserve the original journal, committed Link and credentials. Inspect stl link intent " + string(id) + " --json and the selected local kernel/firewall/helper resources. Do not delete or adopt resources by name alone. An undispatched preparation can be released without a reboot. For an issued but unconfirmed transaction, a verified later host boot plus exact vacancy allows stl link restore --all to retain prior intent and release the original journal; no reboot is initiated by STL."
	return issue
}

func (e *Engine) prepareLocalHostOperation(ctx context.Context, req backend.Request, prior state.LinkRecord, resources []domain.ResourceClaim, baseline backend.LocalRecoverySnapshot) (state.LocalHostOperation, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return state.LocalHostOperation{}, err
	}
	boot := ""
	if e.localHostBootID != nil {
		if got, err := e.localHostBootID(); err == nil && hostidentity.ValidBootID(got) {
			boot = got
		}
	}
	op := state.LocalHostOperation{Phase: state.LocalHostPrepared, Intent: req.Link, Operation: string(req.Operation), Nonce: hex.EncodeToString(nonce[:]), PriorDigest: state.LocalOwnerDigest(prior, prior.Desired.ID == req.Link.ID),
		Resources: unionClaims(prior.OwnedResources, resources), BaselineDigest: baseline.Digest, PriorIfIndex: baseline.IfIndex, HostBootID: boot}
	// Serialize publication with last-Link/empty-restore cleanup, as for
	// the other durable pre-effect journals. Do not hold during Apply.
	releaseRestore, lockErr := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
	if lockErr != nil {
		return state.LocalHostOperation{}, lockErr
	}
	defer releaseRestore()
	err := e.store.Update(ctx, func(s *state.Snapshot) error {
		if _, pending := s.FindLocalHostOperation(req.Link.ID); pending {
			return LocalHostRecoveryRequired(*s, req.Link.ID, "local_prepare")
		}
		if !stateMatchesPrior(*s, req.Link.ID, prior) {
			return fmt.Errorf("local recovery original State changed before preparation")
		}
		if req.Operation == backend.OperationEnsure {
			if err := rejectEnsureResourceConflicts(ctx, *s, req.Link, resources); err != nil {
				return err
			}
		}
		s.LocalHostOperations = append(s.LocalHostOperations, op)
		return nil
	})
	return op, err
}

// A crash before this durable dispatch boundary did not issue any host
// operation. After it, vacancy alone within the same kernel is insufficient.
func (e *Engine) markLocalHostIssuing(ctx context.Context, op state.LocalHostOperation) (state.LocalHostOperation, error) {
	next := op
	next.Phase = state.LocalHostIssuing
	err := e.store.Update(ctx, func(s *state.Snapshot) error {
		if op.Phase != state.LocalHostPrepared || !localHostJournalMatches(*s, op) {
			return fmt.Errorf("local recovery dispatch journal changed")
		}
		for i := range s.LocalHostOperations {
			if s.LocalHostOperations[i].Intent.ID == op.Intent.ID {
				s.LocalHostOperations[i] = next
				return nil
			}
		}
		return fmt.Errorf("local recovery dispatch journal vanished")
	})
	return next, err
}

func localRecoveryGuidance(err error, guidance *stlerr.Error) error {
	if guidance == nil {
		return err
	}
	p := stlerr.Public(err)
	if p.ReasonCode != "" {
		guidance.ReasonCode = p.ReasonCode
		if p.NextStep != "" {
			guidance.NextStep = p.NextStep + " " + guidance.NextStep
		}
	}
	return withRecoveryGuidance(err, guidance)
}

func localHostJournalMatches(s state.Snapshot, op state.LocalHostOperation) bool {
	current, exists := s.FindLocalHostOperation(op.Intent.ID)
	return exists && reflect.DeepEqual(current, op)
}

// Clear only the exact original reservation, keeping the prior committed
// record unchanged. Callers hold the Link and complete resource locks.
func (e *Engine) clearLocalHostOperation(ctx context.Context, op state.LocalHostOperation) error {
	return e.store.Update(ctx, func(s *state.Snapshot) error {
		old, present := s.Find(op.Intent.ID)
		if !localHostJournalMatches(*s, op) || !op.MatchesPrior(old, present) {
			return fmt.Errorf("local recovery journal or prior owner changed")
		}
		if !s.DeleteLocalHostOperation(op.Intent.ID) {
			return fmt.Errorf("local recovery journal vanished")
		}
		return nil
	})
}

// Only the original live Engine invocation can use the verified result of
// its own rollback. After process death this proof is lost; matching
// deterministic names, a vacant momentary snapshot or a digest alone are
// not authority to replay a potentially still-issued host effect.
func (e *Engine) settleLocalHostFailure(ctx context.Context, op state.LocalHostOperation, observer backend.LocalRecoveryObserver, link domain.Link, baseline backend.LocalRecoverySnapshot, original error, ev stlerr.OperationEvidence) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	fresh, err := e.store.Load(cleanup)
	if err != nil {
		return original
	}
	if !localHostJournalMatches(fresh, op) {
		// A failed issuing publication may still leave the prepared record.
		// This invocation never dispatched Apply in that case.
		if ev.HostMutation != "not_attempted" || op.Phase != state.LocalHostIssuing {
			return original
		}
		op.Phase = state.LocalHostPrepared
		if !localHostJournalMatches(fresh, op) {
			return original
		}
	}
	old, present := fresh.Find(op.Intent.ID)
	if !op.MatchesPrior(old, present) {
		return localRecoveryGuidance(original, LocalHostRecoveryRequired(fresh, op.Intent.ID, op.Operation))
	}
	noEffect := ev.HostMutation == "not_attempted" && ev.DesiredState == "no_commit_attempted"
	compensated := ev.Rollback == "completed_unverified" && stlerr.CodeOf(original) != stlerr.CodeRollback && !errors.Is(original, backend.ErrIndeterminateHostEffect) &&
		(ev.DesiredState == "no_commit_attempted" || ev.DesiredState == "prior_verified")
	if noEffect || compensated {
		safe := noEffect
		if compensated {
			now, readErr := observer.ObserveLocalRecovery(cleanup, link)
			safe = readErr == nil && ((baseline.Vacant && now.Vacant) || (!baseline.Vacant && now.Digest == baseline.Digest))
		}
		if safe {
			if err := e.clearLocalHostOperation(cleanup, op); err == nil {
				return original
			}
		}
	}
	return localRecoveryGuidance(original, LocalHostRecoveryRequired(fresh, op.Intent.ID, op.Operation))
}

// Reconcile only after positive whole-host kernel extinction and fresh
// backend-specific vacancy. No host deletion, credential retirement,
// desired-state adoption or replay of the interrupted request occurs here.
// The existing ordinary Restore/Ensure may subsequently apply prior or
// explicitly selected intent using its usual fresh admission.
func (e *Engine) reconcileLocalHostLocked(ctx context.Context, s state.Snapshot, id domain.LinkID) (state.Snapshot, error) {
	op, found := s.FindLocalHostOperation(id)
	if !found {
		return s, nil
	}
	blocked := func() (state.Snapshot, error) { return s, LocalHostRecoveryRequired(s, id, "local_reconcile") }
	var boot string
	if op.Phase != state.LocalHostPrepared {
		if op.HostBootID == "" || e.localHostBootID == nil {
			return blocked()
		}
		current, err := e.localHostBootID()
		if err != nil || !hostidentity.ValidBootID(current) || current == op.HostBootID {
			return blocked()
		}
		boot = current
	}
	claims, err := resourceLockClaims(op.Resources)
	if err != nil {
		return s, err
	}
	release, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return s, err
	}
	defer release()
	fresh, err := e.store.Load(ctx)
	if err != nil {
		return s, err
	}
	if !localHostJournalMatches(fresh, op) {
		return fresh, fmt.Errorf("local recovery journal changed while locking resources")
	}
	prior, present := fresh.Find(id)
	if !op.MatchesPrior(prior, present) {
		return blocked()
	}
	if op.Phase == state.LocalHostPrepared {
		if err := e.clearLocalHostOperation(ctx, op); err != nil {
			return fresh, err
		}
		return e.store.Load(ctx)
	}
	impl, available := e.backends.Get(op.Intent.Backend)
	observer, ok := impl.(backend.LocalRecoveryObserver)
	if !available || !ok {
		return blocked()
	}
	// Selected committed kernel dependencies may need normal reboot
	// bootstrap before readback. Uncommitted intent never starts a service.
	if present && e.restoreModules != nil {
		if err := e.restoreModules(ctx, prior.Desired); err != nil {
			return blocked()
		}
	}
	check := func() bool {
		observed, err := observer.ObserveLocalRecovery(ctx, op.Intent)
		if err != nil || !observed.Vacant {
			return false
		}
		if present && prior.Desired != op.Intent {
			observed, err = observer.ObserveLocalRecovery(ctx, prior.Desired)
			if err != nil || !observed.Vacant {
				return false
			}
		}
		current, err := e.localHostBootID()
		return err == nil && current == boot && ctx.Err() == nil
	}
	if !check() || !check() {
		return blocked()
	}
	if err := e.clearLocalHostOperation(ctx, op); err != nil {
		return fresh, stlerr.Wrap(stlerr.CodeState, "local_reconcile", string(id), string(op.Intent.Backend), "verified vacancy but recovery publication unconfirmed", err)
	}
	return e.store.Load(ctx)
}

// Restore discovers uncommitted reservations too, not just the saved Links.
// It performs no recovery mutation for an unresolved same-kernel effect.
func (e *Engine) restoreLocalHostOperations(ctx context.Context, s state.Snapshot, perLink time.Duration) []error {
	var failures []error
	for _, op := range s.LocalHostOperations {
		id := op.Intent.ID
		c, cancel := restoreStepContext(ctx, perLink)
		release, err := e.locks.Acquire(c, []domain.ResourceClaim{linkLock(id)})
		if err == nil {
			fresh, loadErr := e.store.Load(c)
			if loadErr == nil {
				_, err = e.reconcileLocalHostLocked(c, fresh, id)
			} else {
				err = loadErr
			}
			unlockErr := release()
			if err == nil {
				err = unlockErr
			}
		}
		cancel()
		if err != nil {
			failures = append(failures, contextualize(err, stlerr.CodeState, "local_reconcile", op.Intent, "cannot reconcile original host transaction"))
		}
	}
	return failures
}
