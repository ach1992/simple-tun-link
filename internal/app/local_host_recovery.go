package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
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

// EnableLocalEffectTracking is wired by the production CLI only for its
// canonical native adapters, indexed kernel tuning, firewall, persistence
// and Spoof helper lifecycle. Test adapters must opt in deliberately.
func (e *Engine) EnableLocalEffectTracking() { e.localEffectTracking = true }

func LocalHostRecoveryRequired(s state.Snapshot, id domain.LinkID, operation string) *stlerr.Error {
	op, ok := s.FindLocalHostOperation(id)
	if !ok {
		return nil
	}
	issue := stlerr.New(stlerr.CodeConflict, operation, string(id), string(op.Intent.Backend), "unfinished local host transaction requires verified recovery")
	issue.ReasonCode = "local_host_recovery_required"
	issue.NextStep = "Preserve the original journal, committed Link and credentials. Inspect stl link intent " + string(id) + " --json and the selected local kernel/firewall/helper resources. Do not delete or adopt resources by name alone. An undispatched preparation can be released without a reboot. For issued operations, settled dispatch evidence in the same trusted kernel with exact vacancy or a verified retained original, or a verified later host boot with exact vacancy, allows stl link restore --all to retain prior intent and release the original journal. Unsettled or otherwise unverified occupied effects need original-resource investigation; no reboot is initiated by STL."
	if op.PersistenceUncertain {
		issue.NextStep += " Restore-unit content or enablement is unresolved and survives reboot. Inspect its original trusted file and systemd enablement; verify the prior persistence baseline before reconciliation."
	}
	return issue
}

func (e *Engine) prepareLocalHostOperation(ctx context.Context, req backend.Request, prior state.LinkRecord, resources []domain.ResourceClaim, baseline backend.LocalRecoverySnapshot) (prepared state.LocalHostOperation, resultErr error) {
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
	if e.localEffectTracking {
		if req.Link.Backend == domain.BackendSpoof {
			op.EffectProtocol = state.LocalSpoofEffectsV1
		} else if req.Link.Backend.SupportsNativeRemoveMTURestore() {
			op.EffectProtocol = state.LocalNativeEffectsV1
			// Optional stronger receipt. Failure to establish it is not a
			// new operation prerequisite; vacancy recovery remains available.
			if boot != "" && prior.Desired.ID == req.Link.ID && baseline.IfIndex > 0 {
				if impl, ok := e.backends.Get(req.Link.Backend); ok {
					if a, ok := impl.(backend.LocalActivationObserver); ok {
						current, readErr := a.ObserveLocalActivation(ctx, prior.Desired, prior.OwnedResources)
						op.RetainedOnly = readErr == nil && current.IfIndex == baseline.IfIndex &&
							(current.State == "up" || current.State == "down")
					}
				}
			}
		}
	}
	// Serialize publication with last-Link/empty-restore cleanup, as for
	// the other durable pre-effect journals. Do not hold during Apply.
	releaseRestore, lockErr := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
	if lockErr != nil {
		return state.LocalHostOperation{}, lockErr
	}
	defer func() {
		if unlockErr := releaseRestore(); unlockErr != nil && isRestoreAttempt(ctx) {
			resultErr = &sharedRestoreFailure{cause: errors.Join(resultErr, unlockErr)}
		}
	}()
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

// Persist the next exact effect boundary under the already-held Link and
// resource locks. A failed write never authorizes dispatch; exact visible
// readback only reconciles the next comparison operand.
func (e *Engine) publishLocalEffect(ctx context.Context, op *state.LocalHostOperation, next state.LocalHostOperation) error {
	old := *op
	err := e.store.Update(ctx, func(s *state.Snapshot) error {
		if !localHostJournalMatches(*s, old) {
			return fmt.Errorf("local effect journal changed")
		}
		for i := range s.LocalHostOperations {
			if s.LocalHostOperations[i].Intent.ID == old.Intent.ID {
				s.LocalHostOperations[i] = next
				return nil
			}
		}
		return fmt.Errorf("local effect journal missing")
	})
	if err == nil {
		*op = next
		return nil
	}
	// A failed publication can already be visible after rename. Adopt
	// only that exact record as the next comparison operand, NEVER as
	// proof of durability or permission to dispatch. A compensating
	// write must publish its own durable begin before any host effect.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if visible, readErr := e.store.Load(readCtx); readErr == nil && localHostJournalMatches(visible, next) {
		*op = next
	}
	return &sharedRestoreFailure{cause: err}
}

func (e *Engine) withLocalEffects(ctx context.Context, op *state.LocalHostOperation) context.Context {
	return state.WithLocalEffectTracking(ctx, func(effectCtx context.Context, stage string) (func(bool) error, error) {
		if op.EffectSequence == ^uint64(0) {
			return nil, fmt.Errorf("local effect sequence overflow")
		}
		next := *op
		next.EffectSequence++
		next.EffectStage = stage
		next.RetainedOnly = next.RetainedOnly && state.LocalEffectPreservesGeneration(stage)
		next.EffectUncertain = next.EffectUncertain || next.EffectActive
		next.EffectActive = true
		if state.LocalEffectIsPersistence(stage) {
			if next.PersistenceBefore == "" {
				next.PersistenceBefore = "unknown"
				if observer, ok := e.restorePersistence.(interface {
					ObserveRestorePersistence(context.Context) (string, error)
				}); ok {
					if digest, err := observer.ObserveRestorePersistence(effectCtx); err == nil && digest != "" {
						next.PersistenceBefore = digest
					}
				}
			}
			next.PersistenceUncertain = true
		}
		if err := e.publishLocalEffect(effectCtx, op, next); err != nil {
			return nil, err
		}
		return func(settled bool) error {
			if !reflect.DeepEqual(*op, next) {
				return fmt.Errorf("local effect completion no longer matches dispatch")
			}
			complete := next
			complete.EffectActive = false
			complete.EffectUncertain = complete.EffectUncertain || !settled
			if state.LocalEffectIsPersistence(next.EffectStage) {
				complete.PersistenceUncertain = !settled
			}
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(effectCtx), 30*time.Second)
			defer cancel()
			return e.publishLocalEffect(cleanup, op, complete)
		}, nil
	})
}

// Coarse settlement for existing synchronous, independently verified
// persistence and Spoof lifecycle calls. Do not nest native checkpoints
// within a coarse transaction: all of its dispatches belong to this receipt.
func runLocalEffectAction(ctx context.Context, stage string, action func(context.Context) error) error {
	finish, err := state.BeginLocalEffect(ctx, stage)
	if err != nil {
		return err
	}
	err = action(state.WithLocalEffectTracking(ctx, nil))
	return state.CompleteLocalEffect(finish, err, err == nil)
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
	// The batch may proceed after a qualified Link-local failure only when
	// prior desired State and its reservation are durably confirmed. Do
	// not add a second journal or treat visibility as publication proof.
	restoring := isRestoreAttempt(ctx)
	sharedFailure := func(cause error) error {
		if !restoring {
			return original
		}
		return &sharedRestoreFailure{cause: errors.Join(original, cause)}
	}
	fresh, err := e.store.Load(cleanup)
	if err != nil {
		return sharedFailure(err)
	}
	if !localHostJournalMatches(fresh, op) {
		// A failed issuing publication may still leave the prepared record.
		// This invocation never dispatched Apply in that case.
		if ev.HostMutation != "not_attempted" || op.Phase != state.LocalHostIssuing {
			return sharedFailure(fmt.Errorf("local host journal changed during failure settlement"))
		}
		op.Phase = state.LocalHostPrepared
		if !localHostJournalMatches(fresh, op) {
			return sharedFailure(fmt.Errorf("local host preparation is not verified"))
		}
	}
	old, present := fresh.Find(op.Intent.ID)
	if !op.MatchesPrior(old, present) {
		guided := localRecoveryGuidance(original, LocalHostRecoveryRequired(fresh, op.Intent.ID, op.Operation))
		if restoring {
			return &sharedRestoreFailure{cause: guided}
		}
		return guided
	}
	// The production adapters which participate in the existing
	// local-effect protocol reserve their exact interfaces, kernel IDs,
	// private addresses, receive mappings, rules and helper identities.
	// Persistence and desired-state publication are shared boundaries.
	// Never infer scope merely from the rollback error code.
	var shared *sharedRestoreFailure
	var publication *state.PublicationError
	qualified := restoring && present && op.Operation == string(backend.OperationEnsure) &&
		op.Intent == old.Desired && op.Phase == state.LocalHostIssuing &&
		op.EffectProtocol != "" && !op.EffectActive && op.PersistenceBefore == "" &&
		ev.DesiredState == "no_commit_attempted" &&
		!errors.As(original, &shared) && !errors.As(original, &publication) &&
		(stlerr.CodeOf(original) == stlerr.CodeApply || stlerr.CodeOf(original) == stlerr.CodeRollback || stlerr.CodeOf(original) == stlerr.CodeVerify)
	switch ev.Stage {
	case "apply", "mtu_apply", "mtu_verify", "verify", "tx_queue_apply", "spoof_queue_owner":
	default:
		qualified = false
	}
	isolate := func(err error) error {
		if qualified {
			return &isolatedRestoreFailure{cause: err}
		}
		return err
	}
	noEffect := ev.HostMutation == "not_attempted" && ev.DesiredState == "no_commit_attempted"
	compensated := ev.Rollback == "completed_unverified" && stlerr.CodeOf(original) != stlerr.CodeRollback && !errors.Is(original, backend.ErrIndeterminateHostEffect) &&
		(ev.DesiredState == "no_commit_attempted" || ev.DesiredState == "prior_verified")
	if op.PersistenceUncertain {
		guided := localRecoveryGuidance(original, LocalHostRecoveryRequired(fresh, op.Intent.ID, op.Operation))
		if restoring {
			return &sharedRestoreFailure{cause: guided}
		}
		return guided
	}
	if noEffect || compensated {
		safe := noEffect
		if compensated {
			now, readErr := observer.ObserveLocalRecovery(cleanup, link)
			safe = readErr == nil && ((baseline.Vacant && now.Vacant) || (!baseline.Vacant && now.Digest == baseline.Digest))
		}
		if safe {
			if err := e.clearLocalHostOperation(cleanup, op); err == nil {
				return isolate(original)
			} else if restoring {
				return sharedFailure(err)
			}
		}
	}
	guided := localRecoveryGuidance(original, LocalHostRecoveryRequired(fresh, op.Intent.ID, op.Operation))
	if !qualified {
		return guided
	}
	// Re-publish the exact still-reserved operation through the ordinary
	// validated atomic Store writer while the Link and resource locks are
	// held. This also proves shared state is writable/durable, rather than
	// trusting a potentially visible but unconfirmed rename. Do not clear
	// uncertain effects or authorize retry of the failed Link.
	if err := e.store.Update(cleanup, func(s *state.Snapshot) error {
		prior, exists := s.Find(op.Intent.ID)
		if !localHostJournalMatches(*s, op) || !op.MatchesPrior(prior, exists) {
			return fmt.Errorf("local failure reservation or committed owner changed")
		}
		return nil
	}); err != nil {
		return sharedFailure(err)
	}
	return isolate(guided)
}

// Reconcile after positive dispatch settlement in the same trusted host
// kernel or whole-host kernel extinction, with fresh backend-specific
// vacancy or an independently verified retained committed original.
// No host deletion, credential retirement,
// desired-state adoption or replay of the interrupted request occurs here.
// The existing ordinary Restore/Ensure may subsequently apply prior or
// explicitly selected intent using its usual fresh admission.
func (e *Engine) reconcileLocalHostLocked(ctx context.Context, s state.Snapshot, id domain.LinkID) (recovered state.Snapshot, resultErr error) {
	op, found := s.FindLocalHostOperation(id)
	if !found {
		return s, nil
	}
	blocked := func() (state.Snapshot, error) { return s, LocalHostRecoveryRequired(s, id, "local_reconcile") }
	var boot string
	sameSettled := false
	if op.Phase != state.LocalHostPrepared {
		if op.HostBootID == "" || e.localHostBootID == nil {
			return blocked()
		}
		current, err := e.localHostBootID()
		if err != nil || !hostidentity.ValidBootID(current) {
			return blocked()
		}
		sameSettled = current == op.HostBootID && op.EffectsSettled()
		if current == op.HostBootID && !sameSettled {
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
	defer func() {
		if unlockErr := release(); unlockErr != nil && isRestoreAttempt(ctx) {
			resultErr = &sharedRestoreFailure{cause: errors.Join(resultErr, unlockErr)}
		}
	}()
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
	// No recorded call crossed its dispatch boundary. This is independent
	// of the previous Link being present or absent.
	if op.Phase == state.LocalHostPrepared || (sameSettled && op.EffectSequence == 0) {
		if sameSettled {
			current, err := e.localHostBootID()
			if err != nil || current != boot || ctx.Err() != nil {
				return blocked()
			}
		}
		if err := e.clearLocalHostOperation(ctx, op); err != nil {
			return fresh, err
		}
		return e.store.Load(ctx)
	}
	if op.PersistenceUncertain {
		release, lockErr := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
		if lockErr != nil {
			if isRestoreAttempt(ctx) {
				return fresh, &sharedRestoreFailure{cause: lockErr}
			}
			return blocked()
		}
		defer func() {
			if unlockErr := release(); unlockErr != nil && isRestoreAttempt(ctx) {
				resultErr = &sharedRestoreFailure{cause: errors.Join(resultErr, unlockErr)}
			}
		}()
		observer, ok := e.restorePersistence.(interface {
			ObserveRestorePersistence(context.Context) (string, error)
		})
		if !ok || op.PersistenceBefore == "" || op.PersistenceBefore == "unknown" {
			return blocked()
		}
		digest, err := observer.ObserveRestorePersistence(ctx)
		if err != nil || digest != op.PersistenceBefore {
			return s, errors.Join(LocalHostRecoveryRequired(s, id, "local_reconcile"), err)
		}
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
	if sameSettled && present && prior.Paused && op.RetainedOnly {
		// Ordinary Restore deliberately skips intentionally paused Links.
		// An interrupted Resume may have brought the original UP. Do not
		// clear its reservation until the committed Pause has been
		// re-established, including any interrupted managed tuning edit.
		if admission, ok := retainedLocalAdmission(ctx, impl, op, prior); ok {
			if err := e.restoreRetainedPaused(ctx, impl, &op, prior, admission); err != nil {
				return fresh, localRecoveryGuidance(contextualize(err, stlerr.CodeRollback, "local_reconcile", prior.Desired,
					"cannot restore original paused intent"), LocalHostRecoveryRequired(fresh, id, "local_reconcile"))
			}
			current, readErr := e.localHostBootID()
			if readErr != nil || current != boot || ctx.Err() != nil || !op.EffectsSettled() || !op.RetainedOnly {
				return blocked()
			}
			if err := e.clearLocalHostOperation(ctx, op); err != nil {
				return fresh, err
			}
			return e.store.Load(ctx)
		}
	}
	check := func() bool {
		// The old active intent is still authoritative. Its ordinary
		// Ensure can reconcile activation and managed tuning on the
		// retained original. Never use this to adopt an uncommitted
		// generation, resurrect paused traffic or infer unmanaged values.
		if sameSettled && present && op.RetainedOnly && retainedLocalOriginal(ctx, impl, op, prior) {
			current, err := e.localHostBootID()
			return err == nil && current == boot && ctx.Err() == nil
		}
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
		return fresh, stlerr.Wrap(stlerr.CodeState, "local_reconcile", string(id), string(op.Intent.Backend), "verified original recovery but journal publication unconfirmed", err)
	}
	return e.store.Load(ctx)
}

// A retained-only receipt rules out all STL creation/deletion dispatches.
// Fresh native observation and canonical plan validation must also prove
// the original index, exact committed configuration and resource set.
// Paused intent uses the backend's existing non-destructive Pause plan.
type retainedLocalPlan struct {
	request  backend.Request
	observed backend.Observation
	plan     backend.Plan
}

func retainedLocalAdmission(ctx context.Context, impl backend.Backend, op state.LocalHostOperation, prior state.LinkRecord) (retainedLocalPlan, bool) {
	var out retainedLocalPlan
	if op.PriorIfIndex <= 0 || !prior.Desired.Backend.SupportsNativeRemoveMTURestore() {
		return out, false
	}
	old := prior.Desired
	desired := op.Intent
	if old != desired && !(old.TXQueue.Managed && old.SameExceptTXQueue(desired)) &&
		!((old.MTU.Mode == domain.MTUAuto || old.MTU.Mode == domain.MTUManual) && old.AllowsLocalMTUEditTo(desired)) {
		return out, false
	}
	a, ok := impl.(backend.LocalActivationObserver)
	if !ok {
		return out, false
	}
	current, err := a.ObserveLocalActivation(ctx, old, prior.OwnedResources)
	if err != nil || current.IfIndex != op.PriorIfIndex || (current.State != "up" && current.State != "down") {
		return out, false
	}
	req := backend.Request{Operation: backend.OperationEnsure, Prior: &old, Link: old, OwnedResources: prior.OwnedResources}
	if prior.Paused {
		req.Operation = backend.OperationPause
	}
	observed, err := impl.Inspect(ctx, old)
	if err != nil {
		return out, false
	}
	witness, ok := observed.(interface{ NativeRemoveOwnedIndex(domain.Link) int })
	if !ok || witness.NativeRemoveOwnedIndex(old) != current.IfIndex {
		return out, false
	}
	plan, err := impl.Plan(ctx, req, observed)
	if err != nil || plan == nil {
		return out, false
	}
	claims, err := validatedClaims(plan.Resources())
	if err != nil || !slices.Equal(claims, prior.OwnedResources) || impl.Validate(ctx, req, observed, plan) != nil {
		return out, false
	}
	final, err := a.ObserveLocalActivation(ctx, old, prior.OwnedResources)
	if err != nil || final != current {
		return out, false
	}
	return retainedLocalPlan{request: req, observed: observed, plan: plan}, true
}

// Active intent remains durable and the ordinary Restore/Ensure can apply
// it after the reservation is released. Do not silently skip paused repair.
func retainedLocalOriginal(ctx context.Context, impl backend.Backend, op state.LocalHostOperation, prior state.LinkRecord) bool {
	if prior.Paused {
		return false
	}
	_, ok := retainedLocalAdmission(ctx, impl, op, prior)
	return ok
}

// Keep the exact old reservation throughout this narrowly scoped recovery.
// Reuse the canonical backend Pause and indexed tuning writers; a failed
// recovery never attempts to roll forward abandoned Resume or undo a
// successful restoration of the prior paused intent.
func (e *Engine) restoreRetainedPaused(ctx context.Context, impl backend.Backend, op *state.LocalHostOperation, prior state.LinkRecord, admission retainedLocalPlan) error {
	if !prior.Paused || !op.EffectsSettled() || !op.RetainedOnly {
		return fmt.Errorf("original paused generation is not verified")
	}
	ctx = e.withLocalEffects(ctx, op)
	req := admission.request
	if !admission.plan.Empty() {
		if _, err := impl.Apply(ctx, req, admission.observed, admission.plan); err != nil {
			return err
		}
	}
	a := impl.(backend.LocalActivationObserver)
	expected := backend.LocalActivation{State: "down", IfIndex: op.PriorIfIndex}
	observe := func(c context.Context) (backend.LocalActivation, error) {
		return a.ObserveLocalActivation(c, prior.Desired, prior.OwnedResources)
	}
	verify := func() error {
		if !op.EffectsSettled() || !op.RetainedOnly {
			return fmt.Errorf("paused recovery lost original dispatch settlement: %w", backend.ErrIndeterminateHostEffect)
		}
		raw, err := impl.Verify(ctx, req)
		if err != nil {
			return err
		}
		witness, ok := raw.(interface{ NativeRemoveOwnedIndex(domain.Link) int })
		got, err := observe(ctx)
		if err != nil || !ok || witness.NativeRemoveOwnedIndex(prior.Desired) != expected.IfIndex || got != expected {
			return errors.Join(fmt.Errorf("original paused generation changed: %w", backend.ErrIndeterminateHostEffect), err)
		}
		return nil
	}
	if err := verify(); err != nil {
		return err
	}
	if prior.Desired.MTU != op.Intent.MTU {
		if e.mtuManager == nil {
			return fmt.Errorf("managed MTU recovery unavailable")
		}
		tune := req
		tune.EditMTU = true
		if _, _, err := e.mtuManager.Apply(ctx, tune, true, prior.OwnedResources, expected.IfIndex); err != nil {
			return err
		}
	}
	if prior.Desired.TXQueue != op.Intent.TXQueue {
		if _, _, err := e.queueIO.Apply(ctx, prior.Desired.TXQueue, expected, observe); err != nil {
			return err
		}
	}
	return verify()
}

// Restore discovers uncommitted reservations too, not just the saved Links.
// It never treats unresolved same-kernel dispatch as proven vacancy.
func (e *Engine) restoreLocalHostOperations(ctx context.Context, s state.Snapshot, perLink time.Duration) []error {
	var failures []error
	// Resolve shared persistence receipts before ordinary independent journal
	// recovery. Preserve the existing order within each group.
	operations := slices.Clone(s.LocalHostOperations)
	slices.SortStableFunc(operations, func(a, b state.LocalHostOperation) int {
		if a.PersistenceUncertain == b.PersistenceUncertain {
			return 0
		}
		if a.PersistenceUncertain {
			return -1
		}
		return 1
	})
	for _, op := range operations {
		id := op.Intent.ID
		c, cancel := restoreStepContext(ctx, perLink)
		release, err := e.locks.Acquire(c, []domain.ResourceClaim{linkLock(id)})
		if err == nil {
			fresh, loadErr := e.store.Load(c)
			if loadErr == nil {
				reconciled, recoveryErr := e.reconcileLocalHostLocked(c, fresh, id)
				err = recoveryErr
				// Even an ordinary admission conflict can leave the shared
				// persistence receipt unresolved. Stop here, before another
				// journal can dispatch recovery effects or publish clearance.
				if original, found := fresh.FindLocalHostOperation(id); found && original.PersistenceUncertain {
					remaining, retained := reconciled.FindLocalHostOperation(id)
					if recoveryErr != nil || (retained && remaining.PersistenceUncertain) {
						err = stlerr.Wrap(stlerr.CodeState, "local_reconcile", string(id), string(op.Intent.Backend),
							"shared restore-unit persistence remains unverified",
							errors.Join(recoveryErr, LocalHostRecoveryRequired(fresh, id, "local_reconcile")))
					}
				}
			} else {
				err = &sharedRestoreFailure{cause: loadErr}
			}
			unlockErr := release()
			if unlockErr != nil {
				err = &sharedRestoreFailure{cause: errors.Join(err, unlockErr)}
			}
		} else {
			err = &sharedRestoreFailure{cause: err}
		}
		cancel()
		if err != nil {
			failure := contextualize(err, stlerr.CodeState, "local_reconcile", op.Intent, "cannot reconcile original host transaction")
			failures = append(failures, failure)
			if sharedRestoreError(failure) {
				break
			}
		}
	}
	return failures
}
