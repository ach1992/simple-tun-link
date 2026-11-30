package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func QUICActivationRecoveryRequired(s state.Snapshot, id domain.LinkID, operation string) *stlerr.Error {
	op, found := s.FindQUICCrashOperation(id)
	if !found || op.Managed == nil || !op.Managed.RetainedActivation {
		return nil
	}
	out := stlerr.New(stlerr.CodeConflict, operation, string(id), string(domain.BackendWireGuardQUIC), "unfinished retained QUIC lifecycle requires explicit original recovery")
	out.ReasonCode = "quic_activation_recovery_required"
	out.NextStep = "Run stl link reconcile-quic-original " + string(id) + " --confirm " + string(id) + " --json to recover the exact retained original to saved intent. Preserve the guard, journal and material. If the original cannot be proven, use existing cold-boot reconciliation only after verified kernel extinction and current vacancy."
	return out
}

func quicActivationPrepareGuidance(id domain.LinkID, definite bool) *stlerr.Error {
	out := stlerr.New(stlerr.CodeState, "quic_prepare", string(id), string(domain.BackendWireGuardQUIC), "QUIC activation journal publication unconfirmed; no backend Apply attempted")
	out.ReasonCode = "quic_activation_journal_publication_unverified"
	out.NextStep = "Inspect protected State and its exact journal before retrying. Do not overwrite or remove an uncertain reservation."
	if definite {
		out.ReasonCode = "quic_activation_journal_not_published"
		out.NextStep = "Prior owner and journal absence verified. Correct persistence and retry the selected operation after normal ownership checks."
	}
	return out
}

// The caller holds the existing maintenance, Link and resource locks.
func (e *Engine) reconcileQUICRetained(ctx context.Context, op state.QUICCrashOperation, prior state.LinkRecord) (result Result, err error) {
	id := op.Managed.Intent.ID
	result.LinkID = id
	evidence := stlerr.OperationEvidence{Stage: "recovery_validate", HostMutation: "not_attempted", DesiredState: "prior_preserved", Rollback: "not_required"}
	defer func() {
		if err != nil {
			err = stlerr.WithEvidence(err, evidence)
		}
	}()
	if !op.Managed.RetainedActivation || !op.Managed.HadCommittedLink {
		return result, fmt.Errorf("not a retained QUIC activation journal")
	}
	boot, err := e.kernelBootID()
	if err != nil || boot != op.Managed.KernelBootID || boot != prior.QUICGeneration.KernelBootID {
		return result, fmt.Errorf("original QUIC kernel generation changed; use existing cold-boot recovery")
	}
	ctx, err = e.quicInitialContext(ctx, prior.Desired, prior)
	if err != nil {
		return result, err
	}
	ctx, err = backend.WithQUICManagedOperation(ctx, op)
	if err != nil {
		return result, err
	}
	impl, ok := e.backends.Get(domain.BackendWireGuardQUIC)
	if !ok {
		return result, fmt.Errorf("QUIC backend unavailable")
	}
	managed, ok := impl.(backend.ManagedQUICBackend)
	if !ok {
		return result, fmt.Errorf("QUIC recovery scope unavailable")
	}
	ctx, closeScope, err := managed.BeginQUIC(ctx, prior.Desired, &prior.QUICGeneration)
	if err != nil || closeScope == nil {
		return result, errors.Join(err, fmt.Errorf("QUIC retained recovery scope unavailable"))
	}
	defer closeScope()
	observed, err := impl.Inspect(ctx, prior.Desired)
	if err != nil {
		return result, err
	}
	index, ok := observed.(interface{ QUICOriginalIfIndex() int })
	if !ok || index.QUICOriginalIfIndex() != prior.QUICGeneration.WGIfIndex {
		return result, fmt.Errorf("QUIC retained original changed")
	}
	req := backend.Request{Operation: backend.OperationEnsure, Link: prior.Desired, Prior: &prior.Desired, OwnedResources: prior.OwnedResources, ResumePaused: true}
	want := "up"
	if prior.Paused {
		req.Operation, req.ResumePaused, want = backend.OperationPause, false, "down"
	}
	plan, err := impl.Plan(ctx, req, observed)
	if err != nil {
		return result, err
	}
	retained, ok := plan.(interface{ ManagedRetainedActivationIndex() int })
	if !ok || retained.ManagedRetainedActivationIndex() != prior.QUICGeneration.WGIfIndex {
		return result, fmt.Errorf("QUIC recovery is not a retained original transition")
	}
	if err := impl.Validate(ctx, req, observed, plan); err != nil {
		return result, err
	}
	changed := !plan.Empty()
	if changed {
		evidence.Stage, evidence.HostMutation, evidence.Rollback = "recovery_apply", "attempted", "not_attempted"
		if _, err := impl.Apply(ctx, req, observed, plan); err != nil {
			return result, err
		}
	}
	evidence.Stage = "recovery_verify"
	verified, err := impl.Verify(ctx, req)
	if err != nil {
		return result, err
	}
	witness, ok := verified.(interface {
		LocalActivation() backend.LocalActivation
	})
	if !ok {
		return result, fmt.Errorf("QUIC local recovery witness unavailable")
	}
	activation := witness.LocalActivation()
	if activation.State != want || activation.IfIndex != prior.QUICGeneration.WGIfIndex {
		return result, fmt.Errorf("QUIC original activation unverified")
	}
	attest := managed.AttestQUIC
	if prior.Paused {
		attest = managed.AttestQUICPaused
	}
	generation, err := attest(ctx, prior.Desired)
	if err != nil || !generation.SameRetainedProvider(prior.QUICGeneration) {
		return result, errors.Join(err, fmt.Errorf("QUIC recovered provider or material changed"))
	}
	publication, err := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
	if err != nil {
		return result, err
	}
	defer publication()
	// Re-attest under the publication lock, not an earlier observation.
	confirmed, err := attest(ctx, prior.Desired)
	currentBoot, bootErr := e.kernelBootID()
	if err != nil || bootErr != nil || currentBoot != boot || confirmed != generation {
		return result, fmt.Errorf("QUIC original generation changed before recovery publication")
	}
	evidence.Stage, evidence.DesiredState = "recovery_commit", "commit_attempted"
	err = e.store.Update(ctx, func(s *state.Snapshot) error {
		current, found := s.FindQUICCrashOperation(id)
		owner, present := s.Find(id)
		if !found || !sameQUICOperation(current, op) || !present || !sameQUICRecord(owner, prior) {
			return fmt.Errorf("QUIC retained recovery owner or journal changed")
		}
		owner.QUICGeneration = generation
		s.Upsert(owner)
		return consumeManagedQUIC(s, op)
	})
	if err != nil {
		if changed {
			evidence.HostMutation = "retained"
		}
		return result, stlerr.Wrap(stlerr.CodeState, "quic_reconcile", string(id), "wireguard-quic", "QUIC original recovery publication unconfirmed; reload State and journal", err)
	}
	result.Changed, result.LocalActivation = changed || generation != prior.QUICGeneration, &activation
	return result, nil
}
