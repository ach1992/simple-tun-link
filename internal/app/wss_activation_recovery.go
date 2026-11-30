package app

import (
	"context"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// WSSRecoveryRequired derives guidance only from the durable original
// transaction. It is also used by read-only status and replacement planning.
func WSSRecoveryRequired(s state.Snapshot, id domain.LinkID, operation string) *stlerr.Error {
	op, found := s.FindWSSCrashOperation(id)
	if !found {
		return nil
	}
	out := stlerr.New(stlerr.CodeConflict, operation, string(id), string(domain.BackendWireGuardWSS), "unfinished WSS original journal requires explicit recovery")
	out.ReasonCode = "wss_crash_quarantined"
	out.NextStep = "Preserve the original journal, guard and credentials. Inspect stl link plan-wss-replacement " + string(id) + " --json for exact recovery."
	if op.ActivationIfIndex > 0 {
		out.ReasonCode = "wss_activation_recovery_required"
		out.NextStep = "Inspect the original retained interface and saved intent; run stl link reconcile-wss-original " + string(id) + " --confirm " + string(id) + " --json. This reconciles the exact original to saved intent (quiescent if superseded), not to uncommitted activation. Do not delete the interface, guard or credentials. If original identity is uncertain, preserve the journal for existing cold-boot or independent replacement recovery."
	}
	return out
}

// Used only after a failed pre-effect publication and detached readback.
func wssActivationPrepareGuidance(id domain.LinkID, definite bool) *stlerr.Error {
	out := stlerr.New(stlerr.CodeState, "wss_prepare", string(id), string(domain.BackendWireGuardWSS), "WSS activation journal publication unconfirmed; no backend Apply attempted")
	out.ReasonCode = "wss_activation_journal_publication_unverified"
	out.NextStep = "No backend Apply was attempted. Inspect protected State and the exact WSS journal before retrying. If the attempted journal is visible, use its original-object recovery; do not delete or overwrite an unverified reservation."
	if definite {
		out.ReasonCode = "wss_activation_journal_not_published"
		out.NextStep = "The prior saved Link is unchanged and the attempted journal was not published. Correct the State persistence error and retry the selected operation after normal ownership checks; no backend Apply was attempted."
	}
	return out
}

// Called under the canonical maintenance and Link locks of the existing
// WSS original-object recovery. Recover to the prior committed intent,
// not to an uncommitted request or to an inferred new host generation.
// No creation, deletion, guard removal, or credential retirement is admitted.
func (e *Engine) reconcileWSSLocalActivation(ctx context.Context, snapshot state.Snapshot, op state.WSSCrashOperation) error {
	prior, ok := snapshot.Find(op.Intent.ID)
	if !ok || prior.Desired != op.Intent || prior.Paused != op.PriorPaused ||
		prior.WSSOrigin != op.OriginalHostNonce ||
		op.ActivationIfIndex <= 0 {
		return fmt.Errorf("original WSS activation owner mismatch")
	}
	claims, err := resourceLockClaims(prior.OwnedResources, op.Resources)
	if err != nil {
		return err
	}
	unlock, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return err
	}
	defer unlock()
	matches := func(s state.Snapshot) bool {
		entry, found := s.FindWSSCrashOperation(op.Intent.ID)
		return found && sameWSSCrashOperation(entry, op) && stateMatchesPrior(s, op.Intent.ID, prior)
	}
	fresh, err := e.store.Load(ctx)
	if err != nil || !matches(fresh) {
		return fmt.Errorf("original WSS activation journal or owner changed")
	}
	ctx, err = backend.WithWSSOrigin(ctx, prior.WSSOrigin)
	if err != nil {
		return err
	}
	verifyOwner := func() error {
		if prior.WSSKernelBootSource == hostidentity.VerifiedHostBootSourceV1 {
			if e.kernelBootID == nil {
				return fmt.Errorf("original kernel identity unavailable")
			}
			boot, err := e.kernelBootID()
			if err != nil || boot != prior.WSSKernelBootID {
				return fmt.Errorf("original WSS kernel generation changed; use existing cold-boot recovery")
			}
		}
		if e.wssRetirement == nil {
			return fmt.Errorf("WSS original credential attestation unavailable")
		}
		files, err := e.wssRetirement.CaptureIdentity(ctx, prior.Desired)
		if err != nil || files != prior.WSSFiles {
			return fmt.Errorf("original WSS protected identity changed")
		}
		return ctx.Err()
	}
	if err := verifyOwner(); err != nil {
		return err
	}
	impl, ok := e.backends.Get(domain.BackendWireGuardWSS)
	if !ok {
		return fmt.Errorf("WSS backend unavailable")
	}
	observed, err := impl.Inspect(ctx, prior.Desired)
	if err != nil {
		return err
	}
	index, ok := observed.(interface{ WSSOriginalIfIndex() int })
	if !ok || index.WSSOriginalIfIndex() != op.ActivationIfIndex {
		return fmt.Errorf("original WSS interface generation changed; journal retained")
	}
	req := backend.Request{Operation: backend.OperationEnsure, Link: prior.Desired, Prior: &prior.Desired, OwnedResources: prior.OwnedResources, ResumePaused: true}
	if prior.Paused || prior.WSSSupersededBy != "" {
		req.Operation = backend.OperationPause
		req.ResumePaused = false
	}
	plan, err := impl.Plan(ctx, req, observed)
	if err != nil {
		return err
	}
	retained, ok := plan.(interface{ ManagedRetainedActivationIndex() int })
	if !ok || retained.ManagedRetainedActivationIndex() != op.ActivationIfIndex {
		return fmt.Errorf("WSS recovery is not a retained original transition")
	}
	if err := impl.Validate(ctx, req, observed, plan); err != nil {
		return err
	}
	if !plan.Empty() {
		// If another effect is uncertain, keep the same journal. The next
		// explicit recovery starts with fresh observed state, never blind replay.
		if _, err := impl.Apply(ctx, req, observed, plan); err != nil {
			return err
		}
	}
	verified, err := impl.Verify(ctx, req)
	if err != nil {
		return err
	}
	witness, ok := verified.(interface {
		LocalActivation() backend.LocalActivation
	})
	if !ok {
		return fmt.Errorf("WSS recovery activation witness unavailable")
	}
	got := witness.LocalActivation()
	want := "up"
	if prior.Paused || prior.WSSSupersededBy != "" {
		want = "down"
	}
	if got.IfIndex != op.ActivationIfIndex || got.State != want {
		return fmt.Errorf("original WSS local recovery effect unverified")
	}
	if err := verifyOwner(); err != nil {
		return err
	}
	// The prior Link remains committed; this operation consumes only the
	// matching journal. An uncertain publication must not undo the host.
	return e.store.Update(ctx, func(s *state.Snapshot) error {
		if !matches(*s) || !s.DeleteWSSCrashOperation(op.Intent.ID) {
			return fmt.Errorf("original WSS activation owner changed before journal consumption")
		}
		return nil
	})
}
