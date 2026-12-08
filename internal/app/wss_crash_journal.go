package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// prepareWSSCrash journals the complete public WSS transaction BEFORE the
// first host effect. Called under canonical maintenance -> Link -> resource
// locks after final Inspect/Validate, it acquires the shared restore-unit
// lock across durable State publication before any backend Apply.
// A prepared record is a fail-closed reservation, NOT host ownership proof.
func (e *Engine) prepareWSSCrash(ctx context.Context, request backend.Request,
	prior state.LinkRecord, claims []domain.ResourceClaim, consumeColdBootRestore bool, activationIndex int) (prepared state.WSSCrashOperation, resultErr error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return state.WSSCrashOperation{}, stlerr.New(stlerr.CodeState, "wss_prepare", string(request.Link.ID),
			string(request.Link.Backend), "cannot allocate WSS crash transaction nonce")
	}
	op := state.WSSCrashOperation{
		Intent: request.Link, Operation: string(request.Operation),
		Nonce: hex.EncodeToString(nonce[:]), Resources: append([]domain.ResourceClaim(nil), claims...),
		HadCommittedLink: prior.Desired.ID == request.Link.ID,
	}
	if op.HadCommittedLink {
		op.OriginalHostNonce = prior.WSSOrigin
	}
	if activationIndex > 0 {
		op.ActivationIfIndex, op.PriorPaused = activationIndex, prior.Paused
	}
	// The restore unit is shared across independent Links. Serialize this
	// first journal publication with final-Link Remove and empty RestoreAll
	// cleanup. Take this lock AFTER Link/resource locks and release it before
	// backend Apply, preserving existing multi-Link and rollback behavior.
	releaseRestore, lockErr := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
	if lockErr != nil {
		return state.WSSCrashOperation{}, stlerr.New(stlerr.CodeState, "wss_prepare",
			string(request.Link.ID), string(request.Link.Backend),
			"cannot serialize WSS journal with restore persistence")
	}
	defer func() {
		if unlockErr := releaseRestore(); unlockErr != nil && isRestoreAttempt(ctx) {
			resultErr = &sharedRestoreFailure{cause: errors.Join(resultErr, unlockErr)}
		}
	}()
	err := e.store.Update(ctx, func(s *state.Snapshot) error {
		if _, exists := s.FindWSSCrashOperation(request.Link.ID); exists {
			return fmt.Errorf("existing WSS crash journal requires reconciliation")
		}
		previous, exists := s.Find(request.Link.ID)
		if exists != op.HadCommittedLink || (exists && (previous.Desired != prior.Desired || previous.Paused != prior.Paused ||
			previous.WSSSupersededBy != prior.WSSSupersededBy || previous.WSSFiles != prior.WSSFiles ||
			previous.WSSOrigin != prior.WSSOrigin ||
			previous.WSSKernelBootID != prior.WSSKernelBootID ||
			previous.WSSKernelBootSource != prior.WSSKernelBootSource ||
			previous.WSSColdBootRestore != prior.WSSColdBootRestore ||
			!slices.Equal(previous.OwnedResources, prior.OwnedResources))) {
			return fmt.Errorf("committed WSS Link changed before pre-effect journal")
		}
		if request.Operation == backend.OperationRemove && (!exists || previous.Desired != request.Link) {
			return fmt.Errorf("WSS Remove missing exact committed Link owner")
		}
		if request.Operation == backend.OperationEnsure {
			if err := rejectResourceConflicts(*s, request.Link.ID, claims); err != nil {
				return err
			}
		}
		if consumeColdBootRestore {
			if !op.HadCommittedLink || previous.WSSColdBootRestore == (state.WSSColdBootRestore{}) ||
				previous.WSSColdBootRestore.Spent {
				return fmt.Errorf("manual WSS restore authorization was not available for reservation")
			}
			// In the SAME durable transaction as the new pre-effect journal,
			// irrevocably spend the proof before ANY new WG generation can
			// exist. A crash or moved-DOWN new WG cannot replay this token.
			for i := range s.Links {
				if s.Links[i].Desired.ID == request.Link.ID {
					s.Links[i].WSSColdBootRestore.Spent = true
					break
				}
			}
		}
		s.WSSCrashOperations = append(s.WSSCrashOperations, op)
		return nil
	})
	if err != nil {
		// Publication may have happened before the fsync error. No host
		// effects are allowed; do not automatically clear an uncertain record.
		// Return the attempted identity solely for exact readback
		// classification. The caller must not Apply on a non-nil error.
		return op, stlerr.Wrap(stlerr.CodeState, "wss_prepare",
			string(request.Link.ID), string(request.Link.Backend),
			"cannot prove durable WSS pre-effect intent; no backend Apply attempted", err)
	}
	return op, nil
}

// ReconcileWSSCrashVacant is a narrowly safe recovery for a new WSS Ensure
// whose host resources are independently proven ABSENT. It never adopts or
// deletes a guard, helper, interface, private key or foreign resource.
// A journal with ANY observed host effect remains quarantined until a
// separately reviewed, identity-attested compensation is available.
func (e *Engine) ReconcileWSSCrashVacant(ctx context.Context, id domain.LinkID) error {
	return e.reconcileWSSCrash(ctx, id, false)
}

// ReconcileWSSCrashRemoved finalizes a previously committed WSS Remove
// ONLY when the exact original Link and all THREE host resources (WG
// interface, nft table and loaded systemd helper) are independently absent.
// It commits deletion + immutable retirement receipt in one State update.
// No command to mutate host networking, systemd or protected files is issued.
func (e *Engine) ReconcileWSSCrashRemoved(ctx context.Context, id domain.LinkID) error {
	return e.reconcileWSSCrash(ctx, id, true)
}

// ReconcileWSSCrashRepairVacant preserves an exact previously committed
// Link/credentials/claims while clearing ONLY an interrupted Ensure journal
// after independent proof that ALL original host resources are absent.
// A legacy committed original lacking trusted birth provenance must instead
// retain its journal for independently armed whole-kernel recovery.
func (e *Engine) ReconcileWSSCrashRepairVacant(ctx context.Context, id domain.LinkID) error {
	return e.reconcileWSSCrashMode(ctx, id, "repair-vacant", nil)
}

// ReconcileWSSCrashOriginal performs explicitly confirmed, bounded
// original-object compensation on an unresolved journal. It never silently
// uses resource names as authority, nor replays the original Ensure/Remove.
// Unsafe/foreign/unknown objects keep the exact journal quarantined.
func (e *Engine) ReconcileWSSCrashOriginal(ctx context.Context, id domain.LinkID) (retainedActivation bool, err error) {
	err = e.reconcileWSSCrashMode(ctx, id, "original", &retainedActivation)
	return
}

// ArmWSSColdBootRecovery stores a durable, NONDESTRUCTIVE kernel boot
// checkpoint for the EXACT journal and committed WSS generation. This is an
// operator-confirmed maintenance gate, not an instruction to reboot or
// a certificate that a resource has disappeared. A later true kernel reboot
// can prove old WG instances extinct in ALL network namespaces, including
// migrated-DOWN interfaces invisible to local wg/ss readback.
func (e *Engine) ArmWSSColdBootRecovery(ctx context.Context, id domain.LinkID) error {
	if err := id.Validate(); err != nil {
		return stlerr.New(stlerr.CodeInvalid, "wss_cold_boot_arm", string(id), "wireguard-wss", "invalid WSS Link ID")
	}
	maintenance, err := e.acquireMaintenance(ctx)
	if err != nil {
		return err
	}
	defer maintenance()
	unlock, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(id)})
	if err != nil {
		return err
	}
	defer unlock()
	s, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	op, ok := s.FindWSSCrashOperation(id)
	if !ok {
		return stlerr.New(stlerr.CodeConflict, "wss_cold_boot_arm", string(id), "wireguard-wss",
			"no original WSS pre-effect crash journal exists")
	}
	claims, err := resourceLockClaims(op.Resources)
	if err != nil {
		return err
	}
	release, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return err
	}
	defer release()
	s, err = e.store.Load(ctx)
	if err != nil {
		return err
	}
	latest, ok := s.FindWSSCrashOperation(id)
	if !ok || !sameWSSCrashOperation(latest, op) {
		return fmt.Errorf("WSS journal changed during cold-boot recovery admission")
	}
	record, exists := s.Find(id)
	if exists != op.HadCommittedLink || (exists &&
		(record.Desired != op.Intent || record.WSSOrigin != op.OriginalHostNonce)) {
		return fmt.Errorf("original committed WSS owner mismatch before cold-boot recovery admission")
	}
	if exists {
		if err := record.WSSFiles.VerifyLink(op.Intent); err != nil {
			return err
		}
		if e.wssRetirement == nil {
			return fmt.Errorf("protected original WSS credential attestation unavailable")
		}
		identity, verifyErr := e.wssRetirement.CaptureIdentity(ctx, op.Intent)
		if verifyErr != nil || identity != record.WSSFiles {
			return fmt.Errorf("original WSS issuance identity changed before cold-boot recovery admission")
		}
		for _, claim := range op.Resources {
			if !slices.Contains(record.OwnedResources, claim) {
				return fmt.Errorf("WSS cold-boot recovery cannot arm unowned original claims")
			}
		}
	}
	if e.kernelBootID == nil {
		return fmt.Errorf("trusted Linux kernel boot generation reader unavailable")
	}
	boot, err := e.kernelBootID()
	if err != nil || !hostidentity.ValidBootID(boot) {
		return fmt.Errorf("cannot arm WSS cold-boot recovery without trusted kernel boot identity")
	}
	if op.ColdBootArmedFrom != "" {
		// Legacy UUID-only checkpoints were created before trusted procfs
		// admission. Never turn one into a v1 witness, even on the SAME boot.
		if op.ColdBootSource != hostidentity.VerifiedHostBootSourceV1 {
			return fmt.Errorf("legacy WSS cold-boot checkpoint lacks trusted source provenance; journal retained")
		}
		if op.ColdBootArmedFrom != boot {
			return fmt.Errorf("WSS cold-boot recovery armed in a previous boot; cannot overwrite recovery checkpoint")
		}
		return nil // repeat within the same boot is nonmutating, never re-arms.
	}
	return e.store.Update(ctx, func(snapshot *state.Snapshot) error {
		entry, ok := snapshot.FindWSSCrashOperation(id)
		if !ok || !sameWSSCrashOperation(entry, op) {
			return fmt.Errorf("WSS crash journal changed before durable recovery arm")
		}
		currentRecord, currentExists := snapshot.Find(id)
		if currentExists != exists || (exists && (currentRecord.Desired != record.Desired ||
			currentRecord.WSSOrigin != record.WSSOrigin ||
			currentRecord.WSSFiles != record.WSSFiles ||
			currentRecord.WSSKernelBootID != record.WSSKernelBootID ||
			currentRecord.WSSKernelBootSource != record.WSSKernelBootSource ||
			currentRecord.WSSColdBootRestore != record.WSSColdBootRestore ||
			!slices.Equal(currentRecord.OwnedResources, record.OwnedResources))) {
			return fmt.Errorf("WSS committed owner changed before durable recovery arm")
		}
		for i := range snapshot.WSSCrashOperations {
			if snapshot.WSSCrashOperations[i].Intent.ID == id {
				snapshot.WSSCrashOperations[i].ColdBootArmedFrom = boot
				snapshot.WSSCrashOperations[i].ColdBootSource = hostidentity.VerifiedHostBootSourceV1
				return nil
			}
		}
		return fmt.Errorf("WSS journal disappeared before durable cold-boot arm")
	})
}

// ReconcileWSSCrashColdBoot consumes the durable cold-boot checkpoint ONLY
// in a later kernel boot, after a separate read-only strict host vacancy
// inspection and exact committed credential identity check. It performs NO
// host mutation, credential removal, reboot or foreign-object cleanup.
func (e *Engine) ReconcileWSSCrashColdBoot(ctx context.Context, id domain.LinkID) error {
	return e.reconcileWSSCrashMode(ctx, id, "cold-boot", nil)
}

func (e *Engine) reconcileWSSCrash(ctx context.Context, id domain.LinkID, removed bool) error {
	mode := "initial-vacant"
	if removed {
		mode = "removed"
	}
	return e.reconcileWSSCrashMode(ctx, id, mode, nil)
}
func (e *Engine) reconcileWSSCrashMode(ctx context.Context, id domain.LinkID, mode string, retainedActivation *bool) error {
	removed := mode == "removed"
	repair := mode == "repair-vacant"
	originalRecovery := mode == "original"
	coldBoot := mode == "cold-boot"
	if mode != "removed" && mode != "repair-vacant" && mode != "initial-vacant" && !originalRecovery && !coldBoot {
		return stlerr.New(stlerr.CodeInvalid, "wss_reconcile", string(id), "wireguard-wss", "unsupported WSS recovery operation")
	}
	if err := id.Validate(); err != nil {
		return stlerr.New(stlerr.CodeInvalid, "wss_reconcile", string(id), "wireguard-wss", "invalid Link ID")
	}
	maintenance, err := e.acquireMaintenance(ctx)
	if err != nil {
		return err
	}
	defer maintenance()
	linkRelease, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(id)})
	if err != nil {
		return err
	}
	defer linkRelease()
	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	op, found := snapshot.FindWSSCrashOperation(id)
	if !found {
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
			"no durable WSS crash journal exists")
	}
	if op.ActivationIfIndex > 0 && !coldBoot {
		if !originalRecovery || retainedActivation == nil {
			return fmt.Errorf("retained WSS activation requires reconcile-wss-original, not a deletion/vacancy recovery")
		}
		*retainedActivation = true
		return e.reconcileWSSLocalActivation(ctx, snapshot, op)
	}
	if originalRecovery || coldBoot {
		removed = op.Operation == "remove"
		repair = (op.Operation == "ensure" || op.ActivationIfIndex > 0) && op.HadCommittedLink
	}
	wantOperation := "ensure"
	if removed {
		wantOperation = "remove"
	}
	if (op.Operation != wantOperation && !(coldBoot && op.ActivationIfIndex > 0 && op.Operation == "pause")) ||
		op.HadCommittedLink != (removed || repair) {
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
			"WSS recovery mode does not match exact original transaction")
	}
	record, committed := snapshot.Find(id)
	if committed != (removed || repair) || (committed && record.Desired != op.Intent) {
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
			"committed Link does not match original WSS pre-effect identity")
	}
	if repair && !coldBoot && !originalRecovery && record.WSSKernelBootSource == "" {
		// Without either a trusted birth generation or a completed manual
		// generation transition, consuming the last journal would strand the
		// committed Link permanently. Keep it for Owner-gated cold-boot Arm.
		// Identity-attested original compensation is allowed to complete
		// separately but must NOT consume the sole legacy recovery journal.
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id),
			"wireguard-wss", "legacy committed WSS repair requires trusted manual cold-boot recovery before journal clearance")
	}
	if removed || repair {
		if _, err := backend.WithWSSOrigin(ctx, record.WSSOrigin); err != nil ||
			op.OriginalHostNonce != record.WSSOrigin {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id),
				"wireguard-wss", "original committed WSS host-object provenance does not match its journal")
		}
		if err := record.WSSFiles.VerifyLink(op.Intent); err != nil {
			return err
		}
		if repair && !slices.Equal(record.OwnedResources, op.Resources) {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id),
				"wireguard-wss", "committed WSS Ensure original resource reservations changed")
		}
		// A pending operation must originate from committed owner claims.
		// A planned ResourceClaim is only a reservation until a matching
		// committed source verifies its original ownership.
		for _, claim := range op.Resources {
			if !slices.Contains(record.OwnedResources, claim) {
				return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id),
					"wireguard-wss", "WSS Remove journal includes unowned resource reservations")
			}
		}
	}
	claims, err := resourceLockClaims(op.Resources)
	if err != nil {
		return err
	}
	release, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return err
	}
	defer release()
	fresh, err := e.store.Load(ctx)
	if err != nil {
		return err
	}
	current, ok := fresh.FindWSSCrashOperation(id)
	if !ok || !sameWSSCrashOperation(current, op) {
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
			"journal changed while acquiring resource locks")
	}
	freshRecord, exists := fresh.Find(id)
	if exists != (removed || repair) || (exists && (freshRecord.Desired != op.Intent ||
		freshRecord.WSSFiles != record.WSSFiles || freshRecord.WSSOrigin != record.WSSOrigin ||
		freshRecord.WSSKernelBootID != record.WSSKernelBootID ||
		freshRecord.WSSKernelBootSource != record.WSSKernelBootSource ||
		freshRecord.WSSColdBootRestore != record.WSSColdBootRestore ||
		!slices.Equal(freshRecord.OwnedResources, record.OwnedResources))) {
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
			"committed WSS Link changed during recovery")
	}
	impl, ok := e.backends.Get(domain.BackendWireGuardWSS)
	if !ok {
		return stlerr.New(stlerr.CodeUnsupported, "wss_reconcile", string(id), "wireguard-wss",
			"WSS backend not registered; host absence cannot be proved")
	}
	verifier, ok := impl.(interface {
		CrashHostVacant(context.Context, backend.Observation) (bool, error)
	})
	if !ok {
		return stlerr.New(stlerr.CodeUnsupported, "wss_reconcile", string(id), "wireguard-wss",
			"WSS backend lacks strict host vacancy readback")
	}
	original := op.Nonce
	if removed || repair {
		original = record.WSSOrigin
	}
	inspectionCtx, err := backend.WithWSSOrigin(ctx, original)
	if err != nil {
		return stlerr.New(stlerr.CodeState, "wss_reconcile", string(id),
			"wireguard-wss", "invalid original WSS journal host-object identity")
	}
	var recoveredBoot string
	if coldBoot {
		if op.ColdBootSource != hostidentity.VerifiedHostBootSourceV1 {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
				"cold-boot checkpoint lacks verified host-kernel source provenance; original journal retained")
		}
		if !hostidentity.ValidBootID(op.ColdBootArmedFrom) {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
				"cold-boot recovery not armed in a durable original journal")
		}
		if e.kernelBootID == nil {
			return fmt.Errorf("trusted kernel boot identity reader unavailable")
		}
		recoveredBoot, err = e.kernelBootID()
		if err != nil || !hostidentity.ValidBootID(recoveredBoot) ||
			recoveredBoot == op.ColdBootArmedFrom {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
				"no independently verified kernel reboot after recovery was armed")
		}
		// Only CrashHostVacant may consume this typed proof. It never
		// authorizes deleting a guard or a same-name kernel object.
		inspectionCtx, err = backend.WithWSSColdBootExtinct(inspectionCtx, id)
		if err != nil {
			return err
		}
	}
	observed, err := impl.Inspect(inspectionCtx, op.Intent)
	if err != nil {
		return stlerr.Wrap(stlerr.CodeInspect, "wss_reconcile", string(id),
			"wireguard-wss", "cannot establish safe WSS original host resource identity", err)
	}
	// Even a read-only empty-host clearance for an EXISTING committed Link
	// must bind the original issued private-file contents. State fingerprint
	// metadata alone is not proof the files still match that issuance.
	if removed || repair {
		if e.wssRetirement == nil {
			return stlerr.New(stlerr.CodeState, "wss_reconcile", string(id),
				"wireguard-wss", "original committed WSS credential attestation unavailable")
		}
		issued, verifyErr := e.wssRetirement.CaptureIdentity(inspectionCtx, op.Intent)
		if verifyErr != nil || issued != record.WSSFiles {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id),
				"wireguard-wss", "original committed WSS private issuance identity changed")
		}
	}
	if originalRecovery {
		compensator, ok := impl.(interface {
			CrashCompensateOriginal(context.Context, domain.Link, backend.Observation) (bool, error)
		})
		if !ok {
			return stlerr.New(stlerr.CodeUnsupported, "wss_reconcile", string(id),
				"wireguard-wss", "backend lacks original-object attested compensation")
		}
		// All readbacks and destructive effects occur strictly under
		// canonical locks and after the immutable journal/State checks.
		originalDeleted, compensateErr := compensator.CrashCompensateOriginal(inspectionCtx, op.Intent, observed)
		if compensateErr != nil {
			return stlerr.Wrap(stlerr.CodeConflict, "wss_reconcile", string(id),
				"wireguard-wss", "original WSS host cleanup unverified; retaining journal", compensateErr)
		}
		if !originalDeleted {
			return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
				"original WSS kernel deletion not verified; retain original crash journal")
		}
		inspectionCtx, err = backend.WithWSSWGDeleted(inspectionCtx, op.Intent.ID)
		if err != nil {
			return err
		}
		observed, err = impl.Inspect(inspectionCtx, op.Intent)
		if err != nil {
			return stlerr.Wrap(stlerr.CodeInspect, "wss_reconcile", string(id),
				"wireguard-wss", "post-compensation host inventory incomplete", err)
		}
	}
	vacant, err := verifier.CrashHostVacant(inspectionCtx, observed)
	if err != nil {
		return stlerr.Wrap(stlerr.CodeInspect, "wss_reconcile", string(id),
			"wireguard-wss", "cannot verify complete WSS vacancy", err)
	}
	if !vacant {
		return stlerr.New(stlerr.CodeConflict, "wss_reconcile", string(id), "wireguard-wss",
			"WSS resources remain or identity uncertain; preserve journal and host material")
	}
	if coldBoot {
		currentBoot, bootErr := e.kernelBootID()
		if bootErr != nil || currentBoot != recoveredBoot {
			return fmt.Errorf("kernel boot generation changed before WSS recovery commit")
		}
	}
	return e.store.Update(ctx, func(s *state.Snapshot) error {
		entry, ok := s.FindWSSCrashOperation(id)
		if !ok || !sameWSSCrashOperation(entry, op) {
			return fmt.Errorf("WSS journal changed before recovery commit")
		}
		if removed {
			saved, ok := s.Find(id)
			if !ok || saved.Desired != op.Intent || saved.WSSFiles != record.WSSFiles ||
				saved.WSSOrigin != record.WSSOrigin ||
				saved.WSSKernelBootID != record.WSSKernelBootID ||
				saved.WSSKernelBootSource != record.WSSKernelBootSource ||
				saved.WSSColdBootRestore != record.WSSColdBootRestore ||
				!slices.Equal(saved.OwnedResources, record.OwnedResources) {
				return fmt.Errorf("original committed WSS Remove authority changed")
			}
			if _, exists := s.FindRemovalReceipt(id); exists {
				return fmt.Errorf("pre-existing WSS retirement authorization")
			}
			if !s.Delete(id) {
				return fmt.Errorf("failed to delete original committed WSS Link")
			}
			termination := ""
			if coldBoot {
				termination = state.WSSOriginalKernelGenerationExtinct
			} else if originalRecovery {
				termination = state.WSSOriginalScopedCompensation
			} else if backend.HasWSSWGDeletionWitness(inspectionCtx, id) {
				termination = state.WSSOriginalExactIfIndexDeleted
			}
			if !state.ValidWSSOriginalTerminationProof(termination) {
				return fmt.Errorf("WSS crash reconciliation lacks positive original termination evidence")
			}
			s.RemovalReceipts = append(s.RemovalReceipts, state.RemovalReceipt{
				LinkID: id, Backend: domain.BackendWireGuardWSS,
				LocalPublicKey: op.Intent.WireGuard.LocalPublicKey,
				WSSLink:        op.Intent, WSSFiles: saved.WSSFiles,
				WSSOriginalTermination: termination,
			})
		} else if repair {
			saved, ok := s.Find(id)
			if !ok || saved.Desired != record.Desired || saved.WSSFiles != record.WSSFiles ||
				saved.WSSOrigin != record.WSSOrigin ||
				saved.WSSKernelBootID != record.WSSKernelBootID ||
				saved.WSSKernelBootSource != record.WSSKernelBootSource ||
				saved.WSSColdBootRestore != record.WSSColdBootRestore ||
				!slices.Equal(saved.OwnedResources, record.OwnedResources) ||
				!slices.Equal(saved.OwnedResources, op.Resources) {
				return fmt.Errorf("original committed WSS Ensure authority changed")
			}
			if _, exists := s.FindRemovalReceipt(id); exists {
				return fmt.Errorf("committed Ensure overlaps retired Link identity")
			}
			if coldBoot && saved.WSSKernelBootSource == "" {
				if saved.WSSColdBootRestore != (state.WSSColdBootRestore{}) && !saved.WSSColdBootRestore.Spent {
					return fmt.Errorf("unspent WSS restore authorization cannot be overwritten")
				}
				// The original's birth fields remain genuinely unknown. The
				// narrowly scoped repair witness was authenticated by the
				// original journal, trusted pre/post boot IDs, protected
				// issuance identity and current-host vacancy above.
				saved.WSSColdBootRestore = state.WSSColdBootRestore{
					ArmedFrom: op.ColdBootArmedFrom, ReconciledAt: recoveredBoot,
					Source: hostidentity.VerifiedHostBootSourceV1,
				}
				s.Upsert(saved)
			}
		} else if _, exists := s.Find(id); exists {
			return fmt.Errorf("new WSS Link was committed during vacancy reconciliation")
		}
		// The verified original compensation may delete the exact WG and
		// guard, but it does NOT prove other hidden same-kernel originals
		// extinct. A legacy committed repair has NO birth proof, so do not
		// consume its only durable Arm/Reconcile continuation checkpoint.
		// Host compensation has completed and been verified at this point;
		// preserve journal, claims and credentials until a distinct trusted
		// whole-kernel transition can issue a one-use restore witness.
		if repair && originalRecovery && record.WSSKernelBootSource == "" {
			return nil
		}
		if !s.DeleteWSSCrashOperation(id) {
			return fmt.Errorf("WSS crash journal was not atomically consumed")
		}
		return nil
	})
}
func sameWSSCrashOperation(a, b state.WSSCrashOperation) bool {
	return a.Intent == b.Intent && a.Operation == b.Operation && a.Nonce == b.Nonce &&
		a.HadCommittedLink == b.HadCommittedLink &&
		a.OriginalHostNonce == b.OriginalHostNonce &&
		a.ActivationIfIndex == b.ActivationIfIndex && a.PriorPaused == b.PriorPaused &&
		a.ColdBootArmedFrom == b.ColdBootArmedFrom &&
		a.ColdBootSource == b.ColdBootSource &&
		slices.Equal(a.Resources, b.Resources)
}
