package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// ReplacementPlan is read-only. It binds the exact saved original, fresh
// successor, actual adapter plan and known dependents. No credential, host
// mutation, pairing activation or peer connectivity is implied.
type ReplacementPlan struct {
	Original           state.LinkRecord
	Successor          domain.Link
	SuccessorClaims    []domain.ResourceClaim
	Release            backend.AddressRelease
	OriginalActivation backend.LocalActivation
	Dependents         []domain.LinkID
	Confirmation       string
}

func replacementError(code stlerr.Code, id domain.LinkID, detail string) error {
	return stlerr.New(code, "replacement", string(id), "", detail)
}

// A fresh successor must not inherit any previous Link's identity, material
// retirement authority or pending reservation. This is a freshness test for
// replacement, not a change to ordinary Ensure's existing reuse contracts.
func replacementIdentityOccupied(s state.Snapshot, id domain.LinkID) bool {
	_, committed := s.Find(id)
	_, replacing := s.FindReplacement(id)
	return committed || replacing || s.RetainedIdentity(id)
}

// withReplacementLinks uses the existing maintenance and sorted per-Link
// locks. Later stages must use the same order, not a new host-wide mutex.
func (e *Engine) withReplacementLinks(ctx context.Context, original, successor domain.LinkID, fn func() error) error {
	if original.Validate() != nil || successor.Validate() != nil || original == successor {
		return replacementError(stlerr.CodeInvalid, original, "replacement requires distinct valid original and successor Link IDs")
	}
	maintenance, err := e.acquireMaintenance(ctx)
	if err != nil {
		return err
	}
	defer maintenance()
	unlock, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(original), linkLock(successor)})
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

func replacementPauseRequest(original state.LinkRecord) backend.Request {
	l := original.Desired
	return backend.Request{Operation: backend.OperationPause, Link: l, Prior: &l, OwnedResources: slices.Clone(original.OwnedResources)}
}

func (e *Engine) replacementAdapters(original, successor domain.Link) (backend.Backend, backend.ReplacementSource, backend.Backend, backend.ReplacementTarget, error) {
	source, _ := e.backends.Get(original.Backend)
	releaser, ok := source.(backend.ReplacementSource)
	if !ok {
		return nil, nil, nil, nil, replacementError(stlerr.CodeUnsupported, original.ID, "original adapter has no qualified reversible resource-release transition")
	}
	target, _ := e.backends.Get(successor.Backend)
	receiver, ok := target.(backend.ReplacementTarget)
	if !ok {
		return nil, nil, nil, nil, replacementError(stlerr.CodeUnsupported, successor.ID, "successor adapter has no qualified fresh replacement admission")
	}
	return source, releaser, target, receiver, nil
}

func (e *Engine) PreviewReplacement(ctx context.Context, original domain.LinkID, successor domain.Link) (ReplacementPlan, error) {
	var preview ReplacementPlan
	err := e.withReplacementLinks(ctx, original, successor.ID, func() error {
		var err error
		preview, err = e.previewReplacementLocked(ctx, original, successor, nil, nil)
		return err
	})
	return preview, err
}

// The caller holds both Link locks and the maintenance lease. We build a
// canonical adapter plan before acquiring its resource locks, then re-read
// State and re-plan under those locks as for ordinary lifecycle admission.
func (e *Engine) previewReplacementLocked(ctx context.Context, originalID domain.LinkID, successor domain.Link, staged *state.ReplacementOperation, prepare func(ReplacementPlan) error) (ReplacementPlan, error) {
	if err := successor.Validate(); err != nil {
		return ReplacementPlan{}, err
	}
	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return ReplacementPlan{}, err
	}
	identitiesAvailable := func(s state.Snapshot) bool {
		if staged == nil {
			_, busy := s.FindReplacement(originalID)
			return !busy && !replacementIdentityOccupied(s, successor.ID)
		}
		op, found := s.FindReplacement(originalID)
		_, committed := s.Find(successor.ID)
		return found && reflect.DeepEqual(op, *staged) && op.Phase == state.ReplacementStaged &&
			op.Successor == successor && !committed && !s.RetainedIdentity(successor.ID)
	}
	original, ok := snapshot.Find(originalID)
	if !ok {
		return ReplacementPlan{}, replacementError(stlerr.CodeConflict, originalID, "original Link is not committed")
	}
	if !identitiesAvailable(snapshot) {
		return ReplacementPlan{}, replacementError(stlerr.CodeConflict, successor.ID, "replacement participants are not available")
	}
	// A prior uncertain effect cannot authorize a new transfer. Reuse the
	// existing recovery admissions, even when the adapter is otherwise eligible.
	if err := LocalHostRecoveryRequired(snapshot, originalID, "replacement"); err != nil {
		return ReplacementPlan{}, err
	}
	if _, pending := snapshot.FindMASQUEOperation(originalID); pending {
		return ReplacementPlan{}, replacementError(stlerr.CodeConflict, originalID, "original pre-effect operation needs reconciliation")
	}
	if err := WSSRecoveryRequired(snapshot, originalID, "replacement"); err != nil {
		return ReplacementPlan{}, err
	}
	if err := QUICActivationRecoveryRequired(snapshot, originalID, "replacement"); err != nil {
		return ReplacementPlan{}, err
	}
	if original.Desired.Backend == domain.BackendIPsec {
		if err := ipsecRecoveryRequired(snapshot, originalID); err != nil {
			return ReplacementPlan{}, err
		}
	}
	source, releaser, target, receiver, err := e.replacementAdapters(original.Desired, successor)
	if err != nil {
		return ReplacementPlan{}, err
	}
	req := backend.Request{Operation: backend.OperationEnsure, Link: successor}
	planTarget := func() (backend.Observation, backend.Plan, []domain.ResourceClaim, error) {
		observed, err := target.Inspect(ctx, successor)
		if err != nil {
			return nil, nil, nil, err
		}
		p, err := target.Plan(ctx, req, observed)
		if err != nil {
			return nil, nil, nil, err
		}
		if p == nil {
			return nil, nil, nil, fmt.Errorf("successor adapter returned no plan")
		}
		claims, err := validatedClaims(p.Resources())
		return observed, p, claims, err
	}
	_, _, candidateClaims, err := planTarget()
	if err != nil {
		return ReplacementPlan{}, err
	}
	claims, err := resourceLockClaims(original.OwnedResources, candidateClaims)
	if err != nil {
		return ReplacementPlan{}, err
	}
	unlock, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return ReplacementPlan{}, err
	}
	defer unlock()
	fresh, err := e.store.Load(ctx)
	if err != nil {
		return ReplacementPlan{}, err
	}
	if !stateMatchesPrior(fresh, originalID, original) || !identitiesAvailable(fresh) {
		return ReplacementPlan{}, replacementError(stlerr.CodeConflict, originalID, "replacement identities changed while acquiring resource locks")
	}
	pause := replacementPauseRequest(original)
	release, err := releaser.ReleaseProjection(pause)
	if err != nil {
		return ReplacementPlan{}, err
	}
	if release.Owner != originalID {
		return ReplacementPlan{}, fmt.Errorf("adapter release projection has wrong owner")
	}
	release.Claims, err = validatedClaims(release.Claims)
	if err != nil {
		return ReplacementPlan{}, err
	}
	if len(release.Claims) == 0 {
		return ReplacementPlan{}, fmt.Errorf("adapter cannot identify address resources to release")
	}
	observedSource, err := source.Inspect(ctx, original.Desired)
	if err != nil {
		return ReplacementPlan{}, err
	}
	pausePlan, err := source.Plan(ctx, pause, observedSource)
	if err != nil {
		return ReplacementPlan{}, err
	}
	if pausePlan == nil {
		return ReplacementPlan{}, fmt.Errorf("original adapter returned no Pause plan")
	}
	if err := releaser.PreflightReplacementSource(ctx, pause, !original.Paused); err != nil {
		return ReplacementPlan{}, err
	}
	if err := releaser.ValidateReplacementResume(ctx, pause, observedSource); err != nil {
		return ReplacementPlan{}, err
	}
	if err := source.Validate(ctx, pause, observedSource, pausePlan); err != nil {
		return ReplacementPlan{}, err
	}
	if original.Paused {
		if err := releaser.VerifyReplacementRelease(ctx, pause); err != nil {
			return ReplacementPlan{}, err
		}
	}
	observed, plan, refreshedClaims, err := planTarget()
	if err != nil {
		return ReplacementPlan{}, err
	}
	if !slices.Equal(refreshedClaims, candidateClaims) {
		return ReplacementPlan{}, replacementError(stlerr.CodeConflict, successor.ID, "successor resources changed while acquiring locks; preview again")
	}
	// Reserve the original's complete reversible address projection even
	// when the successor requests disjoint addresses.
	if err := visitResourceConflicts(fresh, originalID, release.Claims, func(c resourceConflict) error {
		if staged != nil && c.Origin == replacementReservation && c.Owner == successor.ID {
			return nil
		}
		return c.rejection(originalID)
	}); err != nil {
		return ReplacementPlan{}, err
	}
	if err := visitResourceConflicts(fresh, successor.ID, candidateClaims, func(c resourceConflict) error {
		// Only the exact committed original address reservation is a
		// prospective transfer. Pending, foreign, port, interface and other
		// claims are never discounted, even when their Link ID matches.
		if (c.Origin == committedReservation || staged != nil && c.Origin == replacementReservation) && release.Contains(c.Owner, c.Reserved) {
			return nil
		}
		return c.rejection(successor.ID)
	}); err != nil {
		return ReplacementPlan{}, err
	}
	if err := receiver.ValidateReplacementTarget(ctx, req, observed, plan, &release); err != nil {
		return ReplacementPlan{}, err
	}
	if successor.MTU.Mode == domain.MTUAuto || successor.MTU.Mode == domain.MTUManual {
		manager, ok := e.mtuManager.(interface {
			ValidateDesired(context.Context, domain.Link) error
		})
		if !ok {
			return ReplacementPlan{}, replacementError(stlerr.CodeUnsupported, successor.ID, "successor managed MTU preflight unavailable")
		}
		if err := manager.ValidateDesired(ctx, successor); err != nil {
			return ReplacementPlan{}, err
		}
	}
	activation := backend.LocalActivation{State: "unknown"}
	if observer, ok := observedSource.(interface {
		LocalActivation() backend.LocalActivation
	}); ok {
		activation = observer.LocalActivation()
	}
	preview := ReplacementPlan{Original: original, Successor: successor, SuccessorClaims: candidateClaims,
		Release: release, OriginalActivation: activation, Dependents: KnownLocalDependents(fresh, originalID)}
	// The plan is deterministic, and the digest includes protected public
	// generation fingerprints without copying credentials into a new store.
	encoded, err := json.Marshal(preview)
	if err != nil {
		return ReplacementPlan{}, err
	}
	digest := sha256.Sum256(encoded)
	preview.Confirmation = hex.EncodeToString(digest[:])
	if err := ctx.Err(); err != nil {
		return ReplacementPlan{}, err
	}
	if prepare != nil {
		if err := prepare(preview); err != nil {
			return preview, err
		}
	}
	return preview, nil
}
