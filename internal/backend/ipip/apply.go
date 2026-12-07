package ipip

import (
	"context"
	"errors"
	"fmt"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	st "github.com/ach1992/simple-tun-link/internal/state"
)

func (b *Backend) Apply(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) (core.Rollback, error) {
	obs, ok := observed.(observation)
	if !ok {
		return nil, fmt.Errorf("unexpected IPIP observation type")
	}
	p, ok := candidate.(plan)
	if !ok {
		return nil, fmt.Errorf("unexpected IPIP plan type")
	}
	switch req.Operation {
	case core.OperationEnsure:
		return b.applyEnsure(ctx, req, obs, p)
	case core.OperationPause:
		return b.changeLocalActivation(ctx, req, p.activationBefore, false, false)
	case core.OperationRemove:
		return b.applyRemove(ctx, req, obs, p)
	default:
		return nil, fmt.Errorf("unsupported IPIP operation %q", req.Operation)
	}
}

type creationProgress struct {
	IfIndex          int
	Created          bool
	CreateAttempted  bool
	OwnershipMarked  bool
	AddressAttempted bool
	AddressAssigned  bool
	UpAttempted      bool
	UpConfirmed      bool
}

func (b *Backend) applyEnsure(ctx context.Context, req core.Request, obs observation, p plan) (core.Rollback, error) {
	progress := creationProgress{}
	fouCreated := false
	fouAmbiguous := false
	var firewallUndo func(context.Context) error
	var activationUndo core.Rollback
	rollback := func(undoCtx context.Context) error {
		var errs []error
		if activationUndo != nil {
			errs = append(errs, activationUndo(undoCtx))
		}
		if firewallUndo != nil {
			errs = append(errs, firewallUndo(undoCtx))
		}
		if progress.CreateAttempted {
			errs = append(errs, b.rollbackCreatedInterface(undoCtx, req.Link, p.name, progress))
		}
		if fouCreated {
			_, err := b.deleteFOU(undoCtx, p.fouMapping)
			// A delete ACK error can follow successful removal. Establish
			// vacancy rather than either falsely claiming cleanup or retrying.
			if vacancyErr := b.verifyFOUVacancy(undoCtx, p.fouMapping); vacancyErr != nil {
				errs = append(errs, errors.Join(err, vacancyErr))
			}
		} else if fouAmbiguous {
			errs = append(errs, b.verifyFOUVacancy(undoCtx, p.fouMapping))
		}
		return errors.Join(errs...)
	}

	if p.fouRebind {
		// The prior orphan is already unusable: retiring it under exact
		// committed ownership is the first repair effect. Never restore a
		// reference to an interface that is known to be absent.
		removed, err := b.deleteStaleFOU(ctx, p.fouStaleMapping)
		if err != nil {
			return rollback, fmt.Errorf("retire owned stale FOU/GUE receive mapping: %w", err)
		}
		if !removed {
			return rollback, fmt.Errorf("owned stale FOU/GUE receive mapping changed before repair")
		}
	}
	if p.fouChange {
		changed, err := b.addFOU(ctx, p.fouMapping)
		fouCreated = changed
		fouAmbiguous = errors.Is(err, core.ErrIndeterminateHostEffect)
		if err != nil {
			return rollback, err
		}
	}
	if p.interfaceChange {
		if obs.Target.Exists {
			return rollback, fmt.Errorf("IPIP repair requires explicit reconciliation")
		}
		var err error
		progress, err = b.createOwnedInterface(ctx, req.Link, p.name, true)
		if err != nil {
			return rollback, err
		}
	}
	if p.firewallChange {
		undo, _, err := b.firewall.EnsureInboundLocked(ctx, req.Link.ID, p.firewallRule)
		if err != nil {
			return rollback, err
		}
		firewallUndo = undo
	}
	if p.activationChange {
		var err error
		activationUndo, err = b.changeLocalActivation(ctx, req, p.activationBefore, true, req.RestartLocal)
		if err != nil {
			return rollback, err
		}
	}
	return rollback, nil
}

func (b *Backend) applyRemove(ctx context.Context, req core.Request, original observation, p plan) (core.Rollback, error) {
	var firewallUndo func(context.Context) error
	deleteAttempted := false
	fouRemoved := false
	rollback := func(undoCtx context.Context) error {
		var errs []error
		if fouRemoved && !p.fouRebind {
			_, err := b.addFOU(undoCtx, p.fouMapping)
			errs = append(errs, err)
		}
		if deleteAttempted {
			errs = append(errs, b.restoreNativeAfterRemove(undoCtx, req, p, original.Target))
		}
		if firewallUndo != nil {
			errs = append(errs, firewallUndo(undoCtx))
		}
		return errors.Join(errs...)
	}

	if p.firewallChange {
		cb, _, err := b.firewall.RemoveInboundLocked(ctx, req.Link.ID, p.firewallRule)
		if err != nil {
			return rollback, err
		}
		firewallUndo = cb
	}
	if p.interfaceChange {
		fresh, err := b.Inspect(ctx, req.Link)
		if err != nil {
			return rollback, err
		}
		state := fresh.(observation).Target
		if state.IfIndex != original.Target.IfIndex || !state.matchesOwnedConfig(req.Link, p.name) || state.Up != original.Target.Up {
			return rollback, fmt.Errorf("IPIP interface identity changed before removal")
		}
		deleteAttempted = true
		if err := b.deleteLink(ctx, state.IfIndex); err != nil {
			return rollback, fmt.Errorf("delete owned IPIP interface: %w", err)
		}
	}
	if p.fouChange {
		target := p.fouMapping
		if p.fouRebind {
			target = p.fouStaleMapping
		}
		var removed bool
		var err error
		if p.fouRebind {
			removed, err = b.deleteStaleFOU(ctx, target)
		} else {
			removed, err = b.deleteFOU(ctx, target)
		}
		fouRemoved = removed
		if err != nil {
			return rollback, err
		}
	}
	return rollback, nil
}

// A failed delete ACK can mean that the committed interface was deleted.
// Restore only if the original generation survived intact or its full local
// identity is vacant. If reconstruction itself fails, compensate its own
// acknowledged partial creation without adopting another actor's resources.
func (b *Backend) restoreNativeAfterRemove(ctx context.Context, req core.Request, p plan, original observedLink) error {
	fresh, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return errors.Join(err, core.ErrIndeterminateHostEffect)
	}
	current := fresh.(observation).Target
	if current.Exists {
		if current.IfIndex == original.IfIndex && current.Up == original.Up && current.matchesOwnedConfig(req.Link, p.name) {
			return nil
		}
		return fmt.Errorf("original IPIP generation changed during Remove: %w", core.ErrIndeterminateHostEffect)
	}
	if err := b.verifyRollbackVacancy(ctx, req.Link, p.name, original.IfIndex); err != nil {
		return err
	}
	progress, err := b.createOwnedInterface(ctx, req.Link, p.name, original.Up)
	if err != nil {
		if progress.CreateAttempted {
			err = errors.Join(err, b.rollbackCreatedInterface(ctx, req.Link, p.name, progress))
		}
		return fmt.Errorf("restore IPIP interface after Remove: %w", err)
	}
	return nil
}

func (b *Backend) createOwnedInterface(ctx context.Context, link domain.Link, name string, up bool) (creationProgress, error) {
	progress := creationProgress{}
	args := []string{"link", "add", name}
	typeArgs, err := ipipTypeArgs(link)
	if err != nil {
		return progress, err
	}
	args = append(args, typeArgs...)
	progress.CreateAttempted = true
	_, createErr := linux.RunLocalEffect(ctx, b.runner, "interface_create", b.ipBinary, args...)
	if createErr != nil && !st.LocalEffectAcknowledged(createErr) {
		return progress, fmt.Errorf("create IPIP interface: %w", createErr)
	}
	progress.Created = true
	captureCtx := ctx
	if createErr != nil {
		var cancel context.CancelFunc
		captureCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
	}

	// The successful exclusive name add proves that this operation created an
	// interface at that instant. From here onward we capture and use its kernel
	// ifindex, and revalidate identity/configuration plus the creation stage
	// before every later mutation and any destructive rollback.
	index, err := b.lookupIndex(name)
	if err != nil || index <= 0 {
		return progress, errors.Join(createErr, fmt.Errorf("resolve created IPIP interface identity: %w", err))
	}
	progress.IfIndex = index
	state, err := b.verifyCreatedInterface(captureCtx, link, name, index, "")
	if err != nil {
		return progress, errors.Join(createErr, err)
	}
	if !rollbackStateMatchesCreationProgress(state, link, name, progress) {
		return progress, errors.Join(createErr, fmt.Errorf("created IPIP interface gained unexpected state before ownership marking; preserving current host state"))
	}

	// Stop forward application when the receipt was not durably published.
	// The existing rollback now has the actual acknowledged generation.
	if createErr != nil {
		return progress, createErr
	}
	owner, err := linux.OwnerTag(link.ID)
	if err != nil {
		return progress, err
	}
	if err := b.setAlias(ctx, index, owner); err != nil {
		if st.LocalEffectAcknowledged(err) {
			progress.OwnershipMarked = true
		}
		return progress, fmt.Errorf("mark IPIP interface ownership: %w", err)
	}
	progress.OwnershipMarked = true
	state, err = b.verifyCreatedInterface(ctx, link, name, index, link.ID)
	if err != nil {
		return progress, err
	}
	if !rollbackStateMatchesCreationProgress(state, link, name, progress) {
		return progress, fmt.Errorf("created IPIP interface gained unexpected state before address assignment; preserving current host state")
	}

	progress.AddressAttempted = true
	if err := b.addAddress(ctx, index, link.Addresses.Local); err != nil {
		if st.LocalEffectAcknowledged(err) {
			progress.AddressAssigned = true
		}
		return progress, fmt.Errorf("assign IPIP Link Address: %w", err)
	}
	progress.AddressAssigned = true
	state, err = b.verifyCreatedInterface(ctx, link, name, index, link.ID)
	if err != nil {
		return progress, err
	}
	if !rollbackStateMatchesCreationProgress(state, link, name, progress) {
		return progress, fmt.Errorf("verify IPIP Link Address: created interface address state changed or is ambiguous")
	}

	if up {
		progress.UpAttempted = true
		if err := b.setUp(ctx, index); err != nil {
			if st.LocalEffectAcknowledged(err) {
				progress.UpConfirmed = true
			}
			return progress, fmt.Errorf("activate IPIP interface: %w", err)
		}
		progress.UpConfirmed = true
		state, err = b.verifyCreatedInterface(ctx, link, name, index, link.ID)
		if err != nil {
			return progress, err
		}
	}
	// For down reconstruction the preceding exact address/owner/index
	// readback is already the final observation; no administrative write.
	if !state.matchesOwnedConfig(link, name) || state.Up != up || !rollbackStateMatchesCreationProgress(state, link, name, progress) {
		return progress, fmt.Errorf("verify reconstructed IPIP interface: final state changed or is incomplete")
	}
	return progress, nil
}

func (b *Backend) verifyCreatedInterface(ctx context.Context, link domain.Link, name string, index int, expectedOwner domain.LinkID) (observedLink, error) {
	fresh, err := b.Inspect(ctx, link)
	if err != nil {
		return observedLink{}, fmt.Errorf("inspect created IPIP interface identity: %w", err)
	}
	obs := fresh.(observation)
	state := obs.Target
	expectedAlias := ""
	if expectedOwner != "" {
		expectedAlias, err = linux.OwnerTag(expectedOwner)
		if err != nil {
			return observedLink{}, err
		}
	}
	if !state.Exists || state.IfIndex != index || state.Owner != expectedOwner || state.Alias != expectedAlias || !state.matchesConfigurationBeforeOwnership(link, name) {
		return observedLink{}, fmt.Errorf("created IPIP interface identity changed; preserving current host state")
	}
	return state, nil
}

func rollbackStateMatchesCreationProgress(state observedLink, link domain.Link, name string, progress creationProgress) bool {
	if !state.Exists || state.Name != name || state.IfIndex != progress.IfIndex || !state.matchesConfigurationBeforeOwnership(link, name) {
		return false
	}
	expectedOwner := domain.LinkID("")
	expectedAlias := ""
	if progress.OwnershipMarked {
		expectedOwner = link.ID
		var err error
		expectedAlias, err = linux.OwnerTag(link.ID)
		if err != nil {
			return false
		}
	}
	if state.Owner != expectedOwner || state.Alias != expectedAlias {
		return false
	}

	switch {
	case !progress.AddressAttempted, !progress.AddressAssigned:
		// A failed/ambiguous address create proves no ownership of any new
		// address, even if the observed address equals the requested one.
		if len(state.IPv4Addresses) != 0 {
			return false
		}
	default:
		if len(state.IPv4Addresses) != 1 || state.IPv4Addresses[0] != link.Addresses.Local {
			return false
		}
	}

	switch {
	case !progress.UpAttempted:
		return !state.Up
	case progress.UpConfirmed:
		return state.Up
	default:
		// An observed Up state after an error is not proven to be ours.
		return !state.Up
	}
}

func (b *Backend) rollbackCreatedInterface(ctx context.Context, link domain.Link, name string, progress creationProgress) error {
	if progress.IfIndex <= 0 {
		return b.preserveUnindexedCreatedInterface(ctx, link, name)
	}
	fresh, err := b.Inspect(ctx, link)
	if err != nil {
		return fmt.Errorf("inspect IPIP interface before rollback: %w", err)
	}
	obs := fresh.(observation)
	state := obs.Target
	if !state.Exists {
		return b.verifyRollbackVacancy(ctx, link, name, progress.IfIndex)
	}
	if !rollbackStateMatchesCreationProgress(state, link, name, progress) {
		return fmt.Errorf("created IPIP interface state changed before rollback; preserving current host state")
	}
	deleteErr := b.deleteLink(ctx, progress.IfIndex)
	if err := b.verifyRollbackVacancy(ctx, link, name, progress.IfIndex); err != nil {
		return errors.Join(deleteErr, err)
	}
	return nil
}

func (b *Backend) preserveUnindexedCreatedInterface(ctx context.Context, link domain.Link, name string) error {
	return b.verifyRollbackVacancy(ctx, link, name, 0)
}

func (b *Backend) verifyRollbackVacancy(ctx context.Context, link domain.Link, name string, index int) error {
	if err := linux.VerifyLocalInterfaceVacancy(ctx, b.runner, b.ipBinary, name, link.ID, index); err != nil {
		return fmt.Errorf("created IPIP generation not vacant; preserving current host state: %w", errors.Join(err, core.ErrIndeterminateHostEffect))
	}
	return nil
}
