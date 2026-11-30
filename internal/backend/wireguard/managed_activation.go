package wireguard

import (
	"context"
	"errors"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// The managed carrier and kernel provider are independent observations.
// In particular an inactive-but-loaded helper is not a collected helper.
type managedActivationObservation struct {
	Kernel                core.LocalActivation
	Guard, Active, Loaded bool
}

func (o observation) managedActivation() managedActivationObservation {
	return managedActivationObservation{o.kernelActivation(), o.GuardPresent, o.HelperPresent, o.HelperLoaded}
}

func (p *plan) planManagedLocal(req core.Request, obs observation) {
	p.managedLocal = true
	p.managedBefore = obs.managedActivation()
	p.activationBefore = p.managedBefore.Kernel
	p.interfaceChange = false
	pause := req.Operation == core.OperationPause
	// A surviving original always needs its verified ingress protection,
	// even when quiescent. Verified old-kernel absence needs no new guard.
	p.guardChange = obs.Target.Exists && !obs.GuardPresent
	p.activationChange = obs.Target.Exists && (obs.Target.Up == pause || req.RestartLocal)
	p.helperChange = obs.HelperLoaded
	if !pause {
		p.helperChange = !obs.HelperPresent || req.RestartLocal || !obs.Target.Up
	}
}

// A retained transition is journaled with its exact original index. A
// cold-boot recreation uses the existing creation journal instead.
func (p plan) ManagedRetainedActivationIndex() int {
	if p.managedLocal {
		return p.activationBefore.IfIndex
	}
	return 0
}

func (p plan) VerifyAppliedObservation(raw core.Observation) error {
	if !p.managedLocal {
		return nil
	}
	o, ok := raw.(observation)
	if !ok || o.kernelActivation().IfIndex != p.activationBefore.IfIndex {
		return fmt.Errorf("managed activation original interface generation changed: %w", core.ErrIndeterminateHostEffect)
	}
	return nil
}

// Validate every provider and carrier claim, even when the helper is absent.
// Absence of the local device does not imply extinction of its original.
func (b *Backend) observeManagedLocal(ctx context.Context, l domain.Link, claims []domain.ResourceClaim, obs observation) (core.LocalActivation, error) {
	path, err := composition.Build(l, composition.CarrierForLink(l))
	if err != nil {
		return core.LocalActivation{}, err
	}
	provider, err := desiredResources(l, managedGuardClaim(l))
	if err != nil {
		return core.LocalActivation{}, err
	}
	for _, claim := range append(provider, path.CarrierClaims()...) {
		if err := linux.RequireOwned(l.ID, claim, claims); err != nil {
			return core.LocalActivation{}, err
		}
	}
	name, _ := InterfaceName(l.ID)
	for _, other := range obs.Links {
		if other.Owner == l.ID && other.Name != name {
			return core.LocalActivation{}, fmt.Errorf("another interface carries original managed Link ownership")
		}
	}
	if obs.HelperPresent && !obs.HelperLoaded {
		return core.LocalActivation{}, fmt.Errorf("contradictory helper observation")
	}
	if !obs.Target.Exists {
		vacant, err := b.managedHostVacant(ctx, l, obs)
		if err != nil || !vacant || !managedColdBootWitness(ctx, l) {
			return core.LocalActivation{}, fmt.Errorf("original managed interface absence unverified: %w", errors.Join(err, core.ErrIndeterminateHostEffect))
		}
	} else if err := b.requireCompleteWSSOriginal(ctx, l, obs.Target, name); err != nil {
		return core.LocalActivation{}, err
	} else if managedColdBootWitness(ctx, l) {
		return core.LocalActivation{}, fmt.Errorf("unexpected current-kernel original replacement")
	}
	if err := b.rejectForeignReplacement(ctx, l.ID, name); err != nil {
		return core.LocalActivation{}, err
	}
	return obs.LocalActivation(), nil
}

func (b *Backend) validateManagedLocal(ctx context.Context, req core.Request, obs observation, p plan) error {
	if req.Prior == nil || *req.Prior != req.Link || obs.managedActivation() != p.managedBefore {
		return fmt.Errorf("managed activation owner or observation changed")
	}
	if _, err := b.observeManagedLocal(ctx, req.Link, req.OwnedResources, obs); err != nil {
		return err
	}
	if req.Operation == core.OperationPause {
		return nil
	}
	if !obs.Target.Exists {
		return fmt.Errorf("retained activation requires original interface")
	}
	if err := b.managedHost().Preflight(ctx, req.Link, obs.GuardPresent); err != nil {
		return err
	}
	if !obs.Target.Up {
		return b.requireActivationPortVacant(ctx, req.Link)
	}
	return b.rejectWireGuardSocketAndKeyCollision(ctx, req.Link)
}

// Reuse the index-bound native administrative transition. Guard installation
// precedes enabling WG, and helper collection precedes stopping/restarting it.
// Never lift a protective guard while this original kernel object survives.
// Any uncertain effect keeps the existing Engine journal for exact recovery.
func (b *Backend) applyManagedLocal(ctx context.Context, req core.Request, obs observation, p plan) (core.Rollback, error) {
	if err := b.validateManagedLocal(ctx, req, obs, p); err != nil {
		return nil, err
	}
	if p.Empty() {
		return nil, nil
	}
	host := b.managedHost()
	var undos []core.Rollback
	inspect := func(c context.Context) (observation, error) {
		raw, err := b.Inspect(c, req.Link)
		if err != nil {
			return observation{}, err
		}
		o := raw.(observation)
		if _, err := b.observeManagedLocal(c, req.Link, req.OwnedResources, o); err != nil {
			return observation{}, err
		}
		if o.Target.IfIndex != p.activationBefore.IfIndex {
			return observation{}, core.ErrIndeterminateHostEffect
		}
		return o, nil
	}
	undo := func(c context.Context) error {
		for i := len(undos) - 1; i >= 0; i-- {
			if _, err := inspect(c); err != nil {
				return err
			}
			if err := undos[i](c); err != nil {
				return err
			}
		}
		o, err := inspect(c)
		if err != nil {
			return err
		}
		if o.managedActivation() != p.managedBefore {
			return fmt.Errorf("managed activation rollback differs from original local observation: %w", core.ErrIndeterminateHostEffect)
		}
		return nil
	}
	failed := func(err error) (core.Rollback, error) {
		if errors.Is(err, core.ErrIndeterminateHostEffect) {
			return nil, err
		}
		return undo, err
	}
	pause := req.Operation == core.OperationPause
	current, err := inspect(ctx)
	if err != nil {
		return nil, err
	}
	if current.managedActivation() != p.managedBefore {
		return nil, fmt.Errorf("managed activation observation changed before effects")
	}
	if current.HelperLoaded && (pause || req.RestartLocal || !current.Target.Up) {
		revert, err := host.StopHelper(ctx, req.Link)
		if revert != nil {
			undos = append(undos, func(c context.Context) error {
				o, err := inspect(c)
				if err != nil {
					return err
				}
				if p.managedBefore.Active && (!o.Target.Up || !o.GuardPresent) {
					return fmt.Errorf("cannot safely restore original helper without active guarded WG")
				}
				return revert(c)
			})
		}
		if err != nil {
			return failed(err)
		}
		current, err = inspect(ctx)
		if err != nil || current.HelperLoaded || current.HelperPresent {
			return nil, errors.Join(err, core.ErrIndeterminateHostEffect)
		}
	}
	ensureProtection := func(c context.Context) error {
		o, err := inspect(c)
		if err != nil {
			return err
		}
		if !o.Target.Exists || o.GuardPresent {
			return nil
		}
		// The committed reservation is not proof of a live rule. EnsureGuard
		// reuses guard-only host admission. Never remove restored protection
		// while this original survives, even if the later transaction fails.
		if _, err := host.EnsureGuard(c, req.Link); err != nil {
			return err
		}
		o, err = inspect(c)
		if err != nil || !o.GuardPresent {
			return errors.Join(err, core.ErrIndeterminateHostEffect)
		}
		return nil
	}
	if !pause {
		if err := ensureProtection(ctx); err != nil {
			return failed(err)
		}
	}
	observeKernel := func(c context.Context) (core.LocalActivation, error) {
		o, err := inspect(c)
		return o.kernelActivation(), err
	}
	set := func(c context.Context, index int, up bool) error {
		if up {
			if err := host.Preflight(c, req.Link, true); err != nil {
				return err
			}
			if err := b.requireActivationPortVacant(c, req.Link); err != nil {
				return err
			}
		}
		o, err := inspect(c)
		if err != nil {
			return err
		}
		if o.Target.IfIndex != index || o.HelperLoaded || o.HelperPresent || (up && (!o.GuardPresent || o.Target.Up)) {
			return fmt.Errorf("managed activation dependency or original identity changed: %w", core.ErrIndeterminateHostEffect)
		}
		return b.setAdmin(c, index, up)
	}
	if p.activationChange {
		revert, err := core.ChangeLocalActivation(ctx, p.activationBefore, !pause, req.RestartLocal, observeKernel, set)
		if revert != nil {
			undos = append(undos, revert)
		}
		if err != nil {
			return failed(err)
		}
	}
	if pause {
		// Quiesce even if pre-existing protection is absent. Restoration
		// failure must not re-enable an unguarded original or consume its
		// journal as a successful Pause/recovery.
		if err := ensureProtection(ctx); err != nil {
			return nil, errors.Join(err, core.ErrIndeterminateHostEffect)
		}
	} else {
		current, err = inspect(ctx)
		if err != nil || !current.Target.Up || !current.GuardPresent {
			return nil, errors.Join(err, core.ErrIndeterminateHostEffect)
		}
		if !current.HelperPresent {
			revert, err := host.StartHelper(ctx, req.Link)
			if revert != nil {
				undos = append(undos, revert)
			}
			if err != nil {
				return failed(err)
			}
		}
	}
	return undo, nil
}
