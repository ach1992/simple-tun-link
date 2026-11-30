package l2tpv3

import (
	"context"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// An alias at another name is not proof of vacancy of the original Link.
// Never treat a renamed or duplicate owner as an absent generation.
func (o observation) uniqueOwner() bool {
	for _, other := range o.interfaces {
		if other.IfAlias == o.ownerTag && (o.iface == nil || other.IfIndex != o.iface.IfIndex || other.IfName != o.id.name) {
			return false
		}
	}
	return true
}

func (o observation) indexOccupied(index int) bool {
	for _, other := range o.interfaces {
		if other.IfIndex == index {
			return true
		}
	}
	return false
}

// Linux NETDEV_DOWN flushes even permanent IPv4 neighbors on qualified
// kernels. Down may therefore mean either a vacant peer slot or the exact
// derived permanent neighbor (e.g. retained by another kernel). No foreign
// neighbor is allowed: down/delete can flush it. Up requires the exact peer.
func (o observation) exactRuntime(l domain.Link) bool {
	return o.matchesConfig(l) && o.interfaceOwned(l) && o.uniqueOwner() &&
		noForeignL2TPSessions(o) && (onlyManagedNeighbor(o, l) ||
		!slicesUp(o.iface.Flags) && len(o.neighbors) == 0)
}

// LocalActivation is returned only after a qualified backend Verify or
// checkLocalActivation. It does not assert remote connectivity.
func (o observation) LocalActivation() core.LocalActivation {
	if !o.present() {
		return core.LocalActivation{State: "absent"}
	}
	if o.iface == nil {
		return core.LocalActivation{State: "unknown"}
	}
	a := core.LocalActivation{State: "down", IfIndex: o.iface.IfIndex}
	if slicesUp(o.iface.Flags) {
		a.State = "up"
	}
	return a
}

func (b *Backend) ObserveLocalActivation(ctx context.Context, l domain.Link, claims []domain.ResourceClaim) (core.LocalActivation, error) {
	raw, err := b.Inspect(ctx, l)
	if err != nil {
		return core.LocalActivation{}, err
	}
	return b.checkLocalActivation(ctx, l, claims, raw.(observation))
}

func (b *Backend) requireVacantPrivateResources(ctx context.Context, l domain.Link, id identity) error {
	conflicts, err := b.collisions.Inspect(ctx, mtuResource(l, id))
	if err != nil {
		return fmt.Errorf("L2TPv3 private resource vacancy unverified: %w", err)
	}
	if len(conflicts) != 0 {
		return stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "L2TPv3 interface/address/subnet resources are occupied")
	}
	return nil
}

func (b *Backend) checkLocalActivation(ctx context.Context, l domain.Link, claims []domain.ResourceClaim, o observation) (core.LocalActivation, error) {
	for _, claim := range kernelClaims(l, o.id) {
		if err := linux.RequireOwned(l.ID, claim, claims); err != nil {
			return core.LocalActivation{}, stlerr.Wrap(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "L2TPv3 committed kernel ownership claims are incomplete", err)
		}
	}
	if !o.present() && kernelIdentityVacant(o) {
		if err := b.requireVacantPrivateResources(ctx, l, o.id); err != nil {
			return core.LocalActivation{}, err
		}
		return core.LocalActivation{State: "absent"}, nil
	}
	if !o.exactRuntime(l) {
		return core.LocalActivation{}, stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "L2TPv3 tunnel/session/interface/address/neighbor ownership is unverified")
	}
	return o.LocalActivation(), nil
}

func (b *Backend) changeLocalActivation(ctx context.Context, req core.Request, before core.LocalActivation, up, restart bool) (core.Rollback, error) {
	inspect := func(c context.Context) (observation, core.LocalActivation, error) {
		raw, err := b.Inspect(c, req.Link)
		if err != nil {
			return observation{}, core.LocalActivation{}, err
		}
		o := raw.(observation)
		a, err := b.checkLocalActivation(c, req.Link, req.OwnedResources, o)
		return o, a, err
	}
	original, a, err := inspect(ctx)
	if err != nil || a != before {
		return nil, fmt.Errorf("L2TPv3 original activation state changed or unverified: %v", err)
	}
	if before.State == "absent" {
		return func(context.Context) error { return nil }, nil
	}
	observe := func(c context.Context) (core.LocalActivation, error) {
		_, a, err := inspect(c)
		return a, err
	}
	ensureNeighbor := func(c context.Context, o observation, index int) error {
		if onlyManagedNeighbor(o, req.Link) {
			return nil
		}
		// exactRuntime permits an empty neighbor slot only while down.
		// Exclusive indexed Add never overwrites an occupied slot.
		if err := b.setPermanentNeighbor(c, req.Link, o.id, index); err != nil {
			return err
		}
		fresh, a, err := inspect(c)
		if err != nil || a.IfIndex != index || a.State != "down" || !onlyManagedNeighbor(fresh, req.Link) {
			return fmt.Errorf("L2TPv3 permanent neighbor readback unverified")
		}
		return nil
	}
	set := func(c context.Context, index int, enable bool) error {
		o, a, err := inspect(c)
		if err != nil || a.IfIndex != index || (enable && a.State != "down") || (!enable && a.State != "up") {
			return fmt.Errorf("L2TPv3 local generation changed before administrative write")
		}
		if enable {
			// Reconcile the deterministic peer entry while still down.
			// This avoids an UP interval with an unresolved/foreign MAC.
			if err := ensureNeighbor(c, o, index); err != nil {
				return err
			}
		}
		if err := b.setAdmin(c, index, enable); err != nil {
			return err
		}
		if !enable && before.State == "down" && onlyManagedNeighbor(original, req.Link) {
			// Undo of a Resume from a down interface that already had the
			// exact peer entry must restore that dormant entry if flushed.
			fresh, now, err := inspect(c)
			if err != nil || now.State != "down" || now.IfIndex != index {
				return fmt.Errorf("L2TPv3 down-state compensation unverified")
			}
			return ensureNeighbor(c, fresh, index)
		}
		return nil
	}
	return core.ChangeLocalActivation(ctx, before, up, restart, observe, set)
}
