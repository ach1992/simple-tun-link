package ipip

import (
	"context"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// NativeRemoveOwnedIndex is the exact configuration witness used to
// restore captured managed MTU after a failed Remove.
func (o observation) NativeRemoveOwnedIndex(l domain.Link) int {
	name, err := InterfaceName(l.ID)
	if l.Backend != domain.BackendIPIP || err != nil || !o.Target.matchesOwnedConfig(l, name) || o.Target.IfIndex <= 0 {
		return 0
	}
	return o.Target.IfIndex
}

// LocalActivation is consumed only after this observation was verified.
func (o observation) LocalActivation() core.LocalActivation {
	if !o.Target.Exists {
		return core.LocalActivation{State: "absent"}
	}
	a := core.LocalActivation{State: "down", IfIndex: o.Target.IfIndex}
	if o.Target.Up {
		a.State = "up"
	}
	return a
}

func (b *Backend) ObserveLocalActivation(ctx context.Context, l domain.Link, claims []domain.ResourceClaim) (core.LocalActivation, error) {
	obs, err := b.Inspect(ctx, l)
	if err != nil {
		return core.LocalActivation{}, err
	}
	return b.checkLocalActivation(ctx, l, claims, obs.(observation))
}

func (b *Backend) checkLocalActivation(ctx context.Context, l domain.Link, claims []domain.ResourceClaim, obs observation) (core.LocalActivation, error) {
	if err := validateLink(l); err != nil {
		return core.LocalActivation{}, err
	}
	name, _ := InterfaceName(l.ID)
	claim := domain.ResourceClaim{Kind: domain.ResourceInterface, Key: name}
	if err := linux.RequireOwned(l.ID, claim, claims); err != nil {
		return core.LocalActivation{}, stlerr.Wrap(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "interface ownership is not recorded for this Link", err)
	}
	if !obs.Target.Exists {
		collisions, err := b.collisions.Inspect(ctx, []domain.ResourceClaim{claim})
		if err != nil {
			return core.LocalActivation{}, fmt.Errorf("local interface absence unverified: %w", err)
		}
		if len(collisions) != 0 {
			return core.LocalActivation{}, stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "interface name is occupied; owned interface absence is not verified")
		}
		return core.LocalActivation{State: "absent"}, nil
	}
	if !obs.Target.matchesOwnedConfig(l, name) || obs.Target.IfIndex <= 0 {
		return core.LocalActivation{}, stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "local interface configuration or owner unverified")
	}
	return obs.LocalActivation(), nil
}

func (b *Backend) changeLocalActivation(ctx context.Context, req core.Request, before core.LocalActivation, up, restart bool) (core.Rollback, error) {
	return core.ChangeLocalActivation(ctx, before, up, restart, func(c context.Context) (core.LocalActivation, error) {
		return b.ObserveLocalActivation(c, req.Link, req.OwnedResources)
	}, b.setAdmin)
}
