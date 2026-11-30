package wireguard

import (
	"context"
	"fmt"
	"strconv"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// NativeRemoveOwnedIndex is independent of administrative state; it is
// used only for exact native-interface managed MTU compensation.
func (o observation) NativeRemoveOwnedIndex(l domain.Link) int {
	name, err := InterfaceName(l.ID)
	if l.Backend != domain.BackendWireGuard || err != nil || !o.Target.matchesOwnedConfig(l, name) || o.Target.IfIndex <= 0 {
		return 0
	}
	return o.Target.IfIndex
}

// Managed carrier activation includes both its helper and guarded kernel
// interface. Native WireGuard has only the administrative transition.
func (o observation) LocalActivation() core.LocalActivation {
	a := o.kernelActivation()
	if o.WSSLink.Backend == domain.BackendWireGuardWSS || o.WSSLink.Backend == domain.BackendWireGuardQUIC {
		if (a.State != "absent" && !o.GuardPresent) ||
			(a.State == "up" && (!o.HelperPresent || !o.HelperLoaded)) ||
			(a.State != "up" && (o.HelperPresent || o.HelperLoaded)) ||
			(a.State == "absent" && o.GuardPresent) {
			return core.LocalActivation{State: "unknown"}
		}
	}
	return a
}

func (o observation) kernelActivation() core.LocalActivation {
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
	if (b.Kind() == domain.BackendWireGuardWSS || b.Kind() == domain.BackendWireGuardQUIC) && l.Backend == b.Kind() {
		raw, err := b.Inspect(ctx, l)
		if err != nil {
			return core.LocalActivation{}, err
		}
		return b.observeManagedLocal(ctx, l, claims, raw.(observation))
	}
	if b.Kind() != domain.BackendWireGuard || l.Backend != domain.BackendWireGuard {
		return core.LocalActivation{}, stlerr.New(stlerr.CodeUnsupported, "local_activation", string(l.ID), string(l.Backend), "managed WireGuard requires its own lifecycle")
	}
	raw, err := b.Inspect(ctx, l)
	if err != nil {
		return core.LocalActivation{}, err
	}
	return b.checkLocalActivation(ctx, l, claims, raw.(observation))
}

func (b *Backend) checkLocalActivation(ctx context.Context, l domain.Link, claims []domain.ResourceClaim, obs observation) (core.LocalActivation, error) {
	if b.Kind() != domain.BackendWireGuard || l.Backend != domain.BackendWireGuard {
		return core.LocalActivation{}, stlerr.New(stlerr.CodeUnsupported, "local_activation", string(l.ID), string(l.Backend), "managed WireGuard requires its own lifecycle")
	}
	if err := validateLink(l); err != nil {
		return core.LocalActivation{}, err
	}
	name, _ := InterfaceName(l.ID)
	provider, err := composition.WireGuardProviderClaims(l.ID, l.Addresses.Local, l.WireGuard)
	if err != nil {
		return core.LocalActivation{}, err
	}
	for _, claim := range provider {
		if err := linux.RequireOwned(l.ID, claim, claims); err != nil {
			return core.LocalActivation{}, stlerr.Wrap(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "native WireGuard ownership claims are incomplete", err)
		}
	}
	for _, other := range obs.Links {
		if other.Owner == l.ID && other.Name != name {
			return core.LocalActivation{}, stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "another interface carries this Link owner")
		}
	}
	if !obs.Target.Exists {
		conflicts, err := b.collisions.Inspect(ctx, []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: name}})
		if err != nil {
			return core.LocalActivation{}, fmt.Errorf("native WireGuard absence unverified: %w", err)
		}
		if len(conflicts) != 0 {
			return core.LocalActivation{}, stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "native WireGuard interface name occupied")
		}
		return core.LocalActivation{State: "absent"}, nil
	}
	if !obs.Target.matchesOwnedConfig(l, name) || obs.Target.IfIndex <= 0 {
		return core.LocalActivation{}, stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "native WireGuard owner/public configuration unverified")
	}
	return obs.LocalActivation(), nil
}

// On Linux WG stop releases UDP sockets while retaining the configured
// incoming port. Check actual occupancy, not just the saved port number,
// whenever a down interface is about to reopen its sockets.
func (b *Backend) requireActivationPortVacant(ctx context.Context, l domain.Link) error {
	if err := b.rejectWireGuardSocketAndKeyCollision(ctx, l); err != nil {
		return err
	}
	claim := domain.ResourceClaim{Kind: domain.ResourceUDPListenPort, Key: strconv.Itoa(int(l.WireGuard.ListenPort))}
	conflicts, err := b.collisions.Inspect(ctx, []domain.ResourceClaim{claim})
	if err != nil {
		return fmt.Errorf("WireGuard UDP occupancy unverified: %w", err)
	}
	if len(conflicts) != 0 {
		return stlerr.New(stlerr.CodeConflict, "local_activation", string(l.ID), string(l.Backend), "WireGuard UDP port is occupied while the selected interface is down")
	}
	return nil
}

func (b *Backend) changeLocalActivation(ctx context.Context, req core.Request, before core.LocalActivation, up, restart bool) (core.Rollback, error) {
	observe := func(c context.Context) (core.LocalActivation, error) {
		return b.ObserveLocalActivation(c, req.Link, req.OwnedResources)
	}
	set := func(c context.Context, index int, enable bool) error {
		if enable {
			if err := b.requireActivationPortVacant(c, req.Link); err != nil {
				return err
			}
			current, err := observe(c)
			if err != nil || current.IfIndex != index || current.State != "down" {
				return fmt.Errorf("native WireGuard identity changed before activation")
			}
		}
		return b.setAdmin(c, index, enable)
	}
	return core.ChangeLocalActivation(ctx, before, up, restart, observe, set)
}

// Remove may need to recreate the selected native kernel object from
// committed intent. A mark or externally supplied PSK is not represented
// by that intent and cannot be silently discarded during compensation.
// The PSK absence check is confined to mutation admission, not status.
func (b *Backend) requireNativeRemovalConfig(ctx context.Context, l domain.Link, obs observation) error {
	if obs.Target.FwMark != 0 {
		return stlerr.New(stlerr.CodeConflict, "wireguard_remove", string(l.ID), string(l.Backend), "unsupported WireGuard firewall mark would be lost during removal compensation")
	}
	if err := b.requireNoPresharedKey(ctx, obs.Target); err != nil {
		return stlerr.Wrap(stlerr.CodeConflict, "wireguard_remove", string(l.ID), string(l.Backend), "native WireGuard peer PSK configuration cannot be safely reconstructed", err)
	}
	return nil
}
