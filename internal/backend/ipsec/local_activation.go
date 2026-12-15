package ipsec

import (
	"context"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// LocalActivation describes the private XFRM device only, not the shared
// strongSwan process or whether an IKE/CHILD SA remains negotiated.
func (o operationalObservation) LocalActivation() core.LocalActivation {
	if !o.Iface.Exists {
		return core.LocalActivation{State: "absent"}
	}
	state := "down"
	if o.Iface.Up {
		state = "up"
	}
	return core.LocalActivation{State: state, IfIndex: o.Iface.Index}
}

func (b *OperationalBackend) ObserveLocalActivation(ctx context.Context, link domain.Link, claims []domain.ResourceClaim) (core.LocalActivation, error) {
	o, err := b.Inspect(ctx, link)
	if err != nil {
		return core.LocalActivation{}, err
	}
	return b.checkLocalActivation(ctx, link, claims, o.(operationalObservation))
}

func (b *OperationalBackend) checkLocalActivation(ctx context.Context, link domain.Link, claims []domain.ResourceClaim, o operationalObservation) (core.LocalActivation, error) {
	conflict := func(detail string) *stlerr.Error {
		e := stlerr.New(stlerr.CodeConflict, "ipsec_local_activation", string(link.ID), string(link.Backend), detail)
		e.ReasonCode = "ipsec_activation_identity_unverified"
		e.NextStep = "Inspect the exact saved IPsec Link, its XFRM device and scoped VICI state; do not adopt or replace foreign resources."
		return e
	}
	if o.Profile.Link != link || !ipsecClaimsRecorded(claims, o.Profile) {
		return core.LocalActivation{}, conflict("IPsec committed resource identity is unverified")
	}
	if o.Connection != o.Shared {
		return core.LocalActivation{}, conflict("IPsec private VICI inventory is partial; explicit reconciliation required")
	}
	if o.Iface.Exists {
		if !o.Iface.matchesOwnedConfig(o.Profile) {
			return core.LocalActivation{}, conflict("IPsec XFRM device identity is unverified")
		}
	} else if err := b.XFRM.RequireVacant(ctx, o.Profile); err != nil {
		return core.LocalActivation{}, fmt.Errorf("IPsec local interface absence unverified: %w", err)
	}
	return o.LocalActivation(), nil
}

func (b *OperationalBackend) changeLocalActivation(ctx context.Context, req core.Request, p operationalPlan, up bool) (core.Rollback, error) {
	return core.ChangeLocalActivation(ctx, p.ActivationBefore, up, req.RestartLocal,
		func(c context.Context) (core.LocalActivation, error) {
			return b.ObserveLocalActivation(c, req.Link, req.OwnedResources)
		}, b.SetAdmin)
}

// The final Engine verification must still refer to the original device.
// Never compensate a newly observed generation with an old plan.
func (p operationalPlan) VerifyAppliedObservation(verified core.Observation) error {
	if p.DaemonAbsent {
		o, ok := verified.(operationalObservation)
		if !ok || o.Profile != p.Profile || !o.DaemonAbsent || o.Iface.Exists || o.Connection || o.Shared {
			return fmt.Errorf("IPsec no-effect removal observation changed")
		}
	}
	if p.ActivationBefore.State == "" {
		return nil
	}
	o, ok := verified.(operationalObservation)
	if !ok || o.Profile != p.Profile || o.LocalActivation().IfIndex != p.ActivationBefore.IfIndex {
		return fmt.Errorf("IPsec activation observation changed generation")
	}
	return nil
}
