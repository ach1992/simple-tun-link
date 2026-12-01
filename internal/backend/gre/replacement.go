package gre

import (
	"context"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

// Use the ordinary GRE planner/validator. A new successor must start from
// vacancy, even if a matching-looking STL marker exists from a failed attempt.
func (b *Backend) ValidateReplacementTarget(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan, release *core.AddressRelease) error {
	o, ok := observed.(observation)
	p, planned := candidate.(plan)
	if !ok || !planned || req.Operation != core.OperationEnsure || req.Prior != nil || len(req.OwnedResources) != 0 ||
		o.Target.Exists || !p.firewallChange || p.fouPresent || p.fouRebind {
		return fmt.Errorf("successor GRE interface, firewall or receive mapping is not proven fresh")
	}
	return b.validate(ctx, req, observed, candidate, true, release)
}

func (b *Backend) VerifyReplacementVacancy(ctx context.Context, link domain.Link) error {
	if err := validateLink(link); err != nil {
		return err
	}
	observed, err := b.Verify(ctx, core.Request{Operation: core.OperationRemove, Link: link})
	if err != nil {
		return err
	}
	if observed.(observation).Target.Exists {
		return fmt.Errorf("successor GRE interface remains present")
	}
	name, err := InterfaceName(link.ID)
	if err != nil {
		return err
	}
	conflicts, err := b.collisions.Inspect(ctx, []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: name}})
	if err != nil {
		return err
	}
	if len(conflicts) != 0 {
		return fmt.Errorf("successor interface name is occupied")
	}
	return ctx.Err()
}

var _ core.ReplacementTarget = (*Backend)(nil)
