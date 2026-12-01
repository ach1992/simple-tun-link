package masquehost

import (
	"context"
	"errors"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// CheckReplacementAddresses is a read-only admission check; only a positively
// observed active original may account for its exact address and route claims.
func (h *Host) CheckReplacementAddresses(ctx context.Context, release backend.AddressRelease, originalActive bool) error {
	inspector := linux.CollisionInspector{Snapshotter: linux.HostSnapshotter{Runner: linux.ExecRunner{}}}
	conflicts, err := inspector.Inspect(ctx, release.Claims)
	if err != nil {
		return err
	}
	for _, conflict := range conflicts {
		if !originalActive || !release.ContainsObservation(conflict.Interface, conflict.Alias, conflict.Claim) {
			return errors.New("original MASQUE address or route is occupied by an unrelated resource")
		}
	}
	return ctx.Err()
}
