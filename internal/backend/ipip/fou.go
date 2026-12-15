package ipip

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func (b *Backend) inspectFOU(ctx context.Context) ([]linux.FOUMapping, error) {
	result, err := linux.RunInventory(ctx, b.runner, b.ipBinary, "-json", "fou", "show")
	if err != nil {
		if b.moduleProbe(ctx, "fou") {
			return nil, backend.KernelModuleNotLoaded("fou")
		}
		return nil, fmt.Errorf("%w: %w", linux.ErrFOUInventoryUnverified, err)
	}
	rows, err := linux.ParseFOUMappings(result.Stdout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", linux.ErrFOUInventoryUnverified, err)
	}
	return rows, nil
}

func desiredFOUMapping(link domain.Link, route linux.Route) (linux.FOUMapping, bool) {
	port, err := UDPPort(link)
	if err != nil {
		return linux.FOUMapping{}, false
	}
	return linux.DesiredFOUMapping(link, route, port, ipipProtocol)
}

func (b *Backend) addFOU(ctx context.Context, m linux.FOUMapping) (bool, error) {
	before, err := b.inspectFOU(ctx)
	if err != nil {
		return false, err
	}
	exact, collision := linux.FOUMappingAtPort(before, m)
	if collision || exact {
		return false, fmt.Errorf("FOU/GUE receive port changed after planning")
	}
	args := []string{"fou", "add", "port", strconv.Itoa(int(m.Port))}
	if m.Encapsulation == domain.EncapGUE {
		args = append(args, "gue")
	} else {
		args = append(args, "ipproto", strconv.Itoa(int(m.IPProto)))
	}
	args = append(args,
		"local", m.Local.String(), "peer", m.Peer.String(),
		"peer_port", strconv.Itoa(int(m.PeerPort)), "dev", m.Device,
	)
	if _, err := linux.RunLocalEffect(ctx, b.runner, "receive_mapping", b.ipBinary, args...); err != nil {
		if state.LocalEffectAcknowledged(err) {
			return true, err
		}
		// A failed add is ambiguous. Do not delete a now-present exact mapping:
		// an external actor may have won the race after our absence check.
		return false, fmt.Errorf("create FOU/GUE receive mapping: %w", errors.Join(err, backend.ErrIndeterminateHostEffect))
	}
	after, err := b.inspectFOU(ctx)
	if err != nil {
		return true, fmt.Errorf("verify created FOU/GUE receive mapping: %w", err)
	}
	exact, collision = linux.FOUMappingAtPort(after, m)
	if !exact || collision {
		return true, fmt.Errorf("verify created FOU/GUE receive mapping: expected exact mapping not found")
	}
	return true, nil
}

// Retire a confirmed stale receiver only after checking that the old
// kernel interface index has not been reused since the Plan was made.
// Normal Remove still supports valid device names beginning with "if".
func (b *Backend) deleteStaleFOU(ctx context.Context, m linux.FOUMapping) (bool, error) {
	vacant, err := linux.VacantFOUDevice(m.Device)
	if err != nil {
		return false, fmt.Errorf("inspect stale FOU/GUE device index: %w", err)
	}
	if !vacant {
		return false, fmt.Errorf("stale FOU/GUE device index no longer vacant")
	}
	return b.deleteFOU(ctx, m)
}

func (b *Backend) deleteFOU(ctx context.Context, m linux.FOUMapping) (bool, error) {
	before, err := b.inspectFOU(ctx)
	if err != nil {
		return false, err
	}
	exact, collision := linux.FOUMappingAtPort(before, m)
	if collision {
		return false, fmt.Errorf("FOU/GUE receive port no longer matches owned mapping")
	}
	if !exact {
		return false, nil
	}
	args := []string{
		"fou", "del", "port", strconv.Itoa(int(m.Port)),
		"local", m.Local.String(), "peer", m.Peer.String(),
		"peer_port", strconv.Itoa(int(m.PeerPort)), "dev", m.Device,
	}
	if _, err := linux.RunLocalEffect(ctx, b.runner, "receive_mapping", b.ipBinary, args...); err != nil {
		after, inspectErr := b.inspectFOU(context.WithoutCancel(ctx))
		if inspectErr == nil {
			stillExact, nowCollision := linux.FOUMappingAtPort(after, m)
			if !stillExact && !nowCollision {
				return true, fmt.Errorf("remove FOU/GUE receive mapping returned an error after deletion: %w", err)
			}
		}
		return false, fmt.Errorf("remove FOU/GUE receive mapping: %w", err)
	}
	after, err := b.inspectFOU(ctx)
	if err != nil {
		return true, fmt.Errorf("verify removed FOU/GUE receive mapping: %w", err)
	}
	exact, collision = linux.FOUMappingAtPort(after, m)
	if exact || collision {
		return true, fmt.Errorf("verify removed FOU/GUE receive mapping: receive port still exists")
	}
	return true, nil
}

func fouResourceClaim(link domain.Link) domain.ResourceClaim {
	port, _ := UDPPort(link)
	return domain.ResourceClaim{Kind: domain.ResourceUDPListenPort, Key: strconv.Itoa(int(port))}
}

// The failed add did not prove ownership; re-observe but never delete an
// exact or conflicting mapping from that unacknowledged operation.
func (b *Backend) verifyFOUVacancy(ctx context.Context, m linux.FOUMapping) error {
	rows, err := b.inspectFOU(ctx)
	if err != nil {
		return errors.Join(err, backend.ErrIndeterminateHostEffect)
	}
	exact, collision := linux.FOUMappingAtPort(rows, m)
	if exact || collision {
		return fmt.Errorf("unacknowledged FOU/GUE mapping may remain; preserving host state: %w", backend.ErrIndeterminateHostEffect)
	}
	return nil
}
