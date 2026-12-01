package backend

import (
	"context"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// LocalActivation is an observation of the selected owned private interface,
// not remote connectivity, transport delivery or a complete health report.
type LocalActivation struct {
	State   string `json:"state"`
	IfIndex int    `json:"ifindex,omitempty"`
}

type LocalActivationObserver interface {
	ObserveLocalActivation(context.Context, domain.Link, []domain.ResourceClaim) (LocalActivation, error)
}

// LocalQueueObserver permits a helper-owned interface to supply stronger
// process/descriptor generation evidence for tuning than passive readiness.
type LocalQueueObserver interface {
	ObserveLocalQueue(context.Context, domain.Link, []domain.ResourceClaim) (LocalActivation, error)
}

// ChangeLocalActivation is shared by qualified native adapters. The observer
// must revalidate committed ownership/configuration on every read. No name-based
// write or foreign replacement adoption. A returned undo tolerates an unchanged
// original after a failed ACK, but refuses to touch a different kernel index.
func ChangeLocalActivation(ctx context.Context, before LocalActivation, up, restart bool,
	observe func(context.Context) (LocalActivation, error),
	set func(context.Context, int, bool) error) (Rollback, error) {
	if before.IfIndex <= 0 || (before.State != "up" && before.State != "down") {
		return nil, fmt.Errorf("local interface generation is unverified")
	}
	wanted := "down"
	if up {
		wanted = "up"
	}
	fresh, err := observe(ctx)
	if err != nil {
		return nil, fmt.Errorf("local activation inspection failed: %w", err)
	}
	if fresh != before {
		return nil, fmt.Errorf("local interface changed before activation transition")
	}
	if before.State == wanted && !restart {
		return func(context.Context) error { return nil }, nil
	}
	undo := func(c context.Context) error {
		now, e := observe(c)
		if e != nil {
			return fmt.Errorf("local activation rollback inspection failed: %w", e)
		}
		if now.IfIndex != before.IfIndex || (now.State != "up" && now.State != "down") {
			return fmt.Errorf("original local interface unavailable for activation rollback")
		}
		if now.State == before.State {
			return nil
		}
		if e = set(c, before.IfIndex, before.State == "up"); e != nil {
			return fmt.Errorf("local activation rollback failed: %w", e)
		}
		after, e := observe(c)
		if e != nil {
			return fmt.Errorf("local activation rollback readback failed: %w", e)
		}
		if after != before {
			return fmt.Errorf("local activation rollback unverified")
		}
		return nil
	}
	step := func(to string) error {
		if e := set(ctx, before.IfIndex, to == "up"); e != nil {
			return fmt.Errorf("local activation effect failed or uncertain: %w", e)
		}
		got, e := observe(ctx)
		if e != nil {
			return fmt.Errorf("local activation readback failed: %w", e)
		}
		if got.IfIndex != before.IfIndex || got.State != to {
			return fmt.Errorf("local activation readback unverified")
		}
		return nil
	}
	if restart && before.State == "up" {
		if err = step("down"); err != nil {
			return undo, err
		}
	}
	if err = step(wanted); err != nil {
		return undo, err
	}
	return undo, nil
}
