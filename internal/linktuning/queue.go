package linktuning

import (
	"context"
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// QueueIO owns the indexed kernel operation, not interface identity. The
// lifecycle adapter supplies the latter by proving the selected interface on
// each observation. Helper-owned interfaces can instead apply their policy
// during their existing generation-aware creation lifecycle.
type QueueIO struct {
	Read  func(context.Context, int) (uint32, error)
	Write func(context.Context, int, uint32) error
}

// ObserveQueue brackets the indexed read with the adapter's identity witness.
// A missing attribute is unknown, not zero; absence is not a live interface.
func (q QueueIO) ObserveQueue(ctx context.Context, expected backend.LocalActivation, observe func(context.Context) (backend.LocalActivation, error)) (uint32, error) {
	if q.Read == nil || expected.IfIndex <= 0 || (expected.State != "up" && expected.State != "down") {
		return 0, fmt.Errorf("TX queue interface generation is unverified")
	}
	check := func(stage string) error {
		got, err := observe(ctx)
		if err != nil || got != expected {
			reason := "interface_generation_changed"
			if err != nil {
				reason = "owner_observation_failed"
			}
			return stlerr.WithInitiatingFailure(errors.Join(fmt.Errorf("TX queue interface generation changed: %w", backend.ErrIndeterminateHostEffect), err), stage, reason)
		}
		return nil
	}
	if err := check("tx_queue_owner_before_read"); err != nil {
		return 0, err
	}
	value, readErr := q.Read(ctx, expected.IfIndex)
	// An unavailable kernel attribute does not establish that the original
	// interface survived the read. Preserve both causes if it did not.
	generationErr := check("tx_queue_owner_after_read")
	if readErr != nil {
		readErr = stlerr.WithInitiatingFailure(fmt.Errorf("TX queue readback unavailable: %w", readErr), "tx_queue_read", "readback_unavailable")
	}
	if err := errors.Join(readErr, generationErr); err != nil {
		return 0, err
	}
	return value, nil
}

// Apply is shared by retained-interface adapters. Unmanaged means no further
// writes, never resetting the kernel's existing value or guessing a default.
func (q QueueIO) Apply(ctx context.Context, policy domain.TXQueuePolicy, expected backend.LocalActivation, observe func(context.Context) (backend.LocalActivation, error)) (backend.Rollback, bool, error) {
	if err := policy.Validate(); err != nil {
		return nil, false, err
	}
	if !policy.Managed {
		return nil, false, nil
	}
	if q.Write == nil {
		return nil, false, fmt.Errorf("TX queue writer unavailable")
	}
	read := func(c context.Context) (uint32, error) {
		return q.ObserveQueue(c, expected, observe)
	}
	old, err := read(ctx)
	if err != nil {
		return nil, false, err
	}
	return backend.ChangeIndexedSetting(ctx, "TX queue", old, policy.Packets, read,
		func(c context.Context, value uint32) error { return q.Write(c, expected.IfIndex, value) })
}

// CaptureRestore records an effective value before a destructive native
// lifecycle transaction. The returned compensation requires a freshly
// proved restoration by the adapter. It never assumes a reused index is a
// new interface or recomputes the saved policy instead of the prior value.
func (q QueueIO) CaptureRestore(ctx context.Context, original backend.LocalActivation, observe func(context.Context) (backend.LocalActivation, error)) (func(context.Context, int) error, error) {
	value, err := q.ObserveQueue(ctx, original, observe)
	if err != nil {
		return nil, err
	}
	return func(c context.Context, verifiedIndex int) error {
		restored, err := observe(c)
		if err != nil || restored.IfIndex != verifiedIndex || verifiedIndex <= 0 || restored.State != original.State {
			return errors.Join(fmt.Errorf("TX queue restoration identity unverified: %w", backend.ErrIndeterminateHostEffect), err)
		}
		if verifiedIndex == original.IfIndex {
			current, err := q.ObserveQueue(c, restored, observe)
			if err != nil || current != value {
				return errors.Join(fmt.Errorf("original TX queue changed unexpectedly: %w", backend.ErrIndeterminateHostEffect), err)
			}
			return nil
		}
		_, _, err = q.Apply(c, domain.TXQueuePolicy{Managed: true, Packets: value}, restored, observe)
		return err
	}, nil
}
