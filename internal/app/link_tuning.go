package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// applyKernelQueue runs under the existing Engine resource locks, after the
// backend verified the intended interface. No separate host lifecycle, peer
// mutation or name-based lookup is authorized by the queue policy.
func (e *Engine) applyKernelQueue(ctx context.Context, req backend.Request, policy domain.TXQueuePolicy, impl backend.Backend,
	before, verified backend.Observation, claims []domain.ResourceClaim) (backend.Rollback, bool, error) {
	witness, ok := verified.(interface {
		LocalActivation() backend.LocalActivation
	})
	observer, observable := impl.(backend.LocalActivationObserver)
	if !ok || !observable {
		return nil, false, fmt.Errorf("verified local TX queue ownership witness unavailable")
	}
	expected := witness.LocalActivation()
	observe := func(c context.Context) (backend.LocalActivation, error) {
		// A managed Ensure may have just recreated the original in a
		// positively verified new kernel boot. The committed-activation
		// observer deliberately refuses that transition's old extinction
		// witness. Reuse the full post-Ensure verifier instead, retaining
		// the exact scoped helper/material checks and expected ifindex.
		if req.Operation == backend.OperationEnsure &&
			(req.Link.Backend == domain.BackendWireGuardWSS || req.Link.Backend == domain.BackendWireGuardQUIC) {
			raw, err := impl.Verify(c, req)
			if err != nil {
				return backend.LocalActivation{}, err
			}
			current, ok := raw.(interface {
				LocalActivation() backend.LocalActivation
			})
			if !ok {
				return backend.LocalActivation{}, fmt.Errorf("managed provider verification lacks local activation")
			}
			return current.LocalActivation(), nil
		}
		if req.Operation == backend.OperationPause && expected.State == "absent" {
			return observer.ObserveLocalActivation(c, req.Link, claims)
		}
		if queueObserver, ok := impl.(backend.LocalQueueObserver); ok {
			return queueObserver.ObserveLocalQueue(c, req.Link, claims)
		}
		return observer.ObserveLocalActivation(c, req.Link, claims)
	}
	// An intentionally paused, absent Link can save policy for its next
	// explicit Resume; it must not provision a new interface just to tune it.
	if req.Operation == backend.OperationPause && expected.State == "absent" && expected.IfIndex == 0 {
		actual, err := observe(ctx)
		if err != nil || actual != expected {
			return nil, false, errors.Join(backend.ErrIndeterminateHostEffect, err)
		}
		return nil, false, nil
	}
	if req.Operation == backend.OperationEnsure && expected.State != "up" ||
		req.Operation == backend.OperationPause && expected.State != "down" {
		return nil, false, fmt.Errorf("TX queue target does not match requested local lifecycle")
	}
	if req.EditTXQueue {
		// A local policy edit never authorizes substituting a different
		// existing interface generation. A genuinely absent Link can be
		// repaired by the canonical backend Ensure, not by this writer.
		if previous, ok := before.(interface {
			LocalActivation() backend.LocalActivation
		}); ok {
			original := previous.LocalActivation()
			if original.IfIndex > 0 && original.IfIndex != expected.IfIndex {
				return nil, false, fmt.Errorf("local TX queue original interface changed: %w", backend.ErrIndeterminateHostEffect)
			}
		}
	}
	return e.queueIO.Apply(ctx, policy, expected, observe)
}

func (e *Engine) captureNativeRemoveTuning(ctx context.Context, req backend.Request, impl backend.Backend,
	observed backend.Observation, originalIndex int, claims []domain.ResourceClaim) (func(context.Context, int) error, error) {
	link := req.Link
	var restores []func(context.Context, int) error
	if link.MTU.Mode == domain.MTUManual || link.MTU.Mode == domain.MTUAuto {
		manager, ok := e.mtuManager.(interface {
			CaptureNativeRemove(context.Context, domain.Link, int, []domain.ResourceClaim) (func(context.Context, int) error, error)
		})
		if !ok {
			return nil, stlerr.New(stlerr.CodeUnsupported, "managed_mtu_remove", string(link.ID),
				string(link.Backend), "managed native Remove compensation is unavailable")
		}
		restore, err := manager.CaptureNativeRemove(ctx, link, originalIndex, claims)
		if err != nil {
			return nil, contextualize(err, stlerr.CodeValidate, "managed_mtu_remove",
				link, "cannot pin committed native MTU before Remove")
		}
		if restore == nil {
			return nil, stlerr.New(stlerr.CodeUnsupported, "managed_mtu_remove", string(link.ID),
				string(link.Backend), "managed MTU Remove capture returned no compensation")
		}
		restores = append(restores, restore)
	}
	if link.TXQueue.Managed {
		witness, ok := observed.(interface {
			LocalActivation() backend.LocalActivation
		})
		observer, observable := impl.(backend.LocalActivationObserver)
		if !ok || !observable || witness.LocalActivation().IfIndex != originalIndex {
			return nil, fmt.Errorf("managed native Remove TX queue witness is unavailable")
		}
		restore, err := e.queueIO.CaptureRestore(ctx, witness.LocalActivation(), func(c context.Context) (backend.LocalActivation, error) {
			return observer.ObserveLocalActivation(c, link, claims)
		})
		if err != nil {
			return nil, contextualize(err, stlerr.CodeValidate, "managed_tx_queue_remove", link, "cannot pin committed native TX queue before Remove")
		}
		restores = append(restores, restore)
	}
	return func(c context.Context, index int) error {
		for _, restore := range restores {
			if err := restore(c, index); err != nil {
				return err
			}
		}
		return nil
	}, nil
}
