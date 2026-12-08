//go:build linux

package spoofhost

import (
	"context"
	"errors"
	"fmt"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// The systemd/TUN effect is independent of the ingress rule transaction.
// These callbacks reuse the existing exact host observations; no second
// helper manager, state store, or background recovery service is introduced.
type helperLifecycle struct {
	observe func(context.Context, domain.Link) (spoofbackend.HostObservation, error)
	start   func(context.Context, domain.Link, bool) error
	stop    func(context.Context, domain.Link, spoofbackend.HostObservation) error
}

func helperVacant(o spoofbackend.HostObservation) bool {
	return !o.UnitExists && !o.UnitActive && !o.InterfaceExists
}
func helperOwned(o spoofbackend.HostObservation) bool {
	return o.UnitExists && o.UnitOwned && (!o.InterfaceExists || o.InterfaceOwned)
}
func sameHelper(a, b spoofbackend.HostObservation) bool {
	return a.UnitExists == b.UnitExists && a.UnitOwned == b.UnitOwned && a.UnitActive == b.UnitActive &&
		a.HelperPID == b.HelperPID && a.HelperInvocationID == b.HelperInvocationID && a.InterfaceExists == b.InterfaceExists && a.InterfaceOwned == b.InterfaceOwned &&
		a.InterfaceIndex == b.InterfaceIndex && a.AddressReady == b.AddressReady && a.PeerRoute == b.PeerRoute && a.RuntimeReady == b.RuntimeReady
}
func helperUncertain(link domain.Link, detail string, cause error) error {
	return stlerr.Wrap(stlerr.CodeRollback, "spoof_runtime", string(link.ID), "spoof", detail, errors.Join(cause, core.ErrIndeterminateHostEffect))
}

// waitVacant verifies absence after a completed systemd job. A
// replacement or orphan is never a reason to issue another stop.
func (h helperLifecycle) waitVacant(ctx context.Context, link domain.Link) (spoofbackend.HostObservation, error) {
	for i := 0; i < 40; i++ {
		o, err := h.observe(ctx, link)
		if err != nil {
			return o, err
		}
		if helperVacant(o) {
			return o, nil
		}
		if o.UnitExists && !o.UnitOwned || o.InterfaceExists && !o.InterfaceOwned {
			return o, errors.New("unverified helper/TUN appeared after stop")
		}
		select {
		case <-ctx.Done():
			return o, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return spoofbackend.HostObservation{}, errors.New("helper/TUN vacancy not established")
}

func (h helperLifecycle) startOwned(ctx context.Context, link domain.Link, before spoofbackend.HostObservation) (spoofbackend.HostObservation, core.Rollback, error) {
	if before.InterfaceExists || before.UnitExists && !before.UnitOwned || before.UnitActive {
		return spoofbackend.HostObservation{}, nil, errors.New("Spoof foreign/partial helper cannot be adopted")
	}
	// Only a successful dispatch followed by a positive invocation observation
	// establishes a generation for this in-process compensation. A lost ACK
	// plus deterministic owner markers alone cannot distinguish a replacement.
	var started spoofbackend.HostObservation
	undo := func(c context.Context) error {
		now, err := h.observe(c, link)
		if err != nil {
			return helperUncertain(link, "cannot inspect started helper before rollback", err)
		}
		if sameHelper(before, now) {
			return nil
		}
		if helperVacant(now) {
			if helperVacant(before) {
				return nil
			}
			return helperUncertain(link, "prior inactive helper definition was not restored", nil)
		}
		if !helperOwned(now) || started.HelperInvocationID == "" ||
			now.HelperInvocationID != started.HelperInvocationID || now.HelperPID != started.HelperPID ||
			(started.InterfaceExists && (!now.InterfaceExists || now.InterfaceIndex != started.InterfaceIndex)) {
			return helperUncertain(link, "started helper/TUN generation uncertain", nil)
		}
		if err := h.stop(c, link, now); err != nil {
			return helperUncertain(link, "started helper stop job outcome uncertain", err)
		}
		_, err = h.waitVacant(c, link)
		if err != nil {
			return helperUncertain(link, "started helper rollback did not prove vacancy", err)
		}
		if before.UnitExists {
			return helperUncertain(link, "prior inactive helper definition was not restored", nil)
		}
		return nil
	}
	// A failed command can leave a queued systemd job. A momentary vacant
	// or unchanged observation is not a completed-job acknowledgement.
	if err := h.start(ctx, link, before.UnitExists); err != nil {
		return spoofbackend.HostObservation{}, nil, helperUncertain(link, "Spoof start job outcome uncertain", err)
	}
	for i := 0; i < 50; i++ {
		now, err := h.observe(ctx, link)
		if err != nil {
			return started, undo, err
		}
		if helperOwned(now) && now.UnitActive && now.HelperInvocationID != "" {
			if started.HelperInvocationID != "" && (started.HelperInvocationID != now.HelperInvocationID || started.HelperPID != now.HelperPID ||
				(started.InterfaceExists && (!now.InterfaceExists || now.InterfaceIndex != started.InterfaceIndex))) {
				return started, nil, helperUncertain(link, "helper generation changed during start", nil)
			}
			started = now
			if now.RuntimeReady {
				return started, undo, nil
			}
		}
		if now.UnitExists && !now.UnitOwned || now.InterfaceExists && !now.InterfaceOwned && !(now.UnitOwned && now.UnitActive) {
			return started, nil, helperUncertain(link, "helper ownership changed during start", nil)
		}
		select {
		case <-ctx.Done():
			return started, undo, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return started, undo, errors.New("Spoof helper did not produce owned TUN/route locally; peer reachability is not required")
}

func (h helperLifecycle) stopOwned(ctx context.Context, link domain.Link, before spoofbackend.HostObservation) (core.Rollback, error) {
	if !helperOwned(before) {
		return nil, errors.New("original helper/TUN ownership unverified")
	}
	// Compensate a completed stop only. Recovery compares against the
	// prior exact observed generation, not just the unit name.
	undo := func(c context.Context) error {
		now, err := h.observe(c, link)
		if err != nil {
			return helperUncertain(link, "cannot inspect stopped helper during compensation", err)
		}
		if sameHelper(before, now) {
			return nil
		}
		if !helperVacant(now) {
			return helperUncertain(link, "original helper changed during stop", nil)
		}
		if !before.UnitActive {
			return helperUncertain(link, "cannot restore inactive original transient unit by starting traffic", nil)
		}
		_, rollback, err := h.startOwned(c, link, now)
		if err != nil {
			if rollback != nil {
				err = errors.Join(err, rollback(c))
			}
			return helperUncertain(link, "original helper reconstruction failed", err)
		}
		return nil
	}
	current, err := h.observe(ctx, link)
	if err != nil || !sameHelper(before, current) {
		return nil, helperUncertain(link, "original helper changed before stop dispatch", err)
	}
	if err := h.stop(ctx, link, current); err != nil {
		return nil, helperUncertain(link, "Spoof stop job outcome uncertain", err)
	}
	if _, err := h.waitVacant(ctx, link); err != nil {
		return undo, fmt.Errorf("Spoof stop vacancy unverified: %w", err)
	}
	return undo, nil
}
