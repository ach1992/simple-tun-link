package l2tpv3

import (
	"context"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

type DiagnosticState struct {
	Interface     string               `json:"interface"`
	IfIndex       int                  `json:"ifindex"`
	Encapsulation domain.Encapsulation `json:"encapsulation"`
	linux.InterfaceCounters
}

func (b *Backend) Capability(ctx context.Context, l domain.Link) (linux.CapabilityStatus, error) {
	if err := validLink(l); err != nil {
		return linux.CapabilityStatus{}, err
	}
	if _, err := b.runner.Run(ctx, b.ip, "-json", "l2tp", "show", "tunnel"); err != nil {
		if ctx.Err() != nil {
			return linux.CapabilityStatus{}, ctx.Err()
		}
		if b.moduleProbe(ctx, "l2tp_ip") || b.moduleProbe(ctx, "l2tp_eth") {
			return linux.CapabilityStatus{Reason: "L2TPv3 kernel modules are loadable but not active", ReasonCode: "kernel_module_not_loaded"}, nil
		}
		return linux.CapabilityStatus{Reason: "L2TPv3 Direct-IP kernel/netlink query unavailable", ReasonCode: "l2tpv3_probe_unconfirmed"}, nil
	}
	if _, err := b.runner.Run(ctx, b.ip, "-json", "l2tp", "show", "session"); err != nil {
		return linux.CapabilityStatus{Reason: "L2TPv3 session kernel query unavailable", ReasonCode: "l2tpv3_session_probe_unconfirmed"}, nil
	}
	return linux.CapabilityStatus{Available: true}, nil
}
func (b *Backend) inspectOperational(ctx context.Context, l domain.Link) (observation, error) {
	raw, err := b.Inspect(ctx, l)
	if err != nil {
		return observation{}, err
	}
	o := raw.(observation)
	if !o.matches(l) {
		return observation{}, fmt.Errorf("L2TPv3 exact owned kernel state or peer neighbor not verified")
	}
	return o, ctx.Err()
}
func (b *Backend) DiagnosticState(ctx context.Context, l domain.Link) (DiagnosticState, error) {
	o, err := b.inspectOperational(ctx, l)
	if err != nil {
		return DiagnosticState{}, err
	}
	counters, err := linux.ObserveLinkCounters(ctx, b.runner, b.ip, "-statistics", o.id.name, o.iface.IfIndex, func() error {
		current, err := b.inspectOperational(ctx, l)
		if err != nil {
			return err
		}
		if current.iface.IfIndex != o.iface.IfIndex {
			return fmt.Errorf("L2TPv3 interface changed during counter observation")
		}
		return nil
	})
	if err != nil {
		return DiagnosticState{}, err
	}
	return DiagnosticState{Interface: o.id.name, IfIndex: o.iface.IfIndex, Encapsulation: l.Encapsulation, InterfaceCounters: counters}, nil
}
