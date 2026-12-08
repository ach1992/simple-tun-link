package gre

import (
	"context"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// DiagnosticState is the backend-specific, secret-free state/counter view used
// by common diagnostics. It is observational and cannot mutate or repair a Link.
type DiagnosticState struct {
	Interface              string               `json:"interface"`
	IfIndex                int                  `json:"ifindex"`
	Encapsulation          domain.Encapsulation `json:"encapsulation"`
	ReceiveMappingVerified bool                 `json:"receive_mapping_verified,omitempty"`
	linux.InterfaceCounters
}

func (b *Backend) Capability(ctx context.Context, link domain.Link) (linux.CapabilityStatus, error) {
	if err := validateLink(link); err != nil {
		return linux.CapabilityStatus{}, err
	}
	if _, err := b.runner.Run(ctx, b.ipBinary, "-details", "-json", "link", "show", "type", "gre"); err != nil {
		if ctx.Err() != nil {
			return linux.CapabilityStatus{}, ctx.Err()
		}
		if b.moduleProbe(ctx, "ip_gre") {
			return linux.CapabilityStatus{Reason: "kernel module is available on disk but not loaded",
				ReasonCode: "kernel_module_not_loaded"}, nil
		}
		return linux.CapabilityStatus{Reason: "GRE link type is unavailable"}, nil
	}
	if link.Encapsulation == domain.EncapFOU || link.Encapsulation == domain.EncapGUE {
		if _, err := b.inspectFOU(ctx); err != nil {
			if ctx.Err() != nil {
				return linux.CapabilityStatus{}, ctx.Err()
			}
			if stlerr.Public(err).ReasonCode == "kernel_module_not_loaded" {
				return linux.CapabilityStatus{Reason: "FOU kernel module is available on disk but not loaded", ReasonCode: "kernel_module_not_loaded"}, nil
			}
			return linux.CapabilityStatus{Reason: "FOU/GUE receive mapping inventory is unverified", ReasonCode: "fou_receive_mapping_unverified"}, nil
		}
	}
	return linux.CapabilityStatus{Available: true}, nil
}

func (b *Backend) inspectOperational(ctx context.Context, link domain.Link) (observedLink, error) {
	observed, err := b.Inspect(ctx, link)
	if err != nil {
		return observedLink{}, linux.FOUInventoryDiagnosticError(link, err)
	}
	obs := observed.(observation)
	state := obs.Target
	name, err := InterfaceName(link.ID)
	if err != nil {
		return observedLink{}, err
	}
	if !state.matches(link, name) {
		return observedLink{}, fmt.Errorf("GRE Link is not in the requested operational state")
	}
	if err := linux.VerifyObservedFOUReceiveMapping(ctx, link, b.routes, b.runner, obs.Mappings, link.GRE.UDPPort, greProtocol); err != nil {
		return observedLink{}, err
	}
	return state, ctx.Err()
}

func (b *Backend) DiagnosticState(ctx context.Context, link domain.Link) (DiagnosticState, error) {
	state, err := b.inspectOperational(ctx, link)
	if err != nil {
		return DiagnosticState{}, err
	}
	name := state.Name
	counters, err := linux.ObserveLinkCounters(ctx, b.runner, b.ipBinary, "-s", name, state.IfIndex, func() error {
		current, err := b.inspectOperational(ctx, link)
		if err != nil {
			return err
		}
		if current.IfIndex != state.IfIndex {
			return fmt.Errorf("GRE interface changed during counter observation")
		}
		return nil
	})
	if err != nil {
		return DiagnosticState{}, err
	}
	return DiagnosticState{Interface: name, IfIndex: state.IfIndex, Encapsulation: link.Encapsulation,
		ReceiveMappingVerified: link.Encapsulation == domain.EncapFOU || link.Encapsulation == domain.EncapGUE,
		InterfaceCounters:      counters}, nil
}
