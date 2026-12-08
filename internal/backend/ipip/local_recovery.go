package ipip

import (
	"context"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

func (b *Backend) ObserveLocalRecovery(ctx context.Context, link domain.Link) (backend.LocalRecoverySnapshot, error) {
	if link.Backend != b.Kind() {
		return backend.LocalRecoverySnapshot{}, fmt.Errorf("wrong backend for recovery observation")
	}
	raw, err := b.Inspect(ctx, link)
	if err != nil {
		return backend.LocalRecoverySnapshot{}, err
	}
	o := raw.(observation)
	firewall, err := b.firewall.ObserveOwnedInbound(ctx, link.ID, false)
	if err != nil {
		return backend.LocalRecoverySnapshot{}, err
	}
	port, err := UDPPort(link)
	if err != nil {
		return backend.LocalRecoverySnapshot{}, err
	}
	var mappings []linux.FOUMapping
	if link.Encapsulation == domain.EncapFOU || link.Encapsulation == domain.EncapGUE {
		for _, m := range o.Mappings {
			if m.Port == port {
				mappings = append(mappings, m)
			}
		}
	}
	target := o.Target
	index := target.IfIndex
	target.IfIndex = 0
	name, err := InterfaceName(link.ID)
	if err != nil {
		return backend.LocalRecoverySnapshot{}, err
	}
	if !target.Exists {
		if err := linux.VerifyLocalInterfaceVacancy(ctx, b.runner, b.ipBinary, name, link.ID, 0); err != nil {
			return backend.LocalRecoverySnapshot{}, err
		}
	} else if target.Owner != link.ID {
		return backend.LocalRecoverySnapshot{}, fmt.Errorf("recovery target owner differs")
	}
	for _, sibling := range o.Links {
		if sibling.Owner == link.ID && sibling.Name != name {
			return backend.LocalRecoverySnapshot{}, fmt.Errorf("duplicate or renamed recovery owner")
		}
	}
	vacant := !target.Exists && !firewall.Present && len(mappings) == 0
	return backend.MakeLocalRecoverySnapshot(vacant, index, struct {
		Target   observedLink
		Firewall linux.InboundFirewallObservation
		Mappings []linux.FOUMapping
	}{target, firewall, mappings})
}
