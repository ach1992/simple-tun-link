package l2tpv3

import (
	"context"
	"fmt"
	"net/netip"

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
	rule, present, err := b.firewall.FindOwnedInbound(ctx, link.ID, false)
	if err != nil {
		return backend.LocalRecoverySnapshot{}, err
	}
	if !o.uniqueOwner() {
		return backend.LocalRecoverySnapshot{}, fmt.Errorf("L2TPv3 recovery owner is not unique")
	}
	var sessions []session
	for _, s := range o.sessions {
		if s.SessionID == o.id.session || s.TunnelID == o.id.tunnel {
			sessions = append(sessions, s)
		}
	}
	var target *iface
	index := 0
	if o.iface != nil {
		if !o.interfaceOwned(link) {
			return backend.LocalRecoverySnapshot{}, fmt.Errorf("L2TPv3 recovery interface owner differs")
		}
		copy := *o.iface
		index = copy.IfIndex
		copy.IfIndex = 0
		// The runtime carrier flags may vary without changing local admin intent.
		copy.Flags = nil
		if slicesUp(o.iface.Flags) {
			copy.Flags = []string{"UP"}
		}
		target = &copy
	} else if err := linux.VerifyLocalInterfaceVacancy(ctx, b.runner, b.ip, o.id.name, link.ID, 0); err != nil {
		return backend.LocalRecoverySnapshot{}, err
	}
	return backend.MakeLocalRecoverySnapshot(kernelIdentityVacant(o) && !present, index, struct {
		Target          *iface
		Tunnel          *tunnel
		Sessions        []session
		Addresses       []netip.Prefix
		ForeignAddress  bool
		Neighbors       []neighbor
		Firewall        linux.InboundFirewallRule
		FirewallPresent bool
	}{target, o.tunnel, sessions, o.addresses, o.foreignAddress, o.neighbors, rule, present})
}
