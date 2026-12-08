package wireguard

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

// DiagnosticState contains only public WireGuard identity, handshake age input,
// and byte counters. Neither private keys nor preshared keys are inspected.
type DiagnosticState struct {
	AllowedIPs             []string `json:"allowed_ips,omitempty"`
	ObservedPeerEndpoint   string   `json:"observed_peer_endpoint,omitempty"`
	ObservedLocalKeepalive *uint16  `json:"observed_local_keepalive,omitempty"`
	Interface              string   `json:"interface"`
	IfIndex                int      `json:"ifindex"`
	LocalPublicKey         string   `json:"local_public_key"`
	PeerPublicKey          string   `json:"peer_public_key"`
	ListenPort             uint16   `json:"listen_port"`
	LatestHandshakeUnix    int64    `json:"latest_handshake_unix"`
	RXBytes                uint64   `json:"rx_bytes"`
	TXBytes                uint64   `json:"tx_bytes"`
}

// DiagnosticState is read-only. An observed interface must match its exact
// Link ownership/public configuration before exposing any counter readings.
func (b *Backend) DiagnosticState(ctx context.Context, link domain.Link) (DiagnosticState, error) {
	if err := validateLink(link); err != nil {
		return DiagnosticState{}, err
	}
	observed, err := b.Inspect(ctx, link)
	if err != nil {
		return DiagnosticState{}, err
	}
	name, _ := InterfaceName(link.ID)
	target := observed.(observation).Target
	if !target.matches(link, name) {
		return DiagnosticState{}, fmt.Errorf("WireGuard interface identity/configuration is not verified")
	}
	if link.Backend == domain.BackendWireGuardQUIC || link.Backend == domain.BackendWireGuardWSS {
		if err := b.requireCompleteWSSOriginal(ctx, link, target, name); err != nil {
			return DiagnosticState{}, err
		}
	}
	return b.readPublicDiagnostic(ctx, link, target, name)
}

func (b *Backend) readPublicDiagnostic(ctx context.Context, link domain.Link, target observedLink, name string) (DiagnosticState, error) {
	read := func(field string) (string, error) {
		result, err := b.runner.Run(ctx, b.wgBinary, "show", name, field)
		if err != nil {
			return "", fmt.Errorf("cannot read WireGuard public %s status", field)
		}
		return strings.TrimSpace(string(result.Stdout)), nil
	}
	handshake, err := read("latest-handshakes")
	if err != nil {
		return DiagnosticState{}, err
	}
	fields := strings.Fields(handshake)
	if len(fields) != 2 || fields[0] != link.WireGuard.PeerPublicKey {
		return DiagnosticState{}, fmt.Errorf("WireGuard handshake identity mismatch")
	}
	latest, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || latest < 0 {
		return DiagnosticState{}, fmt.Errorf("invalid WireGuard handshake timestamp")
	}
	transfer, err := read("transfer")
	if err != nil {
		return DiagnosticState{}, err
	}
	counts := strings.Fields(transfer)
	if len(counts) != 3 || counts[0] != link.WireGuard.PeerPublicKey {
		return DiagnosticState{}, fmt.Errorf("WireGuard counter identity mismatch")
	}
	rx, err := strconv.ParseUint(counts[1], 10, 64)
	if err != nil {
		return DiagnosticState{}, fmt.Errorf("invalid WireGuard received byte count")
	}
	tx, err := strconv.ParseUint(counts[2], 10, 64)
	if err != nil {
		return DiagnosticState{}, fmt.Errorf("invalid WireGuard transmitted byte count")
	}
	endpoint := ""
	if addr, err := netip.ParseAddrPort(target.Endpoint); err == nil {
		endpoint = addr.String() // roaming observation, not saved underlay
	}
	allowed := strings.Split(target.AllowedIPs, ",")
	keepalive := target.Keepalive
	return DiagnosticState{Interface: name, IfIndex: target.IfIndex,
		AllowedIPs: allowed, ObservedPeerEndpoint: endpoint, ObservedLocalKeepalive: &keepalive,
		LocalPublicKey: link.WireGuard.LocalPublicKey, PeerPublicKey: link.WireGuard.PeerPublicKey,
		ListenPort: target.ListenPort, LatestHandshakeUnix: latest, RXBytes: rx, TXBytes: tx}, nil
}

// WSSDiagnostic uses the same exact original-ownership verifier as lifecycle,
// not a name-only CLI inventory. The helper and guard remain separate facts.
func (b *Backend) WSSDiagnostic(ctx context.Context, link domain.Link) (core.ManagedWGDiagnostic, error) {
	if b.wssHost == nil || link.Backend != domain.BackendWireGuardWSS {
		return core.ManagedWGDiagnostic{}, fmt.Errorf("managed WSS host unavailable")
	}
	return b.managedDiagnostic(ctx, link)
}

func (b *Backend) managedDiagnostic(ctx context.Context, link domain.Link) (core.ManagedWGDiagnostic, error) {
	if err := validateLink(link); err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	o, err := b.Inspect(ctx, link)
	if err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	obs := o.(observation)
	name, _ := InterfaceName(link.ID)
	d := core.ManagedWGDiagnostic{Interface: name, IfIndex: obs.Target.IfIndex, KernelPresent: obs.Target.Exists, GuardActive: obs.GuardPresent, HelperActive: obs.HelperPresent, HelperLoaded: obs.HelperLoaded}
	if !obs.Target.Exists {
		return d, nil
	}
	if err := b.requireCompleteWSSOriginal(ctx, link, obs.Target, name); err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	if !obs.Target.Up && link.Backend == domain.BackendWireGuardQUIC {
		return d, nil
	}
	wg, err := b.readPublicDiagnostic(ctx, link, obs.Target, name)
	if err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	after, err := b.Inspect(ctx, link)
	if err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	verified := after.(observation)
	if err := b.requireCompleteWSSOriginal(ctx, link, verified.Target, name); err != nil || verified.Target.IfIndex != obs.Target.IfIndex || verified.Target.Up != obs.Target.Up {
		return core.ManagedWGDiagnostic{}, fmt.Errorf("managed WireGuard original changed during diagnostic observation")
	}
	d.GuardActive, d.HelperActive, d.HelperLoaded = verified.GuardPresent, verified.HelperPresent, verified.HelperLoaded
	d.LatestHandshakeUnix, d.RXBytes, d.TXBytes = wg.LatestHandshakeUnix, &wg.RXBytes, &wg.TXBytes
	return d, nil
}
