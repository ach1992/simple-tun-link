package wireguard

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// DiagnosticState contains only public WireGuard identity, handshake age input,
// and byte counters. Secret-bearing material is never returned; managed
// original verification retains its protected PSK-absence witness.
type DiagnosticState struct {
	AllowedIPs             []string `json:"allowed_ips,omitempty"`
	ObservedPeerEndpoint   string   `json:"observed_peer_endpoint,omitempty"`
	ObservedLocalKeepalive *uint16  `json:"observed_local_keepalive,omitempty"`
	Interface              string   `json:"interface"`
	IfIndex                int      `json:"ifindex"`
	LocalPublicKey         string   `json:"local_public_key"`
	PeerPublicKey          string   `json:"peer_public_key"`
	ListenPort             uint16   `json:"listen_port"`
	LatestHandshakeUnix    *int64   `json:"latest_handshake_unix,omitempty"`
	RXBytes                *uint64  `json:"rx_bytes,omitempty"`
	TXBytes                *uint64  `json:"tx_bytes,omitempty"`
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
	d, err := b.readPublicDiagnostic(ctx, link, target, name)
	if err != nil {
		return DiagnosticState{}, err
	}
	if d.LatestHandshakeUnix == nil || d.RXBytes == nil || d.TXBytes == nil {
		// A failed supplementary read is not proof that the original still
		// exists. Reuse canonical inspection, not the failed telemetry source.
		after, err := b.Inspect(ctx, link)
		if err != nil {
			return DiagnosticState{}, err
		}
		current := after.(observation).Target
		if current.IfIndex != target.IfIndex || !current.matches(link, name) {
			return DiagnosticState{}, fmt.Errorf("WireGuard original changed during diagnostic observation")
		}
		if link.Backend == domain.BackendWireGuardWSS || link.Backend == domain.BackendWireGuardQUIC {
			if err := b.requireCompleteWSSOriginal(ctx, link, current, name); err != nil {
				return DiagnosticState{}, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return DiagnosticState{}, err
	}
	return d, nil
}

// readPeerTelemetry checks every returned peer identity, even if its metric
// is missing. An unavailable command is optional; an interrupted operation
// or a contradictory peer inventory is not.
func (b *Backend) readPeerTelemetry(ctx context.Context, link domain.Link, name, field string, width int) ([]string, error) {
	result, err := b.runner.Run(ctx, b.wgBinary, "show", name, field)
	if interrupted := linux.SupplementaryReadInterruption(ctx, err); interrupted != nil {
		return nil, interrupted
	}
	if err != nil {
		return nil, nil
	}
	lines := strings.Split(strings.TrimSpace(string(result.Stdout)), "\n")
	fields := strings.Fields(lines[0])
	if len(lines) != 1 || len(fields) == 0 || fields[0] != link.WireGuard.PeerPublicKey || len(fields) > width+1 {
		return nil, fmt.Errorf("WireGuard %s peer identity mismatch", field)
	}
	return fields[1:], nil
}

func (b *Backend) readPublicDiagnostic(ctx context.Context, link domain.Link, target observedLink, name string) (DiagnosticState, error) {
	handshake, err := b.readPeerTelemetry(ctx, link, name, "latest-handshakes", 1)
	if err != nil {
		return DiagnosticState{}, err
	}
	var latest *int64
	if len(handshake) == 1 {
		v, err := strconv.ParseInt(handshake[0], 10, 64)
		if err == nil {
			if v < 0 {
				return DiagnosticState{}, fmt.Errorf("invalid WireGuard handshake timestamp")
			}
			latest = &v
		}
	}
	transfer, err := b.readPeerTelemetry(ctx, link, name, "transfer", 2)
	if err != nil {
		return DiagnosticState{}, err
	}
	read := func(i int) *uint64 {
		if i >= len(transfer) {
			return nil
		}
		v, err := strconv.ParseUint(transfer[i], 10, 64)
		if err != nil {
			return nil
		}
		return &v
	}
	rx, tx := read(0), read(1)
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
		if err := ctx.Err(); err != nil {
			return core.ManagedWGDiagnostic{}, err
		}
		return d, nil
	}
	if err := b.requireCompleteWSSOriginal(ctx, link, obs.Target, name); err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	if !obs.Target.Up && link.Backend == domain.BackendWireGuardQUIC {
		if err := ctx.Err(); err != nil {
			return core.ManagedWGDiagnostic{}, err
		}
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
	if err := b.requireCompleteWSSOriginal(ctx, link, verified.Target, name); err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	if verified.Target.IfIndex != obs.Target.IfIndex || verified.Target.Up != obs.Target.Up {
		return core.ManagedWGDiagnostic{}, fmt.Errorf("managed WireGuard original changed during diagnostic observation")
	}
	d.GuardActive, d.HelperActive, d.HelperLoaded = verified.GuardPresent, verified.HelperPresent, verified.HelperLoaded
	d.LatestHandshakeUnix, d.RXBytes, d.TXBytes = wg.LatestHandshakeUnix, wg.RXBytes, wg.TXBytes
	if err := ctx.Err(); err != nil {
		return core.ManagedWGDiagnostic{}, err
	}
	return d, nil
}
