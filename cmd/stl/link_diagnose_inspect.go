package main

import (
	"context"

	"github.com/ach1992/simple-tun-link/internal/backend"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// linkDiagnostic is the one shared, read-only measurement projection used by
// both per-Link diagnose and the all-Link operator health center. It contains
// no raw command stdout, credentials, display name or foreign interface dump.
type linkDiagnostic struct {
	report interface{ Summary() string }
	// interfaceIndex is the backend-verified private interface, not a name lookup.
	interfaceIndex int
	mtu            diagnostics.MTUResult
	quality        diagnostics.QualityResult
	rx, tx         uint64
	counterUnit    string
	handshakeUTC   *int64
}

// inspectLinkDiagnostic has no mutation-capable backend method in its
// interface. Backends must prove Link identity before the bounded probe
// algorithm can emit traffic toward the requested peer Link Address.
func inspectLinkDiagnostic(ctx context.Context, link domain.Link, options runtimeOptions, manualMTU int, sampleInner bool) (linkDiagnostic, error) {
	if err := ctx.Err(); err != nil {
		return linkDiagnostic{}, err
	}

	var selected backend.Backend
	for _, impl := range options.backends {
		if impl != nil && impl.Kind() == link.Backend {
			selected = impl
			break
		}
	}
	if selected == nil && link.Backend != domain.BackendWireGuardWSS && link.Backend != domain.BackendWireGuardQUIC {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(link.ID), string(link.Backend),
			"diagnostic backend is unavailable")
	}
	runner := options.probeRunner
	if runner == nil {
		runner = linux.ExecRunner{}
	}
	switch link.Backend {
	case domain.BackendIPsec:
		inspector, ok := selected.(*ipsecbackend.OperationalBackend)
		if !ok {
			return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose",
				string(link.ID), "ipsec", "IPsec runtime is not registered")
		}
		measured, err := diagnostics.ObserveIPsec(ctx, link, inspector, runner, manualMTU)
		if err != nil {
			return linkDiagnostic{}, err
		}
		return ipsecHealthProjection(measured), nil
	case domain.BackendGRE:
		inspector, ok := selected.(diagnostics.GREInspector)
		if !ok {
			return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(link.ID), string(link.Backend),
				"GRE diagnostic backend is unavailable")
		}
		m, err := diagnostics.ObserveGRE(ctx, link, inspector, runner, manualMTU)
		if err != nil {
			return linkDiagnostic{}, err
		}
		return nativePacketHealthProjection(linkDiagnostic{report: m, interfaceIndex: m.State.IfIndex, mtu: m.MTU, quality: m.Quality}, m.State.InterfaceCounters), nil
	case domain.BackendIPIP:
		inspector, ok := selected.(diagnostics.IPIPInspector)
		if !ok {
			return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(link.ID), string(link.Backend),
				"IPIP diagnostic backend is unavailable")
		}
		m, err := diagnostics.ObserveIPIP(ctx, link, inspector, runner, manualMTU)
		if err != nil {
			return linkDiagnostic{}, err
		}
		return nativePacketHealthProjection(linkDiagnostic{report: m, interfaceIndex: m.State.IfIndex, mtu: m.MTU, quality: m.Quality}, m.State.InterfaceCounters), nil
	case domain.BackendL2TPv3:
		inspector, ok := selected.(diagnostics.L2TPv3Inspector)
		if !ok {
			return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(link.ID), string(link.Backend),
				"L2TPv3 diagnostic backend is unavailable")
		}
		m, err := diagnostics.ObserveL2TPv3(ctx, link, inspector, runner, manualMTU)
		if err != nil {
			return linkDiagnostic{}, err
		}
		return nativePacketHealthProjection(linkDiagnostic{report: m, interfaceIndex: m.State.IfIndex, mtu: m.MTU, quality: m.Quality}, m.State.InterfaceCounters), nil
	case domain.BackendWireGuard:
		inspector, ok := selected.(diagnostics.WireGuardInspector)
		if !ok {
			return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(link.ID), string(link.Backend),
				"WireGuard diagnostic backend is unavailable")
		}
		m, err := diagnostics.ObserveWireGuard(ctx, link, inspector, runner, manualMTU)
		if err != nil {
			return linkDiagnostic{}, err
		}
		return wireGuardHealthProjection(linkDiagnostic{report: m, interfaceIndex: m.State.IfIndex, mtu: m.MTU, quality: m.Quality}, m.State.RXBytes, m.State.TXBytes, m.State.LatestHandshakeUnix), nil
	case domain.BackendSpoof:
		return inspectSpoofQuality(ctx, link, options, sampleInner)
	case domain.BackendMASQUE:
		return inspectMASQUEQuality(ctx, link, options, sampleInner)
	case domain.BackendWireGuardWSS:
		return inspectWSSQuality(ctx, link, options, sampleInner)
	case domain.BackendWireGuardQUIC:
		return inspectQUICQuality(ctx, link, options, sampleInner)
	default:
		return linkDiagnostic{}, stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(link.ID), string(link.Backend),
			"active diagnosis is not implemented for this backend")
	}
}

// ipsecHealthProjection includes counters only when a real, exact-owner
// XFRM interface stats64 observation supplied both fields and a packet unit.
// A verified SA or ICMP response alone must never fabricate an RX/TX zero.
func ipsecHealthProjection(measured diagnostics.IPsecReport) linkDiagnostic {
	result := linkDiagnostic{report: measured, interfaceIndex: measured.State.IfIndex, mtu: measured.MTU, quality: measured.Quality}
	state := measured.State
	if state.RXPackets != nil && state.TXPackets != nil && state.CounterUnit == "packets" {
		result.rx, result.tx, result.counterUnit = *state.RXPackets, *state.TXPackets, "packets"
	}
	return result
}

func nativePacketHealthProjection(result linkDiagnostic, counters linux.InterfaceCounters) linkDiagnostic {
	if rx, tx, ok := counters.PacketPair(); ok {
		result.rx, result.tx, result.counterUnit = rx, tx, "packets"
	}
	return result
}

func wireGuardHealthProjection(result linkDiagnostic, rx, tx *uint64, handshake *int64) linkDiagnostic {
	if a, b, ok := (linux.InterfaceCounters{RXBytes: rx, TXBytes: tx}).BytePair(); ok {
		result.rx, result.tx, result.counterUnit = a, b, "bytes"
	}
	result.handshakeUTC = handshake
	return result
}
