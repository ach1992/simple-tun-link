package main

import (
	"context"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// The same exact-origin WSS observer powers local Status and the common
// native-style five-ping command. Unlike a saved Link record, it verifies
// the host's scoped guard, helper, kernel identity, and per-peer counters.
// A superseded or crash-quarantined original MUST NOT be probed.
func trustedWSSObservation(ctx context.Context, link domain.Link, options runtimeOptions) (WSSLinkDiagnostics, linux.Runner, error) {
	if link.Backend != domain.BackendWireGuardWSS {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeInvalid, "wss_health", string(link.ID), "", "not a WSS Link")
	}
	snapshot, err := state.NewFileStore(options.stateRoot).Load(ctx)
	if err != nil {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeInspect, "wss_health", string(link.ID), "", "cannot verify saved WSS identity")
	}
	record, present := snapshot.Find(link.ID)
	if !present || record.Desired != link {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeConflict, "wss_health", string(link.ID), "", "saved WSS identity changed")
	}
	if record.WSSSupersededBy != "" {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeConflict, "wss_health", string(link.ID), "", "original WSS Link is superseded")
	}
	if _, pending := snapshot.FindWSSCrashOperation(link.ID); pending {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeConflict, "wss_health", string(link.ID), "", "WSS original has an unresolved crash journal")
	}
	ctx, err = core.WithWSSOrigin(ctx, record.WSSOrigin)
	if err != nil {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeInspect, "wss_health", string(link.ID), "", "original WSS ownership provenance unverified")
	}
	runner := options.probeRunner
	if runner == nil {
		runner = linux.ExecRunner{}
	}
	var observed WSSLinkDiagnostics
	if options.wssObserver != nil {
		bounded, ok := runner.(linux.BoundedRunner)
		if !ok {
			return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeUnsupported, "wss_health", string(link.ID), "", "bounded WSS host observer unavailable")
		}
		observed, err = options.wssObserver(ctx, options.stateRoot, bounded, link)
	} else {
		observed, err = observeWSSLink(ctx, link, selectReadBackend(&options, link.Backend))
	}
	if err != nil || !observed.KernelWireGuardPresent || observed.IfIndex <= 0 || (observed.LastHandshakeUnix != nil && (*observed.LastHandshakeUnix < 0 || *observed.LastHandshakeUnix > time.Now().Add(5*time.Minute).Unix())) {
		return WSSLinkDiagnostics{}, nil, stlerr.New(stlerr.CodeInspect, "wss_health", string(link.ID), "", "original WSS helper/guard/WireGuard identity unverified")
	}
	return observed, runner, nil
}

func inspectWSSQuality(ctx context.Context, link domain.Link, options runtimeOptions, sampleInner bool) (linkDiagnostic, error) {
	observed, runner, err := trustedWSSObservation(ctx, link, options)
	if err != nil {
		return linkDiagnostic{}, err
	}
	if !observed.WSSHelperActive || !observed.WGIngressGuardActive || !observed.KernelWireGuardPresent {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeInspect, "wss_health", string(link.ID), "", "WSS helper, guard or private WireGuard interface is not ready")
	}
	iface, err := wgbackend.InterfaceName(link.ID)
	if err != nil {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeInvalid, "wss_health", string(link.ID), "", "invalid WireGuard interface name")
	}
	// The selected interface owns the expected local address and private
	// route. No TCP/TLS/underlay path-MTU claim is made by these five echoes.
	report, err := diagnostics.ObservePrivateLinkQualityAtIndex(ctx, link, iface, runner, sampleInner, observed.IfIndex)
	if err != nil {
		return linkDiagnostic{}, stlerr.Wrap(stlerr.CodeInspect, "wss_health", string(link.ID), "", "WSS private peer quality observation unverified", err)
	}
	return wireGuardHealthProjection(linkDiagnostic{report: report, interfaceIndex: observed.IfIndex, mtu: report.MTU, quality: report.Quality}, observed.RXBytes, observed.TXBytes, observed.LastHandshakeUnix), nil
}
