package diagnostics

import (
	"context"
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// VerifyPrivateLinkIdentity confirms the address, interface and route of an
// already owner-verified private Link without sending traffic.
func VerifyPrivateLinkIdentity(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (int, error) {
	tunnel, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
	if err != nil {
		return 0, err
	}
	return tunnel.MTU, nil
}

// A decoded conflicting observation is distinct from a failed command or
// incomplete inventory. Optional callers may retain prior primary evidence
// only in the latter case.
var errPrivateInterfaceConflict = errors.New("private interface identity changed")

func privateInterfaceInventoryComplete(row linuxProbeInterfaceJSON) bool {
	return row.IfName != "" && row.IfIndex > 0 && row.MTU > 0 && row.Flags != nil && row.AddrInfo != nil
}

func verifyPrivateLinkInterface(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (linuxProbeInterfaceJSON, error) {
	opts := LinuxProbeOptions{Runner: runner, Interface: iface}
	if err := validateLinuxProbeOptions(link, opts); err != nil {
		return linuxProbeInterfaceJSON{}, err
	}
	// Confirm the exact private address, UP interface, and selected route to
	// the saved peer before sending even a single ICMP packet. No host changes.
	tunnel, err := readLinuxInterface(ctx, runner, "ip", true, iface)
	if err != nil {
		return linuxProbeInterfaceJSON{}, err
	}
	if !privateInterfaceInventoryComplete(tunnel) {
		return tunnel, fmt.Errorf("private interface inventory incomplete")
	}
	if !matchesPrivateInterface(tunnel, link, iface) {
		return tunnel, fmt.Errorf("selected private interface address does not match saved Link: %w", errPrivateInterfaceConflict)
	}
	route, err := (linux.RouteResolver{Runner: runner}).ResolveFrom(ctx, link.Addresses.Peer.Addr(), link.Addresses.Local.Addr())
	if err != nil {
		return tunnel, routePreflightFailure(link, true, err)
	}
	if route.Device != iface || route.Source != link.Addresses.Local.Addr() || route.Gateway.IsValid() {
		return tunnel, routePreflightFailure(link, true, errPrivateInterfaceConflict)
	}
	return tunnel, nil
}

// ObservePrivateLinkQuality performs five small private echoes after backend
// ownership verification, plus one full-size echo only when explicitly requested.
// No carrier overhead or outer PMTU is inferred.
func ObservePrivateLinkQuality(ctx context.Context, link domain.Link, iface string, runner linux.Runner, sampleInner bool) (Report, error) {
	tunnel, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
	if err != nil {
		return Report{}, err
	}
	prober, err := NewLinuxDFProber(link, LinuxProbeOptions{Runner: runner, Interface: iface})
	if err != nil {
		return Report{}, err
	}
	quality, err := MeasureQuality(ctx, link, tunnel.MTU, DefaultQualitySamples, prober)
	if err != nil {
		return Report{}, err
	}
	report := Report{SchemaVersion: SchemaVersion, LinkID: link.ID,
		MTU: MTUResult{Mode: "not_measured", EffectiveLinkMTU: tunnel.MTU}, Quality: quality}
	if !sampleInner {
		return report, nil
	}
	// Never carry evidence across a detected interface replacement or MTU change.
	check := func() error {
		current, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
		if err != nil {
			return err
		}
		if current.IfIndex != tunnel.IfIndex || current.IfAlias != tunnel.IfAlias || current.MTU != tunnel.MTU {
			return fmt.Errorf("private Link interface identity or MTU changed during sample")
		}
		return nil
	}
	if err := check(); err != nil {
		return Report{}, err
	}
	child, cancel := context.WithTimeout(ctx, qualityProbeAttemptTimeout)
	probe, probeErr := prober.Probe(child, link, tunnel.MTU)
	cancel()
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	if err := check(); err != nil {
		return Report{}, err
	}
	sample := InnerDatagramSample{RequestedBytes: tunnel.MTU, Outcome: "unavailable"}
	if probeErr == nil {
		switch probe.Outcome {
		case ProbeReply, ProbeTimeout, ProbeTooLarge, ProbeUnsupported, ProbeNetworkError:
			sample.Outcome = string(probe.Outcome)
		}
	}
	report.InnerDatagramSample = &sample
	return report, nil
}

// InnerDatagramSample is one explicitly requested DF IPv4 echo at the observed
// Link MTU. It is not an outer PMTU measurement, limit search, or MTU recommendation.
type InnerDatagramSample struct {
	RequestedBytes int    `json:"requested_ipv4_bytes"`
	Outcome        string `json:"outcome"`
}
