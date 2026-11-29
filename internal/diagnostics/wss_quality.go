package diagnostics

import (
	"context"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// VerifyPrivateLinkIdentity confirms the address, interface and route of an
// already owner-verified private Link without sending traffic.
func VerifyPrivateLinkIdentity(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (int, error) {
	tunnel, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
	return tunnel.MTU, err
}

func verifyPrivateLinkInterface(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (linuxProbeInterfaceJSON, error) {
	opts := LinuxProbeOptions{Runner: runner, Interface: iface}
	if err := validateLinuxProbeOptions(link, opts); err != nil {
		return linuxProbeInterfaceJSON{}, err
	}
	// Confirm the exact private address, UP interface, and selected route to
	// the saved peer before sending even a single ICMP packet. No host changes.
	tunnel, err := inspectLinuxInterface(ctx, runner, "ip", true, iface)
	if err != nil {
		return linuxProbeInterfaceJSON{}, err
	}
	if !matchesPrivateInterface(tunnel, link, iface) {
		return linuxProbeInterfaceJSON{}, fmt.Errorf("selected private interface address does not match saved Link")
	}
	route, err := (linux.RouteResolver{Runner: runner}).Resolve(ctx, link.Addresses.Peer.Addr())
	if err != nil {
		return linuxProbeInterfaceJSON{}, err
	}
	if route.Device != iface || route.Source != link.Addresses.Local.Addr() || route.Gateway.IsValid() {
		return linuxProbeInterfaceJSON{}, fmt.Errorf("private peer route or source identity changed")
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
		if err != nil || current.IfIndex != tunnel.IfIndex || current.IfAlias != tunnel.IfAlias || current.MTU != tunnel.MTU {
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
		case ProbeReply, ProbeTimeout, ProbeTooLarge, ProbeUnsupported:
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
