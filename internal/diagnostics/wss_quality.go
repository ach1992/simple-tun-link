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
	a, err := ObservePrivateLinkAttachment(ctx, link, iface, runner)
	if err != nil {
		return 0, err
	}
	return a.MTU, nil
}

// PrivateLinkAttachment is a passive exact-address and route observation.
// It is not a backend ownership proof or a path MTU measurement.
type PrivateLinkAttachment struct {
	Interface string `json:"interface"`
	IfIndex   int    `json:"ifindex"`
	MTU       int    `json:"mtu"`
}

// Selected attachment is request-scoped evidence, not a new diagnostic
// policy. Only callers that explicitly admitted an exact selection set it.
// Reuse the passive inventory at the final pre-probe boundary.
type selectedPrivateLinkKey struct{}

var ErrSelectedPrivateLinkChanged = errors.New("selected private Link attachment changed")

func WithSelectedPrivateLinkAttachment(ctx context.Context, selected PrivateLinkAttachment) context.Context {
	return context.WithValue(ctx, selectedPrivateLinkKey{}, selected)
}

func checkSelectedPrivateLink(ctx context.Context, observed linuxProbeInterfaceJSON) error {
	if selected, ok := ctx.Value(selectedPrivateLinkKey{}).(PrivateLinkAttachment); ok &&
		(selected.Interface != observed.IfName || selected.IfIndex != observed.IfIndex || selected.MTU != observed.MTU) {
		return ErrSelectedPrivateLinkChanged
	}
	return nil
}

// If interface inventory is complete but route/identity verification fails,
// the observation is returned with the error. Only nil error proves the
// exact private attachment; a returned row alone does not attest its route.
func ObservePrivateLinkAttachment(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (PrivateLinkAttachment, error) {
	tunnel, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
	if !privateInterfaceInventoryComplete(tunnel) {
		return PrivateLinkAttachment{}, err
	}
	return PrivateLinkAttachment{Interface: tunnel.IfName, IfIndex: tunnel.IfIndex, MTU: tunnel.MTU}, err
}

// A decoded conflicting observation is distinct from a failed command or
// incomplete inventory. Optional callers may retain prior primary evidence
// only in the latter case.
var errPrivateInterfaceConflict = errors.New("private interface identity changed")

// PrivateLinkAttachmentChanged reports a positively decoded contradiction,
// not a failed command, incomplete inventory or canceled observation.
func PrivateLinkAttachmentChanged(err error) bool {
	return errors.Is(err, errPrivateInterfaceConflict) || errors.Is(err, ErrSelectedPrivateLinkChanged)
}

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
	if err := checkSelectedPrivateLink(ctx, tunnel); err != nil {
		return tunnel, err
	}
	return tunnel, nil
}

// ObservePrivateLinkQuality performs five small private echoes after backend
// ownership verification, plus one full-size echo only when explicitly requested.
// No carrier overhead or outer PMTU is inferred.
func ObservePrivateLinkQuality(ctx context.Context, link domain.Link, iface string, runner linux.Runner, sampleInner bool) (Report, error) {
	return ObservePrivateLinkQualityAtIndex(ctx, link, iface, runner, sampleInner, 0)
}

func ObservePrivateLinkQualityAtIndex(ctx context.Context, link domain.Link, iface string, runner linux.Runner, sampleInner bool, expectedIndex int) (Report, error) {
	tunnel, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
	if err != nil {
		return Report{}, err
	}
	if expectedIndex > 0 && tunnel.IfIndex != expectedIndex {
		return Report{}, errPrivateInterfaceConflict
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
