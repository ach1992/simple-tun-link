package managedmtu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/gre"
	"github.com/ach1992/simple-tun-link/internal/backend/ipip"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	"github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// HostMTUManager uses the same inspected, ifindex-pinned ownership boundary as
// Link creation. It is NOT used by read-only diagnostics or Quick Link pairing.
type HostMTUManager struct {
	Runner     linux.Runner
	SetByIndex func(context.Context, int, int) error
}

type mtuInterface struct {
	IfIndex int    `json:"ifindex"`
	IfName  string `json:"ifname"`
	IfAlias string `json:"ifalias"`
	MTU     int    `json:"mtu"`
}

func (m HostMTUManager) inspect(ctx context.Context, name string) (mtuInterface, error) {
	if m.Runner == nil {
		return mtuInterface{}, fmt.Errorf("MTU observer unavailable")
	}
	result, err := m.Runner.Run(ctx, "ip", "-json", "link", "show", "dev", name)
	if err != nil {
		return mtuInterface{}, fmt.Errorf("MTU link inspection failed")
	}
	var rows []mtuInterface
	if err := json.Unmarshal(result.Stdout, &rows); err != nil || len(rows) != 1 ||
		rows[0].IfIndex <= 0 || rows[0].IfName != name ||
		rows[0].MTU < 68 {
		return mtuInterface{}, fmt.Errorf("MTU interface identity or value is invalid")
	}
	return rows[0], nil
}

func mtuIdentity(link domain.Link) (string, int, error) {
	switch link.Backend {
	case domain.BackendGRE:
		name, err := gre.InterfaceName(link.ID)
		if err != nil {
			return "", 0, err
		}
		n, err := gre.Overhead(link)
		return name, n, err
	case domain.BackendL2TPv3:
		name, err := l2tpv3.InterfaceName(link.ID)
		if err != nil {
			return "", 0, err
		}
		n, err := l2tpv3.Overhead(link)
		return name, n, err
	case domain.BackendIPIP:
		name, err := ipip.InterfaceName(link.ID)
		if err != nil {
			return "", 0, err
		}
		n, err := ipip.Overhead(link)
		return name, n, err
	case domain.BackendWireGuard:
		name, err := wireguard.InterfaceName(link.ID)
		if err != nil {
			return "", 0, err
		}
		n, err := wireguard.Overhead(link)
		return name, n, err
	case domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
		name, err := wireguard.InterfaceName(link.ID)
		// Both managed carriers forward loopback WG datagrams independently
		// of the physical packet boundaries.
		return name, 0, err
	case domain.BackendIPsec:
		profile, err := ipsec.NewProfile(link)
		if err != nil {
			return "", 0, err
		}
		n, err := ipsec.DiagnosticOverhead(link)
		return profile.InterfaceName, n, err
	default:
		return "", 0, fmt.Errorf("managed MTU backend is unsupported")
	}
}

func (m HostMTUManager) desired(ctx context.Context, link domain.Link, overhead int) (int, error) {
	return m.desiredWithReadiness(ctx, link, overhead, false)
}

func (m HostMTUManager) desiredWithReadiness(ctx context.Context, link domain.Link, overhead int, readiness bool) (int, error) {
	if overhead <= 0 && link.Backend != domain.BackendWireGuardQUIC && link.Backend != domain.BackendWireGuardWSS {
		return 0, fmt.Errorf("MTU backend overhead unavailable")
	}
	peer, source := link.Underlay.Peer, link.Underlay.Local
	if link.Backend == domain.BackendWireGuardWSS {
		// WSS uses IPv4 loopback UDP on both sides of wstunnel.
		// TLS/TCP segmentation is independent of the forwarded datagram.
		peer, source = netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")
	}
	// The kernel default source may be another valid address on the same
	// NIC, or may use a different policy-routing table. Derive the ceiling
	// from the actual committed source, not that default suggestion.
	resolver := linux.RouteResolver{Runner: m.Runner}
	resolve := resolver.ResolveFrom
	if readiness {
		resolve = resolver.ResolveFromForReadiness
	}
	route, err := resolve(ctx, peer, source)
	if err != nil || route.Source != source {
		// Keep the kernel/tool error internal. A source-policy failure is
		// not evidence of peer failure, and does not authorize route changes.
		failure := stlerr.Wrap(stlerr.CodeApply, "managed_mtu", string(link.ID), string(link.Backend),
			"MTU underlay route/source is unverified", err)
		failure.ReasonCode = "managed_mtu_source_route_unverified"
		failure.NextStep = "Verify ip -json route get <peer> from <local> using the committed underlay endpoints (127.0.0.1 for WSS loopback) and inspect the selected device MTU. Correct host route/source configuration if needed, then retry; STL does not change it."
		return 0, stlerr.WithInitiatingFailure(failure, "mtu_source_route", failure.ReasonCode)
	}
	dev, err := m.inspect(ctx, route.Device)
	if err != nil {
		return 0, err
	}
	underlay := dev.MTU
	if route.MTU > 0 && route.MTU < underlay {
		underlay = route.MTU
	}
	ceiling := underlay - overhead
	if link.Backend == domain.BackendWireGuardWSS {
		// wstunnel v11.0.0: tunnel/transport/io.rs MAX_PACKET_LENGTH
		// is 64 KiB, passed to the UDP read buffer and binary WS frame.
		// IPv4 UDP is the tighter bound: 20 IP + 8 UDP + 32 WG
		// transport/tag bytes, plus alignment to the 16-byte WG padding.
		ceiling = (min(underlay, 65535) - 20 - 8 - 32) / 16 * 16
	}
	if link.Backend == domain.BackendWireGuardQUIC {
		minimum, err := quic.MinimumIPv4UnderlayMTU(link.QUIC.Obfuscation)
		if err != nil {
			return 0, err
		}
		if underlay < minimum {
			return 0, fmt.Errorf("QUIC local underlay MTU %d cannot carry pinned Hysteria handshake packets (%s requires at least %d IPv4 bytes); use an underlay with sufficient verified local MTU", underlay, link.QUIC.Obfuscation, minimum)
		}
		plan, err := quic.PlanFromLink(link)
		if err != nil {
			return 0, err
		}
		ceiling, err = quic.MaximumWireGuardMTU(plan)
		if err != nil {
			return 0, err
		}
	}
	if ceiling < 68 {
		return 0, fmt.Errorf("MTU underlay cannot carry supported inner IPv4 datagrams")
	}
	switch link.MTU.Mode {
	case domain.MTUAuto:
		// PMTU probes are observational and may be unavailable before both
		// peers complete pairing. Do not pretend this is a measured path MTU.
		// The explicit conservative startup setting is durable and replayable.
		return min(1280, ceiling), nil
	case domain.MTUManual:
		if link.MTU.Bytes < 68 || link.MTU.Bytes > ceiling {
			if link.Backend == domain.BackendWireGuardQUIC {
				return 0, fmt.Errorf("manual MTU exceeds the pinned QUIC helper's datagram capacity")
			}
			if link.Backend == domain.BackendWireGuardWSS {
				return 0, fmt.Errorf("manual MTU exceeds the verified local WSS loopback datagram capacity")
			}
			return 0, fmt.Errorf("manual MTU exceeds the verified local route/device ceiling")
		}
		return link.MTU.Bytes, nil
	default:
		return 0, fmt.Errorf("managed MTU mode is unsupported")
	}
}

func claimsHaveInterface(claims []domain.ResourceClaim, name string) bool {
	for _, claim := range claims {
		if claim.Kind == domain.ResourceInterface && claim.Key == name {
			return true
		}
	}
	return false
}

// CaptureNativeRemove pins the actual pre-Remove MTU while Engine holds the
// existing Link and resource locks. Its compensation is called only AFTER the
// backend positively proves restoration of the owned tunnel/session/interface;
// the verified current ifindex is supplied by that fresh kernel observation.
// No MTU policy is recomputed on the failure path.
func (m HostMTUManager) CaptureNativeRemove(ctx context.Context, link domain.Link, originalIndex int, claims []domain.ResourceClaim) (func(context.Context, int) error, error) {
	if !link.Backend.SupportsNativeRemoveMTURestore() ||
		(link.MTU.Mode != domain.MTUManual && link.MTU.Mode != domain.MTUAuto) ||
		originalIndex <= 0 || m.SetByIndex == nil {
		return nil, fmt.Errorf("managed native Remove MTU restoration is unavailable")
	}
	name, _, err := mtuIdentity(link)
	if err != nil || !claimsHaveInterface(claims, name) {
		return nil, errors.Join(errors.New("managed native Remove has no exact owned interface claim"), err)
	}
	alias, err := linux.OwnerTag(link.ID)
	if err != nil {
		return nil, err
	}
	original, err := m.inspect(ctx, name)
	if err != nil || original.IfIndex != originalIndex || original.IfAlias != alias {
		return nil, errors.Join(errors.New("cannot capture owned native interface MTU before Remove"), err)
	}
	return func(undoCtx context.Context, verifiedIndex int) error {
		current, readErr := m.inspect(undoCtx, name)
		if readErr != nil || verifiedIndex <= 0 || current.IfIndex != verifiedIndex || current.IfAlias != alias {
			return errors.Join(errors.New("cannot restore native MTU: restored interface identity is unverified"), readErr)
		}
		if verifiedIndex == originalIndex {
			// The original kernel ifindex survived, or was reused. Do not
			// overwrite an unexpected MTU on an unproved generation.
			if current.MTU != original.MTU {
				return fmt.Errorf("cannot restore native MTU: original interface changed unexpectedly")
			}
			return nil
		}
		if current.MTU == original.MTU {
			return nil
		}
		// Guard against an intervening interface replacement immediately
		// before the ifindex-bound netlink mutation.
		before, checkErr := m.inspect(undoCtx, name)
		if checkErr != nil || before != current {
			return errors.Join(errors.New("cannot restore native MTU: interface changed before mutation"), checkErr)
		}
		if err := m.SetByIndex(undoCtx, verifiedIndex, original.MTU); err != nil {
			return fmt.Errorf("native compensating MTU write failed or took uncertain effect: %w", err)
		}
		after, checkErr := m.inspect(undoCtx, name)
		if checkErr != nil || after.IfIndex != verifiedIndex || after.IfAlias != alias ||
			after.MTU != original.MTU {
			return errors.Join(errors.New("native compensating MTU readback is unverified"), checkErr)
		}
		return nil
	}, nil
}

// The MASQUE helper creates its own non-persistent TUN at the MTU signed into
// its original protected configuration. The same value bounds its packet
// buffers, so a second netlink write from outside that helper is not a safe
// way to change the MASQUE MTU. Verify the exact helper-owned interface and
// its already-applied value under the canonical Engine transaction instead.
func (m HostMTUManager) verifyMASQUE(ctx context.Context, req backend.Request, observedBefore bool, claims []domain.ResourceClaim) error {
	name, err := masque.AgentInterfaceName(req.Link.ID)
	if err != nil {
		return err
	}
	if !claimsHaveInterface(claims, name) {
		return fmt.Errorf("MASQUE MTU interface is not part of the exact resource plan")
	}
	if req.Prior == nil && observedBefore {
		return fmt.Errorf("MASQUE MTU cannot adopt an uncommitted interface")
	}
	current, err := m.inspect(ctx, name)
	if err != nil {
		return err
	}
	expectedMTU := 1280
	if req.Link.MTU.Mode == domain.MTUManual {
		expectedMTU = req.Link.MTU.Bytes
	}
	if current.IfAlias != "stl:masque:"+string(req.Link.ID) || current.MTU != expectedMTU {
		return fmt.Errorf("MASQUE original TUN owner or configured MTU differs from the Link")
	}
	return nil
}

// ValidateDesired checks the existing local ceiling calculation before any
// replacement cuts traffic. It is not remote PMTU measurement.
func (m HostMTUManager) ValidateDesired(ctx context.Context, link domain.Link) error {
	return m.validateDesired(ctx, link, false)
}

// ValidateRestoreReadiness checks the same required local MTU path before
// a committed restore publishes a host-effect journal. It never probes a peer.
func (m HostMTUManager) ValidateRestoreReadiness(ctx context.Context, link domain.Link) error {
	return m.validateDesired(ctx, link, true)
}

func (m HostMTUManager) validateDesired(ctx context.Context, link domain.Link, readiness bool) error {
	if link.MTU.Mode != domain.MTUAuto && link.MTU.Mode != domain.MTUManual {
		return nil
	}
	if err := link.MTU.Validate(); err != nil {
		return err
	}
	_, overhead, err := mtuIdentity(link)
	if err != nil {
		return err
	}
	_, err = m.desiredWithReadiness(ctx, link, overhead, readiness)
	return err
}

func (m HostMTUManager) inspectNativeTarget(ctx context.Context, req backend.Request, observedBefore bool, claims []domain.ResourceClaim, expectedIfIndex int) (mtuInterface, int, error) {
	name, overhead, err := mtuIdentity(req.Link)
	if err != nil {
		return mtuInterface{}, 0, err
	}
	if !claimsHaveInterface(claims, name) {
		return mtuInterface{}, 0, fmt.Errorf("MTU Link interface is not part of the exact resource plan")
	}
	// A first Ensure must not treat an already-existing, not-yet-committed
	// interface as its own simply because a marker/name matches.
	if req.Prior == nil && observedBefore {
		return mtuInterface{}, 0, fmt.Errorf("MTU cannot adopt an uncommitted interface")
	}
	wanted, err := m.desired(ctx, req.Link, overhead)
	if err != nil {
		return mtuInterface{}, 0, err
	}
	old, err := m.inspect(ctx, name)
	if err != nil {
		return mtuInterface{}, 0, err
	}
	alias, err := linux.OwnerTag(req.Link.ID)
	switch req.Link.Backend {
	case domain.BackendWireGuardQUIC:
		alias, err = linux.QUICWGOwnerTag(req.Link.ID, backend.QUICOrigin(ctx))
	case domain.BackendWireGuardWSS:
		alias, err = linux.WSSOwnerTag(req.Link.ID, backend.WSSOrigin(ctx))
	}
	if err != nil || old.IfAlias != alias {
		return mtuInterface{}, 0, fmt.Errorf("MTU target is not an exactly owner-marked STL Link")
	}
	if expectedIfIndex > 0 && old.IfIndex != expectedIfIndex {
		return mtuInterface{}, 0, fmt.Errorf("MTU target differs from the original verified interface generation: %w", backend.ErrIndeterminateHostEffect)
	}
	return old, wanted, nil
}

// Verify checks the committed local policy without changing MTU or acquiring
// a new ownership claim. The caller holds the canonical resource locks.
func (m HostMTUManager) Verify(ctx context.Context, req backend.Request, claims []domain.ResourceClaim, expectedIfIndex int) error {
	if req.Link.MTU.Mode != domain.MTUAuto && req.Link.MTU.Mode != domain.MTUManual {
		return nil
	}
	if req.Prior == nil || *req.Prior != req.Link || expectedIfIndex <= 0 {
		return fmt.Errorf("MTU readback requires a verified committed interface")
	}
	if req.Link.Backend == domain.BackendMASQUE {
		return m.verifyMASQUE(ctx, req, true, claims)
	}
	got, wanted, err := m.inspectNativeTarget(ctx, req, true, claims, expectedIfIndex)
	if err != nil {
		return err
	}
	if got.MTU != wanted {
		return fmt.Errorf("committed managed MTU differs from the local policy")
	}
	return ctx.Err()
}

func (m HostMTUManager) Apply(ctx context.Context, req backend.Request, observedBefore bool, claims []domain.ResourceClaim, expectedIfIndex int) (backend.Rollback, bool, error) {
	if (req.Operation != backend.OperationEnsure && !(req.Operation == backend.OperationPause && req.EditMTU && expectedIfIndex > 0)) ||
		(req.Link.MTU.Mode != domain.MTUAuto && req.Link.MTU.Mode != domain.MTUManual) {
		return nil, false, nil
	}
	if err := req.Link.MTU.Validate(); err != nil {
		return nil, false, err
	}
	if req.Link.Backend == domain.BackendMASQUE {
		return nil, false, m.verifyMASQUE(ctx, req, observedBefore, claims)
	}
	if m.SetByIndex == nil {
		return nil, false, fmt.Errorf("MTU mutation facility is unavailable")
	}
	if (req.Link.Backend == domain.BackendIPsec || req.Link.Backend == domain.BackendWireGuardWSS || req.Link.Backend == domain.BackendWireGuardQUIC) && expectedIfIndex <= 0 {
		return nil, false, fmt.Errorf("managed MTU requires the verified original interface index")
	}
	old, wanted, err := m.inspectNativeTarget(ctx, req, observedBefore, claims, expectedIfIndex)
	if err != nil {
		return nil, false, err
	}
	observe := func(c context.Context) (int, error) {
		current, err := m.inspect(c, old.IfName)
		if err != nil {
			return 0, err
		}
		if current.IfIndex != old.IfIndex || current.IfAlias != old.IfAlias {
			return 0, fmt.Errorf("MTU target generation changed: %w", backend.ErrIndeterminateHostEffect)
		}
		return current.MTU, nil
	}
	return backend.ChangeIndexedSetting(ctx, "MTU", old.MTU, wanted, observe,
		func(c context.Context, value int) error { return m.SetByIndex(c, old.IfIndex, value) })
}
