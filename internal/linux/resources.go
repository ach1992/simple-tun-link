package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// ObservedResource is a secret-free collision observation from the current host.
// Owner is populated only when ownership can be proven from an STL owner marker.
type ObservedResource struct {
	Claim  domain.ResourceClaim
	Owner  domain.LinkID
	Source string
	// Interface and Alias are read-only attribution, not ownership authority.
	Interface string
	Alias     string
}

// ResourceProbe handles one collision-sensitive resource kind whose Linux
// representation is backend/mechanism-specific. The common inspector refuses
// to silently skip claims for which no probe exists.
type ResourceProbe interface {
	InspectResource(context.Context, domain.ResourceClaim) ([]ObservedResource, error)
}

type ResourceProbeFunc func(context.Context, domain.ResourceClaim) ([]ObservedResource, error)

func (f ResourceProbeFunc) InspectResource(ctx context.Context, claim domain.ResourceClaim) ([]ObservedResource, error) {
	return f(ctx, claim)
}

type HostSnapshotter struct {
	Runner   Runner
	IPBinary string
	SSBinary string
}

type hostSnapshot struct {
	interfaces map[string]ObservedResource
	addresses  []ObservedResource
	routes     []ObservedResource
	udpPorts   map[uint16]ObservedResource
}

type ipLinkRow struct {
	IfName  string `json:"ifname"`
	IfAlias string `json:"ifalias"`
}

type ipAddressRow struct {
	IfName   string `json:"ifname"`
	AddrInfo []struct {
		Local     string `json:"local"`
		PrefixLen int    `json:"prefixlen"`
	} `json:"addr_info"`
}

type ipRouteRow struct {
	Destination string `json:"dst"`
	Device      string `json:"dev"`
}

func (s HostSnapshotter) Snapshot(ctx context.Context) (hostSnapshot, error) {
	return s.snapshot(ctx, true, true, true)
}

// Only collect inventories required by the selected claims. An interface-only
// ownership check must not depend on route or UDP socket discovery.
func (s HostSnapshotter) snapshot(ctx context.Context, links, network, udp bool) (hostSnapshot, error) {
	if s.Runner == nil {
		return hostSnapshot{}, fmt.Errorf("host snapshot runner is required")
	}
	ipBinary := s.IPBinary
	if ipBinary == "" {
		ipBinary = "ip"
	}
	ssBinary := s.SSBinary
	if ssBinary == "" {
		ssBinary = "ss"
	}

	interfaces := make(map[string]ObservedResource)
	ownersByInterface := make(map[string]domain.LinkID)
	if links || network {
		linksResult, err := s.Runner.Run(ctx, ipBinary, "-json", "link", "show")
		if err != nil {
			return hostSnapshot{}, fmt.Errorf("inspect links: %w", err)
		}
		var linkRows []ipLinkRow
		if raw := bytes.TrimSpace(linksResult.Stdout); len(raw) == 0 || raw[0] != '[' || len(linksResult.Stderr) != 0 || json.Unmarshal(raw, &linkRows) != nil {
			return hostSnapshot{}, fmt.Errorf("link inventory unavailable or malformed")
		}
		for _, row := range linkRows {
			if _, duplicate := interfaces[row.IfName]; duplicate || row.IfName == "" || strings.ContainsAny(row.IfName, "\r\n\x00") {
				return hostSnapshot{}, fmt.Errorf("link inspection returned an invalid interface name")
			}
			var owner domain.LinkID
			if parsed, ok := ParseOwnerTag(strings.TrimSpace(row.IfAlias)); ok {
				owner = parsed
				ownersByInterface[row.IfName] = parsed
			}
			claim := domain.ResourceClaim{Kind: domain.ResourceInterface, Key: row.IfName}
			interfaces[row.IfName] = ObservedResource{Claim: claim, Owner: owner, Source: "ip-link", Interface: row.IfName, Alias: row.IfAlias}
		}

	}

	var addresses, routes []ObservedResource
	if network {
		addressesResult, err := s.Runner.Run(ctx, ipBinary, "-json", "address", "show")
		if err != nil {
			return hostSnapshot{}, fmt.Errorf("inspect addresses: %w", err)
		}
		var addressRows []ipAddressRow
		if err := json.Unmarshal(addressesResult.Stdout, &addressRows); err != nil {
			return hostSnapshot{}, fmt.Errorf("parse address JSON: %w", err)
		}
		for _, row := range addressRows {
			owner := ownersByInterface[row.IfName]
			for _, info := range row.AddrInfo {
				addr, err := netip.ParseAddr(strings.TrimSpace(info.Local))
				if err != nil || info.PrefixLen < 0 || info.PrefixLen > addr.BitLen() {
					return hostSnapshot{}, fmt.Errorf("address inspection returned an invalid address")
				}
				prefix := netip.PrefixFrom(addr, info.PrefixLen).Masked()
				addresses = append(addresses,
					ObservedResource{Claim: domain.ResourceClaim{Kind: domain.ResourceLinkAddress, Key: addr.String()}, Owner: owner, Source: "ip-address", Interface: row.IfName, Alias: interfaces[row.IfName].Alias},
					ObservedResource{Claim: domain.ResourceClaim{Kind: domain.ResourceLinkSubnet, Key: prefix.String()}, Owner: owner, Source: "ip-address", Interface: row.IfName, Alias: interfaces[row.IfName].Alias},
				)
			}
		}

		routesResult, err := s.Runner.Run(ctx, ipBinary, "-json", "route", "show", "table", "all")
		if err != nil {
			return hostSnapshot{}, fmt.Errorf("inspect routes: %w", err)
		}
		var routeRows []ipRouteRow
		if err := json.Unmarshal(routesResult.Stdout, &routeRows); err != nil {
			return hostSnapshot{}, fmt.Errorf("parse route JSON: %w", err)
		}
		for _, row := range routeRows {
			dst := strings.TrimSpace(row.Destination)
			if dst == "" || dst == "default" {
				continue
			}
			prefix, err := netip.ParsePrefix(dst)
			if err != nil {
				// iproute2 may represent a host route as a bare address
				// rather than with /32 or /128. Ignoring it can allocate
				// a Link subnet over another existing host route.
				addr, addrErr := netip.ParseAddr(dst)
				if addrErr != nil || addr.Zone() != "" {
					return hostSnapshot{}, fmt.Errorf("route inspection returned an invalid destination")
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			prefix = prefix.Masked()
			// An IPv4/IPv6 /0 is the default route even when iproute2
			// spells it as a prefix rather than the keyword 'default'.
			// Reserving /0 would incorrectly forbid every Link subnet.
			if prefix.Bits() == 0 {
				continue
			}
			routes = append(routes, ObservedResource{
				Claim:     domain.ResourceClaim{Kind: domain.ResourceLinkSubnet, Key: prefix.String()},
				Owner:     ownersByInterface[row.Device],
				Source:    "ip-route",
				Interface: row.Device, Alias: interfaces[row.Device].Alias,
			})
		}

	}

	var udpPorts map[uint16]ObservedResource
	if udp {
		// All-state UDP inventory includes connected, locally bound sockets;
		// the listener-only -l view can falsely report an exclusive port as free.
		ssResult, err := s.Runner.Run(ctx, ssBinary, "-H", "-u", "-a", "-n")
		if err != nil {
			return hostSnapshot{}, fmt.Errorf("inspect local UDP sockets: %w", err)
		}
		if len(ssResult.Stderr) != 0 {
			return hostSnapshot{}, fmt.Errorf("local UDP socket inventory contains unverified diagnostics")
		}
		udpPorts, err = parseUDPListeners(string(ssResult.Stdout))
		if err != nil {
			return hostSnapshot{}, err
		}
	}

	return hostSnapshot{interfaces: interfaces, addresses: addresses, routes: routes, udpPorts: udpPorts}, nil
}

func parseUDPListeners(text string) (map[uint16]ObservedResource, error) {
	ports := make(map[uint16]ObservedResource)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return nil, fmt.Errorf("parse UDP listener: unexpected ss row")
		}
		endpoint := fields[3]
		colon := strings.LastIndexByte(endpoint, ':')
		if colon < 0 || colon == len(endpoint)-1 {
			return nil, fmt.Errorf("parse UDP listener endpoint")
		}
		portText := strings.TrimSpace(endpoint[colon+1:])
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			if portText == "*" {
				continue
			}
			return nil, fmt.Errorf("parse UDP listener port")
		}
		claim := domain.ResourceClaim{Kind: domain.ResourceUDPListenPort, Key: strconv.FormatUint(port, 10)}
		ports[uint16(port)] = ObservedResource{Claim: claim, Source: "ss-udp"}
	}
	return ports, nil
}

// AllStateUDPPortVacant is read-only. A prior journal-time vacancy
// cannot attest a socket at the actual effect boundary. Connected UDP
// sockets must be included, not just listeners from ss -l. Any diagnostic,
// malformed row or canceled inventory is UNKNOWN, never empty.
func AllStateUDPPortVacant(ctx context.Context, runner BoundedRunner, port uint16) (bool, error) {
	if ctx == nil || runner == nil || port == 0 || ctx.Err() != nil {
		return false, fmt.Errorf("current UDP socket inventory requires valid inputs")
	}
	return udpPortVacant(ctx, runner, port, "-a")
}

// Limit the inventory to the selected local port, not the host's total
// socket count. Keep bounded capture and fail closed on incomplete results.
func udpPortVacant(ctx context.Context, runner BoundedRunner, port uint16, stateFlag string) (bool, error) {
	out, err := runner.RunBounded(ctx, CaptureLimits{Stdout: 1 << 20, Stderr: 64 << 10},
		"ss", "-H", "-u", stateFlag, "-n", "sport = :"+strconv.Itoa(int(port)))
	if err != nil || ctx.Err() != nil || len(out.Stdout) > 1<<20 || len(out.Stderr) != 0 {
		return false, fmt.Errorf("current UDP socket inventory incomplete or unavailable")
	}
	ports, err := parseUDPListeners(string(out.Stdout))
	if err != nil {
		return false, fmt.Errorf("current UDP socket inventory malformed")
	}
	_, occupied := ports[port]
	// A numeric source-port filter must not return unrelated ports or
	// wildcard-only rows. Such output is not reliable evidence of vacancy.
	if len(ports) > 1 || (!occupied && strings.TrimSpace(string(out.Stdout)) != "") {
		return false, fmt.Errorf("current UDP socket inventory did not match selected port")
	}
	return !occupied, nil
}

// CollisionInspector checks every requested resource claim. Common host-level
// resources are inspected from one coherent snapshot; backend/mechanism-specific
// kinds require an explicit Extra probe and are never silently ignored.
type CollisionInspector struct {
	Snapshotter HostSnapshotter
	Extra       map[string]ResourceProbe
}

// Vacant is the read-only common-host admission surface for an optional
// composed Carrier. It never treats inspection failures as an empty host.
// It does not prove identity absence in other network namespaces or grant
// permission to create, replace or delete a named resource.
func (i CollisionInspector) Vacant(ctx context.Context, claims []domain.ResourceClaim) (bool, error) {
	observed, err := i.Inspect(ctx, claims)
	if err != nil {
		return false, err
	}
	return len(observed) == 0, nil
}

func (i CollisionInspector) Inspect(ctx context.Context, claims []domain.ResourceClaim) ([]ObservedResource, error) {
	var links, network, udp bool
	for _, claim := range claims {
		if err := claim.Validate(); err != nil {
			return nil, err
		}
		switch claim.Kind {
		case domain.ResourceInterface:
			links = true
		case domain.ResourceLinkAddress, domain.ResourceLinkSubnet:
			network = true
		case domain.ResourceUDPListenPort:
			udp = true
		}
	}
	snapshot, err := i.Snapshotter.snapshot(ctx, links, network, udp)
	if err != nil {
		return nil, err
	}
	var conflicts []ObservedResource
	for _, claim := range claims {
		observed, handled, err := snapshot.conflicts(claim)
		if err != nil {
			return nil, err
		}
		if !handled {
			probe := i.Extra[claim.Kind]
			if probe == nil {
				return nil, fmt.Errorf("no collision inspector registered for resource kind %q", claim.Kind)
			}
			observed, err = probe.InspectResource(ctx, claim)
			if err != nil {
				return nil, fmt.Errorf("inspect resource kind %q: %w", claim.Kind, err)
			}
		}
		conflicts = append(conflicts, observed...)
	}
	return conflicts, nil
}

func (s hostSnapshot) conflicts(claim domain.ResourceClaim) ([]ObservedResource, bool, error) {
	switch claim.Kind {
	case domain.ResourceInterface:
		if observed, ok := s.interfaces[claim.Key]; ok {
			return []ObservedResource{observed}, true, nil
		}
		return nil, true, nil
	case domain.ResourceUDPListenPort:
		port, err := strconv.ParseUint(claim.Key, 10, 16)
		if err != nil || port == 0 {
			return nil, true, fmt.Errorf("invalid UDP listen port claim")
		}
		if observed, ok := s.udpPorts[uint16(port)]; ok {
			return []ObservedResource{observed}, true, nil
		}
		return nil, true, nil
	case domain.ResourceLinkAddress, domain.ResourceLinkSubnet:
		candidates := append(append([]ObservedResource(nil), s.addresses...), s.routes...)
		var conflicts []ObservedResource
		for _, observed := range candidates {
			conflict, err := domain.ResourceClaimsConflict(claim, observed.Claim)
			if err != nil {
				return nil, true, err
			}
			if conflict {
				conflicts = append(conflicts, observed)
			}
		}
		return conflicts, true, nil
	default:
		return nil, false, nil
	}
}
