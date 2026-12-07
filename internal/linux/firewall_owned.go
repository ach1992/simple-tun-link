package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// FindOwnedInbound recovers the exact, uniquely marked INPUT rule from the
// host's read-only firewall inventory. It is used for removing a committed
// Link after its underlay route (possibly another STL Link) has disappeared.
// Neither a changed route nor a merely matching source/port authorizes
// adopting or deleting a different rule.
// InboundFirewallObservation includes the exact rule and its placement
// relative to non-native-owned rules. Native sibling allow rules have no
// blocking effect and may independently appear/disappear; their order is
// not part of a different Link's recovery baseline.
type InboundFirewallObservation struct {
	Rule        InboundFirewallRule
	Present     bool
	OrderDigest string
}

func (f IPTablesFirewall) FindOwnedInbound(ctx context.Context, id domain.LinkID, ipv6 bool) (InboundFirewallRule, bool, error) {
	o, err := f.ObserveOwnedInbound(ctx, id, ipv6)
	return o.Rule, o.Present, err
}

func (f IPTablesFirewall) ObserveOwnedInbound(ctx context.Context, id domain.LinkID, ipv6 bool) (InboundFirewallObservation, error) {
	var out InboundFirewallObservation
	if err := id.Validate(); err != nil {
		return out, err
	}
	if f.Runner == nil {
		return out, fmt.Errorf("firewall runner is required")
	}
	binary := f.binary(netip.IPv4Unspecified())
	if ipv6 {
		binary = f.binary(netip.IPv6Unspecified())
	}
	inventory, err := f.Runner.Run(ctx, binary, "-w", firewallWaitSeconds, "-S", "INPUT")
	if err != nil {
		return out, fmt.Errorf("inspect owned INPUT firewall rules: %w", err)
	}
	found, present, err := findOwnedRule(string(inventory.Stdout), id, ipv6)
	if err != nil || !present {
		return out, err
	}
	exact, listing, err := f.inspectRule(ctx, binary, firewallRuleArgs(id, found))
	if err != nil || !exact {
		return out, fmt.Errorf("recovered INPUT rule no longer exactly verified: %v", err)
	}
	again, still, err := findOwnedRule(listing, id, ipv6)
	if err != nil || !still || again != found {
		return out, fmt.Errorf("owned INPUT rule changed during observation: %v", err)
	}
	order := nativeInboundOrderDigest(listing, id, found, ipv6)
	return InboundFirewallObservation{Rule: found, Present: true, OrderDigest: order}, nil
}

func findOwnedRule(listing string, id domain.LinkID, ipv6 bool) (InboundFirewallRule, bool, error) {
	if err := ValidateInputInventory(listing); err != nil {
		return InboundFirewallRule{}, false, err
	}
	var found InboundFirewallRule
	count := 0
	prefix := "stl:" + string(id) + ":"
	for _, line := range strings.Split(listing, "\n") {
		fields, _ := InputInventoryFields(line)
		owned := strings.HasPrefix(InputComment(fields), prefix)
		if !owned {
			continue
		}
		count++
		if count != 1 {
			return InboundFirewallRule{}, false, fmt.Errorf("multiple owned INPUT rules require explicit reconciliation")
		}
		var err error
		found, err = parseOwnedInboundRule(fields, id, ipv6)
		if err != nil {
			return InboundFirewallRule{}, false, fmt.Errorf("owned INPUT rule cannot be verified: %w", err)
		}
	}
	return found, count == 1, nil
}

func nativeInboundOrderDigest(listing string, id domain.LinkID, rule InboundFirewallRule, ipv6 bool) string {
	marker := firewallMarker(id, rule)
	var witness []string
	for _, line := range strings.Split(strings.TrimSpace(listing), "\n") {
		if InputMarkerCount(line, marker) == 1 {
			witness = append(witness, "selected-exact-allow")
			continue
		}
		fields, _ := InputInventoryFields(line)
		sibling := false
		parts := strings.Split(InputComment(fields), ":")
		if len(parts) == 3 && parts[0] == "stl" {
			other := domain.LinkID(parts[1])
			if other != id && other.Validate() == nil {
				_, err := parseOwnedInboundRule(fields, other, ipv6)
				sibling = err == nil
			}
		}
		if !sibling {
			witness = append(witness, line)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(witness, "\n")))
	return hex.EncodeToString(sum[:])
}

func parseOwnedInboundRule(fields []string, id domain.LinkID, ipv6 bool) (InboundFirewallRule, error) {
	if len(fields) < 4 || fields[0] != "-A" || fields[1] != "INPUT" {
		return InboundFirewallRule{}, fmt.Errorf("unexpected firewall chain or action")
	}
	values := map[string]string{}
	modules := map[string]bool{}
	for i := 2; i < len(fields); i++ {
		flag := fields[i]
		if i+1 >= len(fields) {
			return InboundFirewallRule{}, fmt.Errorf("truncated firewall rule")
		}
		value := strings.Trim(fields[i+1], "\"'")
		i++
		switch flag {
		case "-i", "-s", "-d", "-p", "--dport", "--comment", "-j":
			if _, duplicate := values[flag]; duplicate || value == "" {
				return InboundFirewallRule{}, fmt.Errorf("duplicate or missing firewall field")
			}
			values[flag] = value
		case "-m":
			if value != "udp" && value != "comment" || modules[value] {
				return InboundFirewallRule{}, fmt.Errorf("unknown or duplicate firewall match")
			}
			modules[value] = true
		default:
			return InboundFirewallRule{}, fmt.Errorf("unexpected firewall field")
		}
	}
	if values["-j"] != "ACCEPT" || !modules["comment"] {
		return InboundFirewallRule{}, fmt.Errorf("firewall rule is not an exact STL allow rule")
	}
	protocol := uint8(0)
	switch values["-p"] {
	case "udp", "17":
		protocol = 17
		if len(values) != 7 || len(modules) != 2 || !modules["udp"] || values["--dport"] == "" {
			return InboundFirewallRule{}, fmt.Errorf("noncanonical UDP allow rule")
		}
	case "gre", "47":
		protocol = 47
	case "ipip", "ipencap", "4":
		protocol = 4
	case "l2tp", "115":
		protocol = 115
	default:
		return InboundFirewallRule{}, fmt.Errorf("unsupported STL firewall protocol")
	}
	if protocol != 17 && (len(values) != 6 || len(modules) != 1 || modules["udp"] || values["--dport"] != "") {
		return InboundFirewallRule{}, fmt.Errorf("noncanonical native IP protocol allow rule")
	}
	toHost := func(raw string) (netip.Addr, error) {
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr, nil
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.IsValid() || prefix.Bits() != prefix.Addr().BitLen() {
			return netip.Addr{}, fmt.Errorf("firewall address must be a single host")
		}
		return prefix.Addr(), nil
	}
	peer, err := toHost(values["-s"])
	if err != nil {
		return InboundFirewallRule{}, err
	}
	local, err := toHost(values["-d"])
	if err != nil {
		return InboundFirewallRule{}, err
	}
	port := uint64(0)
	if protocol == 17 {
		port, err = strconv.ParseUint(values["--dport"], 10, 16)
		if err != nil || port == 0 {
			return InboundFirewallRule{}, fmt.Errorf("invalid firewall UDP port")
		}
	}
	rule := InboundFirewallRule{
		Peer: peer, Local: local, InputInterface: values["-i"],
		Protocol: protocol, DestinationPort: uint16(port),
	}
	if rule.Peer.Is6() != ipv6 || rule.Local.Is6() != ipv6 ||
		rule.Validate() != nil || values["--comment"] != firewallMarker(id, rule) {
		return InboundFirewallRule{}, fmt.Errorf("firewall fields or ownership digest do not match")
	}
	return rule, nil
}

// RecoverOwnedInboundForRemoval reconstructs only an exact, uniquely marked
// existing rule for a committed Link. This is explicitly independent of the
// current route to the peer, which may have changed or vanished. A marker
// alone is not proof: FindOwnedInbound validates the entire canonical rule,
// and the backend must also bind it to durable Link resource claims.
func RecoverOwnedInboundForRemoval(ctx context.Context, f interface {
	FindOwnedInbound(context.Context, domain.LinkID, bool) (InboundFirewallRule, bool, error)
}, id domain.LinkID, local, peer netip.Addr, protocol uint8, port uint16) (InboundFirewallRule, bool, error) {
	rule, present, err := f.FindOwnedInbound(ctx, id, false)
	if err != nil || !present {
		return InboundFirewallRule{}, false, err
	}
	if rule.Local != local || rule.Peer != peer || rule.Protocol != protocol || rule.DestinationPort != port {
		return InboundFirewallRule{}, false, fmt.Errorf("owned firewall rule no longer matches committed tunnel endpoints/protocol")
	}
	return rule, true, nil
}

// InputInventoryFields separates the tokens of an iptables -S line,
// preserving quoted arguments as a single value without interpreting
// extensions or executing shell syntax.
func InputInventoryFields(line string) ([]string, error) {
	var fields []string
	var value strings.Builder
	var quote byte
	active, escape := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escape {
			value.WriteByte(c)
			escape = false
			active = true
			continue
		}
		if c == '\\' && quote != '\'' {
			escape = true
			active = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				value.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			active = true
		case ' ', '\t':
			if active {
				fields = append(fields, value.String())
				value.Reset()
				active = false
			}
		default:
			value.WriteByte(c)
			active = true
		}
	}
	if quote != 0 || escape {
		return nil, fmt.Errorf("incomplete quoted INPUT inventory argument")
	}
	if active {
		fields = append(fields, value.String())
	}
	return fields, nil
}

// InputComment identifies an actual comment option, not marker-looking text
// inside a longer quoted comment value.
func InputComment(fields []string) string {
	for i := 2; i+1 < len(fields); i++ {
		if fields[i] == "--comment" {
			return fields[i+1]
		}
	}
	return ""
}

// ValidateInputInventory checks the framing of an iptables -S INPUT result.
// Other owners' rule contents are intentionally not interpreted.
func ValidateInputInventory(raw string) error {
	policy := false
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields, err := InputInventoryFields(line)
		if err != nil {
			return err
		}
		if len(fields) == 3 && fields[0] == "-P" && fields[1] == "INPUT" && (fields[2] == "ACCEPT" || fields[2] == "DROP") && !policy {
			policy = true
			continue
		}
		if !policy || len(fields) < 2 || fields[0] != "-A" || fields[1] != "INPUT" {
			return fmt.Errorf("incomplete or invalid INPUT firewall inventory")
		}
		// Unknown extension options are valid inventory; check only core
		// tokens whose required argument is unambiguously missing.
		if len(fields) > 2 {
			switch fields[len(fields)-1] {
			case "-j", "--jump", "-g", "--goto", "-m", "-p", "-s", "-d", "-i", "-o", "--comment", "--dport", "--sport":
				// The last token may itself be a quoted comment value.
				if len(fields) < 4 || fields[len(fields)-2] != "--comment" {
					return fmt.Errorf("truncated INPUT inventory argument")
				}
			}
		}
	}
	if !policy {
		return fmt.Errorf("INPUT firewall policy not observed")
	}
	return nil
}

// InputMarkerCount and InputRulePosition are shared by native and Spoof
// transactions. Callers establish strict inventory validity and uniqueness
// before using the position as a compensation witness.
func InputMarkerCount(listing, marker string) int {
	count := 0
	for _, line := range strings.Split(listing, "\n") {
		fields, _ := InputInventoryFields(line)
		if InputComment(fields) == marker {
			count++
		}
	}
	return count
}
func InputRulePosition(listing, marker string) (int, []string) {
	position, index := 0, 0
	var others []string
	for _, line := range strings.Split(strings.TrimSpace(listing), "\n") {
		if fields, _ := InputInventoryFields(line); len(fields) >= 2 && fields[0] == "-A" && fields[1] == "INPUT" {
			index++
			if InputMarkerCount(line, marker) == 1 {
				position = index
				continue
			}
		}
		others = append(others, line)
	}
	return position, others
}
