package linux

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// This verifier is intentionally an effect proof for a small, ordinary
// nftables NAT grammar, not a Docker/chain-name allowlist or a firewall
// interpreter. Every reachable rule is inspected, even if its caller's
// predicate would happen to exclude the protected packet.
func wgDisjointPreroutingNAT(root string, chains map[string]wssWGHostChain, rules map[string][]wssWGHostRule, ports map[uint16]struct{}) bool {
	// Iterative graph traversal keeps work bounded by the captured ruleset;
	// a missing, hooked or cyclic jump target never establishes compatibility.
	type frame struct {
		key  string
		next int
	}
	stack := []frame{{key: root}}
	active := map[string]bool{root: true}
	done := map[string]bool{}
	for len(stack) > 0 {
		f := &stack[len(stack)-1]
		rs := rules[f.key]
		if f.next == len(rs) {
			done[f.key] = true
			delete(active, f.key)
			stack = stack[:len(stack)-1]
			continue
		}
		r := rs[f.next]
		f.next++
		target, ok := wgDisjointNATRule(r, ports)
		if !ok {
			return false
		}
		if target == "" {
			continue
		}
		key := wssWGChainKey(r.Family, r.Table, target)
		c, exists := chains[key]
		if !exists || c.Hook != "" || c.Type != "" || c.Policy != "" || len(c.Prio) != 0 || active[key] {
			return false
		}
		if !done[key] {
			active[key] = true
			stack = append(stack, frame{key: key})
		}
	}
	return true
}

func wgDisjointNATRule(r wssWGHostRule, ports map[uint16]struct{}) (string, bool) {
	disjoint := false
	for i, raw := range r.Expr {
		var expr map[string]json.RawMessage
		if json.Unmarshal(raw, &expr) != nil || len(expr) != 1 {
			return "", false
		}
		for kind, value := range expr {
			switch kind {
			case "match":
				safe, excludes := wgNATReadOnlyMatch(value, ports)
				if !safe {
					return "", false
				}
				disjoint = disjoint || excludes
			case "xt":
				// iptables-nft may expose a compat expression instead of
				// native nft syntax. addrtype is only a packet predicate;
				// all reachable paths are checked independently of it.
				// The opaque DNAT target is admitted only when a preceding
				// predicate already proves that it cannot run on a
				// protected UDP packet. Do not trust other xt extensions.
				var v struct {
					Type string `json:"type"`
					Name string `json:"name"`
				}
				if (r.Family != "ip" && r.Family != "ip6") || decodeWSSNFTObject(value, &v) != nil {
					return "", false
				}
				switch {
				case v.Type == "match" && v.Name == "addrtype":
				case v.Type == "target" && v.Name == "DNAT":
					return "", i == len(r.Expr)-1 && disjoint
				default:
					return "", false
				}
			case "counter":
				var c struct {
					Packets *uint64 `json:"packets"`
					Bytes   *uint64 `json:"bytes"`
				}
				if decodeWSSNFTObject(value, &c) != nil || c.Packets == nil || c.Bytes == nil {
					return "", false
				}
			case "jump", "goto":
				var v struct {
					Target string `json:"target"`
				}
				if i != len(r.Expr)-1 || decodeWSSNFTObject(value, &v) != nil || v.Target == "" {
					return "", false
				}
				return v.Target, true
			case "accept", "return":
				return "", i == len(r.Expr)-1 && string(value) == "null"
			case "dnat":
				// A translation is harmless to the protected listener path
				// only if a preceding, understood match excludes every
				// protected UDP destination. Never infer that from the
				// translated address or a foreign chain name.
				return "", i == len(r.Expr)-1 && disjoint && wgFixedDNAT(value, r.Family)
			default:
				return "", false
			}
		}
	}
	return "", true // matches/counters alone cannot transform a packet
}

func wgNATReadOnlyMatch(raw json.RawMessage, ports map[uint16]struct{}) (safe, disjoint bool) {
	var m struct {
		Op    string                     `json:"op"`
		Left  map[string]json.RawMessage `json:"left"`
		Right json.RawMessage            `json:"right"`
	}
	if decodeWSSNFTObject(raw, &m) != nil || len(m.Left) != 1 ||
		(m.Op != "==" && m.Op != "!=") || len(m.Right) == 0 {
		return false, false
	}
	// Match RHSs in this grammar are literal strings/numbers or a literal
	// IP prefix. Do not accept a map, dynamic lookup, or an unknown object.
	var str string
	var number uint32
	isString := len(m.Right) > 0 && m.Right[0] == '"' && json.Unmarshal(m.Right, &str) == nil
	isNumber := len(m.Right) > 0 && m.Right[0] >= '0' && m.Right[0] <= '9' && json.Unmarshal(m.Right, &number) == nil
	var prefix struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  *int   `json:"len"`
		} `json:"prefix"`
	}
	isPrefix := false
	if decodeWSSNFTObject(m.Right, &prefix) == nil && prefix.Prefix != nil && prefix.Prefix.Len != nil {
		a, err := netip.ParseAddr(prefix.Prefix.Addr)
		isPrefix = err == nil && a.Zone() == "" && *prefix.Prefix.Len >= 0 && *prefix.Prefix.Len <= a.BitLen()
	}
	for kind, value := range m.Left {
		switch kind {
		case "fib":
			var v struct {
				Result string   `json:"result"`
				Flags  []string `json:"flags"`
			}
			return decodeWSSNFTObject(value, &v) == nil && v.Result == "type" &&
				len(v.Flags) == 1 && v.Flags[0] == "daddr" && isString, false
		case "meta":
			var v struct {
				Key string `json:"key"`
			}
			if decodeWSSNFTObject(value, &v) != nil {
				return false, false
			}
			switch v.Key {
			case "iifname", "oifname", "nfproto":
				return isString, false
			case "iif", "oif":
				return isNumber, false
			case "l4proto":
				return isString || isNumber, m.Op == "==" && (isString && str == "tcp" || isNumber && number == 6)
			}
		case "payload":
			var v struct {
				Protocol string `json:"protocol"`
				Field    string `json:"field"`
			}
			if decodeWSSNFTObject(value, &v) != nil {
				return false, false
			}
			switch v.Protocol {
			case "ip", "ip6":
				return (v.Field == "saddr" || v.Field == "daddr") && (isString || isPrefix), false
			case "tcp", "udp":
				if (v.Field != "sport" && v.Field != "dport") || !isNumber || number > 65535 {
					return false, false
				}
				if v.Protocol == "tcp" {
					// nft's named TCP payload expression has a TCP
					// protocol dependency, unlike a raw offset load.
					return true, true
				}
				_, overlaps := ports[uint16(number)]
				return true, v.Field == "dport" && m.Op == "==" && !overlaps
			}
		}
	}
	return false, false
}

func wgFixedDNAT(raw json.RawMessage, family string) bool {
	var v struct {
		Addr   string  `json:"addr"`
		Port   *uint16 `json:"port"`
		Family string  `json:"family"`
	}
	if decodeWSSNFTObject(raw, &v) != nil {
		return false
	}
	a, err := netip.ParseAddr(v.Addr)
	if err != nil || a.Zone() != "" || v.Port != nil && *v.Port == 0 {
		return false
	}
	switch family {
	case "ip":
		return a.Is4() && (v.Family == "" || v.Family == "ip")
	case "ip6":
		return a.Is6() && !a.Is4In6() && (v.Family == "" || v.Family == "ip6")
	case "inet":
		return a.Is4() && v.Family == "ip" || a.Is6() && !a.Is4In6() && v.Family == "ip6"
	}
	return false
}

// Only fixed enum values and the numeric kernel priority are retained.
// Foreign names, rules, comments and raw subprocess output are not public.
func newWGPreGuardConflict(c wssWGHostChain, priority int) error {
	chainType := "unknown"
	switch c.Type {
	case "filter", "nat", "route":
		chainType = c.Type
	}
	family := "unknown"
	switch c.Family {
	case "ip", "ip6", "inet", "bridge", "netdev", "arp":
		family = c.Family
	}
	detail := fmt.Sprintf("WG firewall coexistence unverified: active foreign pre-guard hook (family=%s hook=%s type=%s priority=%d)", family, c.Hook, chainType, priority)
	e := stlerr.New(stlerr.CodeValidate, "", "", "", detail)
	e.ReasonCode = "wg_firewall_pre_guard_conflict"
	e.NextStep = detail + ". Inspect the local nftables policy with the firewall owner. Do not flush or bypass the WG ingress guard; retry only after compatible policy and exact Link identity are verified."
	return e
}

// The stage is authored by the fixed probe, not taken from the runner or
// its output. Preserve errors.Is/As for timeout and exit status diagnostics.
func wgFirewallInventoryError(stage string, cause error) error {
	e := stlerr.Wrap(stlerr.CodeInspect, "", "", "", "WG firewall inventory unverified: "+stage, cause)
	e.ReasonCode = "wg_firewall_inventory_unverified"
	e.NextStep = e.Detail + ". Recheck local nftables and both iptables backends; missing or ambiguous inventory is not a compatible firewall. Preserve existing rules and Link credentials."
	return e
}
