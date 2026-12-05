package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// IPv4PrefixSet is an immutable, comparable set of canonical network CIDRs.
// Its private encoding keeps Link value equality and existing copy/clone
// semantics intact. Public JSON is an array, not this internal representation.
type IPv4PrefixSet struct {
	canonical string
}

func NewIPv4PrefixSet(values []string) (IPv4PrefixSet, error) {
	prefixes := make([]string, 0, len(values))
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return IPv4PrefixSet{}, fmt.Errorf("expected an explicit IPv4 network CIDR")
		}
		prefixes = append(prefixes, p.String())
	}
	slices.Sort(prefixes)
	return IPv4PrefixSet{canonical: strings.Join(slices.Compact(prefixes), ",")}, nil
}

func (s IPv4PrefixSet) Values() []string {
	if s.canonical == "" {
		return []string{}
	}
	return strings.Split(s.canonical, ",")
}

func (s IPv4PrefixSet) WireGuardArgument() string { return s.canonical }

func (s IPv4PrefixSet) MarshalJSON() ([]byte, error) { return json.Marshal(s.Values()) }

func (s *IPv4PrefixSet) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("routed prefix set must be an array")
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return fmt.Errorf("invalid routed prefix array")
	}
	set, err := NewIPv4PrefixSet(values)
	if err != nil {
		return err
	}
	*s = set
	return nil
}

// WireGuardRouting describes explicit additional IPv4 prefixes attributed
// to each endpoint. Inverting a Quick Link swaps the two sets. It does not
// grant authority to change host routes or other interfaces.
type WireGuardRouting struct {
	Local IPv4PrefixSet `json:"local_routed_prefixes,omitzero"`
	Peer  IPv4PrefixSet `json:"peer_routed_prefixes,omitzero"`
}

// WireGuardPeerAllowedIPs is the complete native cryptokey policy for the
// sole selected peer. The traditional peer Link Address /32 is retained.
func (l Link) WireGuardPeerAllowedIPs() IPv4PrefixSet {
	values := append(l.WireGuardRouting.Peer.Values(), netip.PrefixFrom(l.Addresses.Peer.Addr(), 32).String())
	set, _ := NewIPv4PrefixSet(values) // Link validation guarantees IPv4 addresses.
	return set
}
