package linux

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Sanitized shape observed from actual Debian iptables-nft 1.8.11 / nft 1.1.3.
const compatNAT = `{"nftables":[
{"metainfo":{"version":"1.1.3","json_schema_version":1}},
{"table":{"family":"ip","name":"nat"}},
{"chain":{"family":"ip","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
{"chain":{"family":"ip","table":"nat","name":"container_ports"}},
{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":0,"bytes":0}},{"jump":{"target":"container_ports"}}]}},
{"rule":{"family":"ip","table":"nat","chain":"container_ports","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"example0"}},{"return":null}]}},
{"rule":{"family":"ip","table":"nat","chain":"container_ports","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},{"counter":{"packets":0,"bytes":0}},{"xt":{"type":"target","name":"DNAT"}}]}},
{"table":{"family":"ip6","name":"nat"}},
{"chain":{"family":"ip6","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
{"chain":{"family":"ip6","table":"nat","name":"container_ports"}},
{"rule":{"family":"ip6","table":"nat","chain":"PREROUTING","expr":[{"xt":{"type":"match","name":"addrtype"}},{"jump":{"target":"container_ports"}}]}},
{"rule":{"family":"ip6","table":"nat","chain":"container_ports","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":18053}},{"xt":{"type":"target","name":"DNAT"}}]}}
]}`

func TestWGPreroutingNATEffectProof(t *testing.T) {
	wss := wssGuardFixture(t)
	quic, err := NewQUICWGIngressPlan("lnk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 51820, strings.Repeat("1", 32))
	if err != nil {
		t.Fatal(err)
	}
	native := strings.ReplaceAll(compatNAT, `{"xt":{"type":"match","name":"addrtype"}}`, `{"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}}`)
	native = strings.Replace(native, `{"xt":{"type":"target","name":"DNAT"}}`, `{"dnat":{"addr":"192.0.2.10","port":80}}`, 1)
	native = strings.Replace(native, `{"xt":{"type":"target","name":"DNAT"}}`, `{"dnat":{"addr":"2001:db8::10","port":53}}`, 1)
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"compat", compatNAT, true},
		{"native", native, true},
		{"names_irrelevant", strings.ReplaceAll(compatNAT, "container_ports", "arbitrary"), true},
		{"overlapping_ipv6", strings.ReplaceAll(compatNAT, "18053", "51820"), false},
		{"overlapping_native", strings.ReplaceAll(native, "18053", "51820"), false},
		{"unknown_target", strings.ReplaceAll(compatNAT, `"DNAT"`, `"UNKNOWN"`), false},
		{"unknown_match", strings.ReplaceAll(compatNAT, `"addrtype"`, `"UNKNOWN"`), false},
		{"unknown_jump", strings.Replace(compatNAT, `"target":"container_ports"`, `"target":"missing"`, 1), false},
		{"cycle", strings.Replace(compatNAT, `{"return":null}`, `{"jump":{"target":"container_ports"}}`, 1), false},
		{"negated_udp", strings.Replace(compatNAT, `"op":"==","left":{"payload":{"protocol":"udp"`, `"op":"!=","left":{"payload":{"protocol":"udp"`, 1), false},
		{"unconditional_dnat", strings.Replace(compatNAT, `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":18053}},`, "", 1), false},
		{"unknown_effect", strings.Replace(compatNAT, `{"return":null}`, `{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, check := range []func(WGFirewallEvidence) error{wss.CheckWSSWGFirewallCoexistence, quic.CheckQUICWGFirewallCoexistence} {
				e := check(wssHostEvidence(tc.raw))
				if (e == nil) != tc.ok {
					t.Fatalf("compatibility=%v want=%v error=%v", e == nil, tc.ok, e)
				}
				if e != nil && stlerr.Public(e).ReasonCode != "wg_firewall_pre_guard_conflict" {
					t.Fatalf("missing typed firewall reason: %v", e)
				}
			}
		})
	}
}

func TestWGPreroutingNATProtectsAttestedSiblingPorts(t *testing.T) {
	old := wssGuardFixture(t)
	next, err := NewWSSWGIngressPlan("lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 51831)
	if err != nil {
		t.Fatal(err)
	}
	var a, b struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(validWSSNFTSnapshot()), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(compatNAT, "18053", "51820")), &b); err != nil {
		t.Fatal(err)
	}
	a.Nftables = append(a.Nftables, b.Nftables[1:]...)
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if err = next.CheckWSSWGFirewallCoexistenceWithVerifiedGuards(wssHostEvidence(string(raw)), []WSSWGIngressPlan{old}); err == nil {
		t.Fatal("NAT overlapped sibling port but was admitted")
	}
	raw = []byte(strings.ReplaceAll(string(raw), `"right":51820}},{"xt"`, `"right":18053}},{"xt"`))
	if err = next.CheckWSSWGFirewallCoexistenceWithVerifiedGuards(wssHostEvidence(string(raw)), []WSSWGIngressPlan{old}); err != nil {
		t.Fatal(err)
	}
}
