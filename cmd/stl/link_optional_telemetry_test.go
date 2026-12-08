//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	ipip "github.com/ach1992/simple-tun-link/internal/backend/ipip"
	l2tp "github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	wg "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/quichelper"
)

type optionalL2TPObserver struct {
	backend.Backend
	value l2tp.DiagnosticState
	err   error
}

func (*optionalL2TPObserver) Kind() domain.Backend { return domain.BackendL2TPv3 }
func (*optionalL2TPObserver) Capability(context.Context, domain.Link) (linux.CapabilityStatus, error) {
	return linux.CapabilityStatus{Available: true}, nil
}
func (o *optionalL2TPObserver) DiagnosticState(context.Context, domain.Link) (l2tp.DiagnosticState, error) {
	return o.value, o.err
}

type optionalWSSObserver struct {
	backend.Backend
	value backend.ManagedWGDiagnostic
	err   error
}

func (*optionalWSSObserver) Kind() domain.Backend { return domain.BackendWireGuardWSS }
func (o *optionalWSSObserver) WSSDiagnostic(context.Context, domain.Link) (backend.ManagedWGDiagnostic, error) {
	return o.value, o.err
}

// Public projections consume the real backend contracts tested separately
// with acquisition/identity fault injection. This matrix prevents the CLI
// and health aggregator from reintroducing a counter admission dependency.
func TestOptionalTelemetryPublicReadPaths(t *testing.T) {
	for _, kind := range []domain.Backend{domain.BackendGRE, domain.BackendIPIP, domain.BackendL2TPv3, domain.BackendWireGuard, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC} {
		for _, scenario := range []string{"unavailable", "zero", "identity failed"} {
			t.Run(string(kind)+"/"+scenario, func(t *testing.T) {
				var rx, tx *uint64
				var hs *int64
				var fault error
				if scenario == "zero" {
					rx, tx, hs = new(uint64), new(uint64), new(int64)
				}
				if scenario == "identity failed" {
					fault = errors.New("required runtime not verified")
				}
				packet := linux.InterfaceCounters{RXPackets: rx, TXPackets: tx}
				var options *runtimeOptions
				var link domain.Link
				var probes func() int
				var field string
				var unit string
				switch kind {
				case domain.BackendGRE:
					root, l, b, r := fixtureDiagnose(t)
					link = l
					b.state.InterfaceCounters, b.err = packet, fault
					options = &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}, probeRunner: r}
					probes = func() int { return r.probes }
					field = "gre_state"
					unit = "packets"
				case domain.BackendIPIP:
					l := fixtureReadLink("lnk_88888888888888888888888888888888", "10.80.80.0/31", "10.80.80.1/31", domain.BackendIPIP)
					// Isolate the one selected Link, including the all-Link read path.
					root := filepath.Join(t.TempDir(), "state")
					storeReadLinks(t, root, l)
					link = l
					name, _ := ipip.InterfaceName(l.ID)
					b := &readIPIPDiagnosticBackend{capability: linux.CapabilityStatus{Available: true}, state: ipip.DiagnosticState{Interface: name, IfIndex: 77, Encapsulation: l.Encapsulation, InterfaceCounters: packet}, err: fault}
					r := &readGREProbeRunner{link: l, name: name, observedIndex: 77}
					options = &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}, probeRunner: r}
					probes = func() int { return r.probes }
					field = "ipip_state"
					unit = "packets"
				case domain.BackendL2TPv3:
					root := filepath.Join(t.TempDir(), "state")
					link = fixtureReadLink("lnk_55555555555555555555555555555555", "10.83.10.1/30", "10.83.10.2/30", kind)
					storeReadLinks(t, root, link)
					name, _ := l2tp.InterfaceName(link.ID)
					b := &optionalL2TPObserver{value: l2tp.DiagnosticState{Interface: name, IfIndex: 77, Encapsulation: link.Encapsulation, InterfaceCounters: packet}, err: fault}
					r := &readGREProbeRunner{link: link, name: name, observedIndex: 77}
					options = &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}, probeRunner: r}
					probes = func() int { return r.probes }
					field = "l2tpv3_state"
					unit = "packets"
				case domain.BackendWireGuard:
					root, l, b, r := fixtureWireGuardDiagnose(t)
					link = l
					b.state.RXBytes, b.state.TXBytes, b.state.LatestHandshakeUnix, b.err = rx, tx, hs, fault
					options = &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}, probeRunner: r}
					probes = func() int { return r.probes }
					field = "wireguard_state"
					unit = "bytes"
				case domain.BackendWireGuardWSS:
					o, l, _, _, _ := savedExternalWSSFixture(t)
					options, link = o, l
					name, _ := wg.InterfaceName(link.ID)
					b := &optionalWSSObserver{value: backend.ManagedWGDiagnostic{Interface: name, IfIndex: 33, KernelPresent: true, GuardActive: true, HelperActive: true, HelperLoaded: true, RXBytes: rx, TXBytes: tx, LatestHandshakeUnix: hs}, err: fault}
					r := &localWSSHealthRunner{addr: link.Addresses.Local.Addr().String(), peer: link.Addresses.Peer.Addr().String(), iface: name}
					options.backends = []backend.Backend{b}
					options.probeRunner = r
					probes = func() int { return r.probes }
					field = "wss_state"
					unit = "bytes"
				case domain.BackendWireGuardQUIC:
					o, offer, _, _ := quicSavedUIFixture(t)
					options, link = o, offer.Sender
					name, _ := wg.InterfaceName(link.ID)
					options.quicObserver = func(context.Context, domain.LinkID) (app.QUICInspection, error) {
						return app.QUICInspection{Interface: name, IfIndex: 33, KernelPresent: true, GuardActive: true, HelperActive: true, HelperLoaded: true, RXBytes: rx, TXBytes: tx, LatestHandshakeUnix: hs}, fault
					}
					options.quicHelperObserver = func(context.Context, domain.Link) (quichelper.HelperDiagnostics, error) {
						return quichelper.HelperDiagnostics{GuardObserved: true, HelperObserved: true, GuardPresent: true, HelperPresent: true, HelperLoaded: true, State: "active", JournalState: "observed"}, nil
					}
					r := &localWSSHealthRunner{addr: link.Addresses.Local.Addr().String(), peer: link.Addresses.Peer.Addr().String(), iface: name}
					options.probeRunner = r
					probes = func() int { return r.probes }
					field = "quic_state"
					unit = "bytes"
				}
				run := func(args ...string) (int, []byte) {
					var out, stderr bytes.Buffer
					code := runWithRuntime(args, &out, &stderr, options)
					if stderr.Len() != 0 {
						t.Fatalf("unexpected stderr: %s", stderr.String())
					}
					return code, out.Bytes()
				}
				checkCounters := func(data json.RawMessage) {
					var fields map[string]json.RawMessage
					if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
						t.Fatalf("missing state: %s %v", data, err)
					}
					for _, k := range []string{"rx_" + unit, "tx_" + unit} {
						raw, present := fields[k]
						if scenario == "zero" && (!present || string(raw) != "0") || scenario == "unavailable" && present {
							t.Fatalf("incorrect counter %s: %s", k, data)
						}
					}
				}
				code, raw := run("link", "status", string(link.ID), "--json")
				var status map[string]json.RawMessage
				if err := json.Unmarshal(raw, &status); err != nil {
					t.Fatalf("status not JSON: %s", raw)
				}
				if fault != nil {
					if code == 0 || string(status["interface_verified"]) == "true" || probes() != 0 {
						t.Fatalf("unverified runtime accepted: %d %s", code, raw)
					}
				} else {
					if code != 0 || string(status["interface_verified"]) != "true" || probes() != 0 {
						t.Fatalf("valid local runtime discarded: %d %s", code, raw)
					}
					checkCounters(status[field])
					if unit == "bytes" {
						var stateFields map[string]json.RawMessage
						if err := json.Unmarshal(status[field], &stateFields); err != nil {
							t.Fatal(err)
						}
						key := "last_handshake_unix"
						if kind == domain.BackendWireGuard {
							key = "latest_handshake_unix"
						}
						value, present := stateFields[key]
						if scenario == "zero" && (!present || string(value) != "0") || scenario == "unavailable" && present {
							t.Fatalf("handshake presence incorrect: %s", status[field])
						}
					}
				}
				if kind == domain.BackendWireGuardWSS || kind == domain.BackendWireGuardQUIC {
					command := "diagnose-wss"
					if kind == domain.BackendWireGuardQUIC {
						command = "diagnose-quic"
					}
					code, raw = run("link", command, string(link.ID), "--json")
					if fault != nil {
						if code == 0 || probes() != 0 {
							t.Fatalf("managed dedicated observation accepted unverified identity: %d %s", code, raw)
						}
					} else {
						if code != 0 || probes() != 0 {
							t.Fatalf("managed dedicated observation lost local identity: %d %s", code, raw)
						}
						checkCounters(raw)
					}
				}
				code, raw = run("link", "diagnose", string(link.ID), "--json")
				var report diagnostics.Report
				if fault != nil {
					if code == 0 || probes() != 0 {
						t.Fatalf("unverified runtime probed: %d %s", code, raw)
					}
				} else if code != 0 || json.Unmarshal(raw, &report) != nil || report.Quality.PacketsReceived != 5 {
					t.Fatalf("independent quality observation discarded: %d %s", code, raw)
				}
				if fault == nil && kind != domain.BackendWireGuardWSS && kind != domain.BackendWireGuardQUIC {
					var full map[string]json.RawMessage
					_ = json.Unmarshal(raw, &full)
					checkCounters(full["state"])
				}
				code, raw = run("link", "diagnose", "--all", "--json")
				var all healthCenterResponse
				if json.Unmarshal(raw, &all) != nil || len(all.Checks) != 1 {
					t.Fatalf("unexpected health inventory: %d %s", code, raw)
				}
				if fault != nil {
					if all.Observed != 0 || probes() != 0 {
						t.Fatalf("unverified runtime reported healthy: %s", raw)
					}
				} else {
					if code != 0 || all.Observed != 1 || all.Checks[0].Observed == nil {
						t.Fatalf("valid runtime not measured: %d %s", code, raw)
					}
					d := all.Checks[0].Observed
					if unit == "bytes" && (scenario == "zero" && (d.LatestHandshakeUnix == nil || *d.LatestHandshakeUnix != 0) || scenario == "unavailable" && d.LatestHandshakeUnix != nil) {
						t.Fatalf("aggregate handshake availability incorrect: %s", raw)
					}
					if scenario == "zero" && (d.RX == nil || *d.RX != 0 || d.TX == nil || *d.TX != 0 || d.CounterUnit != unit) || scenario == "unavailable" && (d.RX != nil || d.TX != nil || d.CounterUnit != "") {
						t.Fatalf("aggregate fabricated or lost counters: %s", raw)
					}
				}
			})
		}
	}
}
