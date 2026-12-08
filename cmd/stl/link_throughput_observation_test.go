package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type observationTestRunner struct {
	*throughputPreflightRunner
	snapshots int
	samples   int
	mode      string
	sampled   chan struct{}
}

func (r *observationTestRunner) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	cmd := name + " " + strings.Join(args, " ")
	if cmd == "ip -4 -json -statistics address show dev "+r.name {
		r.snapshots++
		if r.mode == "unavailable" {
			return linux.CommandResult{}, errors.New("private error that must not escape")
		}
		idx := r.observedIndex
		if r.mode == "initial_replacement" || (r.snapshots == 2 && r.mode == "replacement") {
			idx++
		}
		n := r.snapshots * 10
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"ifalias":"original","mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":31}],"stats64":{"rx":{"packets":%d,"dropped":0},"tx":{"packets":%d,"dropped":%d}}}]`, idx, r.name, r.link.Addresses.Local.Addr().String(), n, n, n))}, nil
	}
	if cmd == "tc -s -j qdisc show dev "+r.name {
		return linux.CommandResult{Stdout: []byte(`[{"kind":"fq_codel","handle":"1:","root":true,"drops":2}]`)}, nil
	}
	if cmd == "ip -4 -json address show dev "+r.name && r.snapshots > 0 {
		if r.mode == "ancillary_error" {
			return linux.CommandResult{}, errors.New("private error that must not escape")
		}
		idx := r.observedIndex
		if r.mode == "initial_replacement" || r.mode == "ancillary_conflict" || (r.mode == "replacement" && r.snapshots == 2) {
			idx++
		}
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"ifalias":"original","mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":31}]}]`, idx, r.name, r.link.Addresses.Local.Addr().String()))}, nil
	}
	if name == "env" && r.snapshots == 1 {
		result, err := r.throughputPreflightRunner.Run(ctx, name, args...)
		r.samples++
		if r.samples == 2 {
			r.sampled <- struct{}{}
		}
		return result, err
	}
	return r.throughputPreflightRunner.Run(ctx, name, args...)
}

func TestThroughputObservationOptionalAndIdentityAware(t *testing.T) {
	for _, mode := range []string{"measured", "replacement", "unavailable", "initial_replacement", "ancillary_error", "ancillary_conflict"} {
		t.Run(mode, func(t *testing.T) {
			_, link, opts, tool, route := fixtureThroughput(t)
			r := &observationTestRunner{throughputPreflightRunner: route, mode: mode, sampled: make(chan struct{}, 1)}
			opts.probeRunner = r
			tool.onCall = func() {
				if mode == "unavailable" || mode == "initial_replacement" || mode == "ancillary_conflict" {
					return
				}
				select {
				case <-r.sampled:
				case <-time.After(4 * time.Second):
					t.Fatal("no concurrent private echo")
				}
			}
			id := string(link.ID)
			code, out, errText := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--observe-load", "--json"}, opts)
			var result linkThroughputResult
			if err := json.Unmarshal([]byte(out), &result); err != nil || code != 0 || result.Load == nil || strings.Contains(out+errText, "private error") {
				t.Fatalf("optional observation broke transfer: %d %s %s %v", code, out, errText, err)
			}
			c := result.Comparison
			if c == nil || c.IperfVersion != "3.16" || c.StartUTC.IsZero() || c.EndUTC.Before(c.StartUTC) ||
				c.LocalAddress != link.Addresses.Local.String() || c.PeerAddress != link.Addresses.Peer.String() ||
				c.Encapsulation != link.Encapsulation || strings.Contains(out, "cJSON") {
				t.Fatalf("comparison metadata invalid: %+v", c)
			}
			o := result.Load
			if o.Window != "iperf_client_invocation" || o.PreflightQuality.PacketsReceived != 5 || result.ReceivedMbps != 9.9 {
				t.Fatal("measurement contract lost")
			}
			switch mode {
			case "measured", "ancillary_error":
				if o.CounterStatus != "partial" || o.CounterDeltas == nil || *o.CounterDeltas.TXDropped != 10 || *o.CounterDeltas.RXDropped != 0 ||
					o.Quality == nil || o.Quality.PacketsReceived < 1 || o.EffectiveMTU == nil || *o.EffectiveMTU != 1400 {
					t.Fatalf("bad observation: %+v", o)
				}
				tr := o.Traffic
				if tr == nil || tr.Deltas == nil || tr.Rates == nil || tr.Rates.TXPacketsPerSecond == nil || *tr.Rates.TXPacketsPerSecond <= 0 ||
					tr.Rates.TXBitsPerSecond != nil || tr.ElapsedSeconds == nil || len(tr.Findings) == 0 {
					t.Fatalf("shared load traffic invalid: %+v", tr)
				}
				if (mode == "ancillary_error" && tr.Qdisc.Status != "unavailable") || (mode == "measured" && tr.Qdisc.Status != "observed") {
					t.Fatalf("wrong optional queue status: %+v", tr.Qdisc)
				}
			case "replacement":
				if o.Reason != "interface_identity_changed" || o.Quality != nil || o.CounterDeltas != nil || o.EffectiveMTU != nil || o.Traffic != nil {
					t.Fatalf("replacement falsely attributed: %+v", o)
				}
			case "unavailable", "initial_replacement", "ancillary_conflict":
				if o.Reason != "interface_before_unverified" || o.Quality != nil || o.CounterDeltas != nil || o.Traffic != nil {
					t.Fatalf("unavailable falsely attributed: %+v", o)
				}
				if r.samples != 0 || route.probes != 6 || tool.calls != 1 {
					t.Fatal("unavailable observation changed benchmark traffic or emitted loaded probes")
				}
			}
		})
	}
}

// Reuse the WSS health fixture and the committed activation witness. The
// legacy WSS preflight itself does not contain an interface index.
type wssLoadTestRunner struct {
	*localWSSHealthRunner
	snapshots int
	sampled   chan struct{}
}

func (r *wssLoadTestRunner) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	if name == "ip" && strings.Join(args, " ") == "-4 -json -statistics address show dev "+r.iface {
		r.snapshots++
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":33,"ifname":%q,"mtu":1420,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":30}],"stats64":{"rx":{"bytes":%d},"tx":{"bytes":%d}}}]`, r.iface, r.addr, 100*r.snapshots, 200*r.snapshots))}, nil
	}
	out, err := r.localWSSHealthRunner.Run(ctx, name, args...)
	if name == "env" && r.snapshots == 1 && err == nil {
		select {
		case r.sampled <- struct{}{}:
		default:
		}
	}
	return out, err
}
func TestWSSThroughputObservationUsesCommittedActivationWitness(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index int
	}{{"matching", 33}, {"foreign", 34}, {"unavailable", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			opts, link, _, _, _ := savedExternalWSSFixture(t)
			iface, _ := wgbackend.InterfaceName(link.ID)
			claim := domain.ResourceClaim{Kind: domain.ResourceInterface, Key: iface}
			if err := state.NewFileStore(opts.stateRoot).Update(t.Context(), func(s *state.Snapshot) error {
				r, _ := s.Find(link.ID)
				r.OwnedResources = []domain.ResourceClaim{claim}
				s.Upsert(r)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			witness := &activationStatusFixture{kind: link.Backend, expectedClaim: claim, seen: backend.LocalActivation{State: "up", IfIndex: tc.index}}
			opts.backends = []backend.Backend{witness}
			opts.wssObserver = func(context.Context, string, linux.BoundedRunner, domain.Link) (WSSLinkDiagnostics, error) {
				return WSSLinkDiagnostics{IfIndex: 33, KernelWireGuardPresent: true, WGIngressGuardActive: true, WSSHelperActive: true}, nil
			}
			r := &wssLoadTestRunner{localWSSHealthRunner: &localWSSHealthRunner{addr: link.Addresses.Local.Addr().String(), peer: link.Addresses.Peer.Addr().String(), iface: iface, pubkey: link.WireGuard.LocalPublicKey, listenPort: link.WireGuard.ListenPort}, sampled: make(chan struct{}, 1)}
			tool := &throughputFakeTool{output: goodIperfJSON, versionOutput: "iperf 3.16 (cJSON 1.7.15)\n"}
			if tc.index == 33 {
				tool.onCall = func() {
					select {
					case <-r.sampled:
					case <-time.After(4 * time.Second):
						t.Fatal("no attributed WSS echo")
					}
				}
			}
			opts.probeRunner, opts.throughputRunner = r, tool
			id := string(link.ID)
			code, raw, stderr := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--observe-load", "--json"}, opts)
			var result linkThroughputResult
			if code != 0 || stderr != "" || json.Unmarshal([]byte(raw), &result) != nil || result.Load == nil || result.ReceivedMbps != 9.9 || tool.calls != 1 || witness.observations != 1 {
				t.Fatalf("WSS observation changed benchmark: %d %s %s", code, raw, stderr)
			}
			if tc.index == 33 {
				if result.Load.Traffic == nil || result.Load.Traffic.Rates == nil || result.Load.Quality == nil || r.snapshots != 2 {
					t.Fatalf("matching WSS witness lost: %+v", result.Load)
				}
			} else if result.Load.Reason != "interface_before_unverified" || result.Load.Traffic != nil || result.Load.Quality != nil || r.probes != 5 {
				t.Fatalf("unverified WSS statistics attributed: %+v", result.Load)
			}
		})
	}
}
