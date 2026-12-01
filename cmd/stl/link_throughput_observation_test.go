package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/linux"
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
		if r.snapshots == 2 && r.mode == "replacement" {
			idx++
		}
		n := r.snapshots * 10
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"ifalias":"original","mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":31}],"stats64":{"rx":{"packets":%d,"dropped":0},"tx":{"packets":%d,"dropped":%d}}}]`, idx, r.name, r.link.Addresses.Local.Addr().String(), n, n, n))}, nil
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
	for _, mode := range []string{"measured", "replacement", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			_, link, opts, tool, route := fixtureThroughput(t)
			r := &observationTestRunner{throughputPreflightRunner: route, mode: mode, sampled: make(chan struct{}, 1)}
			opts.probeRunner = r
			tool.onCall = func() {
				if mode == "unavailable" {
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
			case "measured":
				if o.CounterStatus != "partial" || o.CounterDeltas == nil || *o.CounterDeltas.TXDropped != 10 || *o.CounterDeltas.RXDropped != 0 ||
					o.Quality == nil || o.Quality.PacketsReceived < 1 || o.EffectiveMTU == nil || *o.EffectiveMTU != 1400 {
					t.Fatalf("bad observation: %+v", o)
				}
				tr := o.Traffic
				if tr == nil || tr.Deltas == nil || tr.Rates == nil || tr.Rates.TXPacketsPerSecond == nil || *tr.Rates.TXPacketsPerSecond <= 0 ||
					tr.Rates.TXBitsPerSecond != nil || tr.ElapsedSeconds == nil || len(tr.Findings) == 0 {
					t.Fatalf("shared load traffic invalid: %+v", tr)
				}
			case "replacement":
				if o.Reason != "interface_identity_changed" || o.Quality != nil || o.CounterDeltas != nil || o.EffectiveMTU != nil || o.Traffic != nil {
					t.Fatalf("replacement falsely attributed: %+v", o)
				}
			case "unavailable":
				if o.Reason != "interface_before_unverified" || o.Quality != nil || o.CounterDeltas != nil || o.Traffic != nil {
					t.Fatalf("unavailable falsely attributed: %+v", o)
				}
			}
		})
	}
}
