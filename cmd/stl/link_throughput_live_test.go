package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// Opt-in, loopback-only integration of the exact CLI options, real tool
// output and numeric projection. No installed STL, services or public peers.
func TestThroughputLiveIperfLoopback(t *testing.T) {
	if os.Getenv("STL_LIVE_IPERF_LOOPBACK") != "1" {
		t.Skip("explicit loopback iperf3 test not requested")
	}
	tool := linux.ExecRunner{Timeout: 10 * time.Second}
	ver, err := tool.RunBounded(context.Background(), linux.CaptureLimits{Stdout: 2048, Stderr: 1024}, "iperf3", "--version")
	if err != nil || !knownSafeIperf3TCPDeviceBinding(ver.Stdout) {
		t.Fatalf("compatible real iperf3 required: %v", err)
	}
	for _, protocol := range []string{"tcp", "udp"} {
		for _, direction := range []string{"local_to_peer", "peer_to_local"} {
			t.Run(protocol+"/"+direction, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port := l.Addr().(*net.TCPAddr).Port
				_ = l.Close()
				server := exec.CommandContext(ctx, "iperf3", "--server", "--bind", "127.0.0.1", "--bind-dev", "lo", "--port", strconv.Itoa(port), "--one-off", "--json")
				if err := server.Start(); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- server.Wait() }()
				defer func() { cancel(); <-done }()
				for {
					if ctx.Err() != nil {
						t.Fatal("loopback listener not ready")
					}
					s, err := tool.Run(ctx, "ss", "-Hltn", "sport", "=", ":"+strconv.Itoa(port))
					// ss includes the device zone on some kernels/iproute2 versions.
					if err == nil && (strings.Contains(string(s.Stdout), "127.0.0.1:"+strconv.Itoa(port)) ||
						strings.Contains(string(s.Stdout), "127.0.0.1%lo:"+strconv.Itoa(port))) {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal("loopback listener not ready")
					case <-time.After(20 * time.Millisecond):
					}
				}
				rate := uint64(5000000)
				o := throughputOptions{id: domain.LinkID("lnk_1234567890abcdef1234567890abcdef"), seconds: 1, port: port, parallel: 2,
					protocol: protocol, bitrate: &rate}
				if protocol == "udp" {
					o.payload = 1200
				}
				raw, err := tool.RunBounded(ctx, linux.CaptureLimits{Stdout: o.captureLimit(), Stderr: 2048}, "iperf3",
					o.clientArgs("127.0.0.1", "127.0.0.1", "lo", direction)...)
				if err != nil {
					t.Fatalf("real iperf3 client: %v", err)
				}
				got, err := parseThroughputOutput(raw.Stdout, o, domain.BackendGRE, direction)
				if err != nil || got.ReceivedBytes == 0 || got.SentBytes == 0 || got.Direction != direction ||
					(protocol == "udp" && (got.UDPJitterMs == nil || got.UDPLossPct == nil || got.PayloadBytes == nil)) {
					t.Fatalf("real tool output did not project correctly: %+v err=%v", got, err)
				}
				t.Logf("iperf3 real %s %s: receiver %.3f Mbps, %d bytes", protocol, direction, got.ReceivedMbps, got.ReceivedBytes)
			})
		}
	}
}

// The namespace driver supplies only a fresh private veth pair and an
// explicitly started loopback-equivalent test listener, not an installed Link.
func TestThroughputLiveObservation(t *testing.T) {
	if os.Getenv("STL_LIVE_IPERF_NETNS") != "1" {
		t.Skip("explicit disconnected namespace test required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated mapped-root test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	r := linux.ExecRunner{Timeout: 10 * time.Second}
	routes, err := r.Run(ctx, "ip", "-4", "route", "show", "default")
	if err != nil || len(strings.TrimSpace(string(routes.Stdout))) != 0 {
		t.Fatal("refusing live observer outside disconnected namespace")
	}
	link := fixtureReadLink("lnk_1234567890abcdef1234567890abcdef", "10.90.19.1/30", "10.90.19.2/30", domain.BackendGRE)
	iface, err := net.InterfaceByName("stltdataa")
	if err != nil {
		t.Fatal(err)
	}
	o := prepareThroughputObserver(ctx, link, iface.Name, iface.Index, r, diagnostics.QualityResult{})
	if !o.hasBefore {
		t.Fatal("real interface snapshot failed")
	}
	rate := uint64(5000000)
	opts := throughputOptions{id: link.ID, seconds: 3, parallel: 2, port: 5203, protocol: "tcp", bitrate: &rate}
	o.begin(ctx)
	result, err := r.RunBounded(ctx, linux.CaptureLimits{Stdout: opts.captureLimit(), Stderr: 2048}, "iperf3", opts.clientArgs("10.90.19.1", "10.90.19.2", "stltdataa", "local_to_peer")...)
	o.end()
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseThroughputOutput(result.Stdout, opts, link.Backend, "local_to_peer")
	if err != nil || m.ReceivedBytes == 0 {
		t.Fatalf("transfer not verified: %+v %v", m, err)
	}
	observed := o.finish(ctx)
	if observed.Quality == nil || observed.Quality.PacketsReceived < 2 || observed.Quality.P95RTTMs == nil ||
		observed.CounterStatus != "measured" || observed.CounterDeltas == nil || observed.CounterDeltas.TXBytes == nil ||
		*observed.CounterDeltas.TXBytes < m.ReceivedBytes || observed.EffectiveMTU == nil || *observed.EffectiveMTU != 1500 {
		t.Fatalf("real observer incomplete: %+v", observed)
	}
	traffic := observed.Traffic
	if traffic == nil || traffic.Rates == nil || traffic.Rates.TXBitsPerSecond == nil || *traffic.Rates.TXBitsPerSecond <= 0 ||
		traffic.ElapsedSeconds == nil || *traffic.ElapsedSeconds < observed.ClientWindowSeconds ||
		traffic.Qdisc.Status != "observed" || len(traffic.Qdisc.Queues) == 0 {
		t.Fatalf("shared real traffic projection incomplete: %+v", traffic)
	}
	t.Log("STL_THROUGHPUT_SHARED_TRAFFIC=PASS")
	t.Logf("THROUGHPUT_LIVE_OBSERVATION=PASS receiver_bytes=%d sampled_replies=%d p95_ms=%.3f local_tx_bytes=%d local_tx_drops=%d", m.ReceivedBytes, observed.Quality.PacketsReceived, *observed.Quality.P95RTTMs, *observed.CounterDeltas.TXBytes, *observed.CounterDeltas.TXDropped)
}
