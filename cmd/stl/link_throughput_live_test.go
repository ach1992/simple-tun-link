package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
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

// Opt-in: actual independently executed iperf3 endpoints, with distinct
// private addresses, exact client arguments and the public server projector.
// No installed STL, services or public peers.
func TestThroughputLiveIperfLoopback(t *testing.T) {
	if os.Getenv("STL_LIVE_IPERF_LOOPBACK") != "1" {
		t.Skip("explicit loopback iperf3 test not requested")
	}
	tool := linux.ExecRunner{Timeout: 10 * time.Second, ParentBound: true}
	ver, err := tool.RunBounded(context.Background(), linux.CaptureLimits{Stdout: 2048, Stderr: 1024}, "iperf3", "--version")
	if err != nil || !knownSafeIperf3TCPDeviceBinding(ver.Stdout) {
		t.Fatalf("compatible real iperf3 required: %v", err)
	}
	for _, protocol := range []string{"tcp", "udp"} {
		for _, direction := range []string{"local_to_peer", "peer_to_local"} {
			for _, parallel := range []int{1, 2} {
				t.Run(fmt.Sprintf("%s/%s/%d", protocol, direction, parallel), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
					defer cancel()
					l, err := net.Listen("tcp4", "127.0.0.2:0")
					if err != nil {
						t.Fatal(err)
					}
					port := l.Addr().(*net.TCPAddr).Port
					_ = l.Close()
					var serverRaw bytes.Buffer
					server := exec.CommandContext(ctx, "iperf3", "--server", "--bind", "127.0.0.2", "--bind-dev", "lo", "--port", strconv.Itoa(port), "--one-off", "--interval", "0", "--json")
					server.Stdout = &serverRaw
					if err := server.Start(); err != nil {
						t.Fatal(err)
					}
					done := make(chan error, 1)
					go func() { done <- server.Wait() }()
					waited := false
					defer func() {
						cancel()
						if !waited {
							<-done
						}
					}()
					for {
						if ctx.Err() != nil {
							t.Fatal("loopback listener not ready")
						}
						s, err := tool.Run(ctx, "ss", "-Hltn", "sport", "=", ":"+strconv.Itoa(port))
						if err == nil && (strings.Contains(string(s.Stdout), "127.0.0.2:"+strconv.Itoa(port)) ||
							strings.Contains(string(s.Stdout), "127.0.0.2%lo:"+strconv.Itoa(port))) {
							break
						}
						select {
						case <-ctx.Done():
							t.Fatal("loopback listener not ready")
						case <-time.After(20 * time.Millisecond):
						}
					}
					rate := uint64(5000000)
					o := throughputOptions{id: domain.LinkID("lnk_1234567890abcdef1234567890abcdef"), seconds: 1, port: port, parallel: parallel,
						protocol: protocol, bitrate: &rate}
					if protocol == "udp" {
						o.payload = 1200
					} else {
						o.tcpBlock = 65536
					}
					raw, err := tool.RunBounded(ctx, linux.CaptureLimits{Stdout: o.captureLimit(), Stderr: 2048}, "iperf3",
						o.clientArgs("127.0.0.1", "127.0.0.2", "lo", direction)...)
					if err != nil {
						t.Fatalf("real iperf3 client: %v", err)
					}
					serverErr := <-done
					waited = true
					if serverErr != nil {
						t.Fatalf("real iperf3 server: %v", serverErr)
					}
					verifyNativeEndpointPair(t, raw.Stdout, serverRaw.Bytes(), o, direction, "127.0.0.1", "127.0.0.2")
				})
			}
		}
	}
}

func verifyNativeEndpointPair(t *testing.T, clientRaw, serverRaw []byte, o throughputOptions, direction, local, peer string) {
	t.Helper()
	got, err := parseThroughputOutput(clientRaw, o, domain.BackendGRE, direction, netip.MustParseAddr(local), netip.MustParseAddr(peer))
	if err != nil || got.ReceivedBytes == 0 || got.SentBytes == 0 || got.Direction != direction ||
		(o.protocol == "udp" && (got.UDPJitterMs == nil || got.UDPLossPct == nil || got.PayloadBytes == nil)) {
		t.Fatalf("real tool output did not project correctly: %v", err)
	}
	var out, errOut bytes.Buffer
	code := runWithRuntimeInput([]string{"link", "throughput-report", "--stdin", "--json"}, bytes.NewReader(serverRaw), &out, &errOut, nil)
	var peerReport struct {
		Evidence *nativeThroughputEvidence `json:"native_evidence"`
	}
	if err := json.Unmarshal(out.Bytes(), &peerReport); err != nil || code != 0 || errOut.Len() != 0 {
		t.Fatalf("independent server projection failed: code=%d error=%v", code, err)
	}
	c, s := got.NativeEvidence, peerReport.Evidence
	if !nativeEvidencePairCorrelates(c, s) {
		t.Fatal("native independent endpoint evidence did not correlate")
	}
	var nativeReceiver iperfReport
	receiver, receiverRaw := s, serverRaw
	if direction == "peer_to_local" {
		receiver, receiverRaw = c, clientRaw
	}
	if err := json.Unmarshal(receiverRaw, &nativeReceiver); err != nil {
		t.Fatal(err)
	}
	r := nativeReceiver.End.Received
	if receiver.TrafficRole != "receiver" || receiver.LocalAggregate.Bytes == 0 ||
		receiver.LocalAggregate.Bytes != *r.Bytes || receiver.LocalAggregate.Seconds != *r.Seconds ||
		receiver.LocalAggregate.BitsPerSecond != *r.Bitrate {
		t.Fatal("receiver-local bytes/window not sourced from actual receiver")
	}
	if !receiver.LocalRoleVerified {
		t.Fatal("native receiver role not verified")
	}
	if o.protocol == "udp" && (receiver.LocalAggregate.Packets == nil || receiver.LocalAggregate.LostPackets == nil || receiver.LocalAggregate.LossPct == nil || receiver.LocalAggregate.JitterMs == nil ||
		*receiver.LocalAggregate.Packets != *r.Packets || *receiver.LocalAggregate.LostPackets != *r.LostPackets || *receiver.LocalAggregate.LossPct != *r.Loss || *receiver.LocalAggregate.JitterMs != *r.Jitter) {
		t.Fatal("receiver-local UDP metrics missing or substituted")
	}
	// Distinct actual receiver reports must not qualify a different tuple
	// or a different session even when all requested settings are identical.
	wrong := *s
	wrong.SessionCookieSHA256 = strings.Repeat("0", 64)
	if nativeEvidencePairCorrelates(c, &wrong) || nativeEvidencePairCorrelates(c, nil) {
		t.Fatal("qualified missing or mismatched peer")
	}
	wrong = *s
	wrong.Streams = append([]nativeThroughputStream(nil), s.Streams...)
	wrong.Streams[0].Remote = netip.AddrPortFrom(wrong.Streams[0].Remote.Addr(), 1)
	if nativeEvidencePairCorrelates(c, &wrong) {
		t.Fatal("qualified mismatched tuple")
	}
	t.Logf("independent native %s %s streams=%d: receiver=%s bytes=%d seconds=%.6f stream_metrics=%s",
		o.protocol, direction, o.parallel, receiver.EndpointRole, receiver.LocalAggregate.Bytes, receiver.LocalAggregate.Seconds, receiver.StreamMetricStatus)
}

// Reuse existing two-namespace transport fixtures. The environment supplies
// independently captured reports; the native fixture separately checks the
// requested workload before handing them to this projection check.
func TestThroughputLiveNativeCaptureFiles(t *testing.T) {
	clientPath, serverPath := os.Getenv("STL_LIVE_IPERF_CLIENT_REPORT"), os.Getenv("STL_LIVE_IPERF_SERVER_REPORT")
	if clientPath == "" && serverPath == "" {
		t.Skip("explicit native report pair not requested")
	}
	if clientPath == "" || serverPath == "" {
		t.Fatal("both independent endpoint reports required")
	}
	clientRaw, err := os.ReadFile(clientPath)
	if err != nil {
		t.Fatal(err)
	}
	serverRaw, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	var r iperfReport
	if err := json.Unmarshal(clientRaw, &r); err != nil || r.Start.Test == nil || r.Start.Connecting == nil || len(r.Start.Connected) == 0 {
		t.Fatal("incomplete client capture")
	}
	n := r.Start.Test
	direction := "local_to_peer"
	if n.Reverse != nil && *n.Reverse == 1 {
		direction = "peer_to_local"
	}
	o := throughputOptions{id: domain.LinkID("lnk_1234567890abcdef1234567890abcdef"), protocol: strings.ToLower(n.Protocol),
		seconds: n.Duration, parallel: n.Streams, port: r.Start.Connecting.Port}
	if n.Bitrate != nil {
		bitrate := uint64(*n.Bitrate)
		o.bitrate = &bitrate
	}
	if n.Protocol == "UDP" {
		o.payload = n.Blksize
	}
	verifyNativeEndpointPair(t, clientRaw, serverRaw, o, direction, r.Start.Connected[0].LocalHost, r.Start.Connecting.Host)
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
	m, err := parseThroughputOutput(result.Stdout, opts, link.Backend, "local_to_peer", link.Addresses.Local.Addr(), link.Addresses.Peer.Addr())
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
