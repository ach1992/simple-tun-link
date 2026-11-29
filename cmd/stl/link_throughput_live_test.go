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
