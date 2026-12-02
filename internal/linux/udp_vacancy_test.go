package linux

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSelectedUDPPortVacancyFailClosed(t *testing.T) {
	const cmd = "ss -H -u -a -n sport = :51871"
	for _, tc := range []struct {
		name, output                  string
		fail, stderr, vacant, wantErr bool
	}{
		{name: "vacant", vacant: true},
		{name: "listener", output: "UNCONN 0 0 0.0.0.0:51871 0.0.0.0:*\n"},
		{name: "connected-ipv4", output: "ESTAB 0 0 127.0.0.1:51871 127.0.0.1:4500\n"},
		{name: "connected-ipv6", output: "ESTAB 0 0 [::1]:51871 [::1]:4500\n"},
		{name: "different-source-port", output: "ESTAB 0 0 127.0.0.1:4500 127.0.0.1:51871\n", wantErr: true},
		{name: "mixed-inventory", output: "ESTAB 0 0 127.0.0.1:4500 127.0.0.1:51871\nUNCONN 0 0 0.0.0.0:51871 0.0.0.0:*\n", wantErr: true},
		{name: "malformed", output: "ESTAB 0 0 127.0.0.1:51871\n", wantErr: true},
		{name: "truncated", output: strings.Repeat(" ", (1<<20)+1), wantErr: true},
		{name: "unavailable", fail: true, wantErr: true},
		{name: "diagnostic", stderr: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &wssVacancyRunner{result: map[string]string{cmd: tc.output}}
			if tc.fail {
				r.fail = cmd
			}
			if tc.stderr {
				r.stderrFor = cmd
			}
			vacant, err := AllStateUDPPortVacant(context.Background(), r, 51871)
			if vacant != tc.vacant || (err != nil) != tc.wantErr || len(r.calls) != 1 || r.calls[0] != cmd {
				t.Fatalf("vacant=%t err=%v calls=%v", vacant, err, r.calls)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &wssVacancyRunner{}
	if vacant, err := AllStateUDPPortVacant(ctx, r, 51871); vacant || err == nil || len(r.calls) != 0 {
		t.Fatal("canceled inventory authorized vacancy")
	}
}

// Explicit, nonprivileged local socket probe. No traffic is transmitted.
func TestSelectedUDPPortVacancyRealLoopback(t *testing.T) {
	if os.Getenv("STL_TEST_UDP_LOOPBACK") != "1" {
		t.Skip("opt-in local socket fixture")
	}
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}
			listener, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			connected, err := net.DialUDP(network, &net.UDPAddr{IP: ip}, listener.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer connected.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, socket := range []*net.UDPConn{listener, connected} {
				port := uint16(socket.LocalAddr().(*net.UDPAddr).Port)
				if vacant, err := AllStateUDPPortVacant(ctx, ExecRunner{}, port); vacant || err != nil {
					t.Fatalf("owned local socket not detected: vacant=%t err=%v", vacant, err)
				}
			}
			port := uint16(connected.LocalAddr().(*net.UDPAddr).Port)
			if err := connected.Close(); err != nil {
				t.Fatal(err)
			}
			if vacant, err := AllStateUDPPortVacant(ctx, ExecRunner{}, port); !vacant || err != nil {
				t.Fatalf("released source port not vacant while unrelated listener exists: vacant=%t err=%v", vacant, err)
			}
		})
	}
}
