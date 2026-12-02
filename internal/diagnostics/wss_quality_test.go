//go:build linux

package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

type privateWSSQualityRunner struct {
	*scriptedLinuxRunner
	routeDevice, routeSource string
	mutateAfterProbe         int
	fullSizeReply            string
}

func newPrivateWSSQualityRunner() *privateWSSQualityRunner {
	r := newScriptedLinuxRunner()
	r.pingMax = 1400
	return &privateWSSQualityRunner{scriptedLinuxRunner: r, routeDevice: "stltest0", routeSource: "10.80.20.0"}
}

func (r *privateWSSQualityRunner) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	if name == "ip" && strings.Join(args, " ") == "-4 -json route get 10.80.20.1 from 10.80.20.0" {
		r.calls = append(r.calls, "ip -4 -json route get 10.80.20.1 from 10.80.20.0")
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"dst":"10.80.20.1","dev":%q,"from":%q}]`, r.routeDevice, r.routeSource))}, nil
	}
	if name == "env" && r.pingTotalRequests == r.mutateAfterProbe && r.mutateAfterProbe > 0 {
		r.addressIndex++
	}
	if name == "env" && r.pingTotalRequests == DefaultQualitySamples && r.fullSizeReply != "" {
		r.pingTotalRequests++
		return linux.CommandResult{Stdout: []byte(r.fullSizeReply)}, nil
	}
	return r.scriptedLinuxRunner.Run(ctx, name, args...)
}

func TestWSSPrivateQualityFiveRealBoundedEchoesWithoutInventingPMTU(t *testing.T) {
	link := diagnosticLink()
	link.Backend = domain.BackendWireGuardWSS
	link.Encapsulation = domain.EncapUDP
	link.DisplayName = "private_key=NEVER_PRINT"
	link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 443}
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	r := newPrivateWSSQualityRunner()
	out, err := ObservePrivateLinkQuality(context.Background(), link, "stltest0", r, false)
	if err != nil {
		t.Fatal(err)
	}
	if out.LinkID != link.ID || out.MTU.SelectedMTU != 0 || out.MTU.Verified ||
		out.MTU.Mode != "not_measured" || out.Quality.PacketsSent != 5 ||
		out.Quality.PacketsReceived != 5 || r.pingTotalRequests != 5 {
		t.Fatalf("WSS five-ping projection incorrectly measured PMTU or traffic: %+v probes=%d", out, r.pingTotalRequests)
	}
	for _, command := range r.calls {
		if strings.Contains(command, "link set") || strings.Contains(command, "route add") ||
			strings.Contains(command, "address add") || strings.Contains(command, "-s 1392") {
			t.Fatal("WSS private quality attempted a host mutation or invented MTU probing")
		}
		if strings.HasPrefix(command, "env ") && (!strings.Contains(command, "-s 56") ||
			!strings.Contains(command, "-I stltest0 -I 10.80.20.0 10.80.20.1")) {
			t.Fatalf("WSS ICMP probe not bound to the selected private Link: %s", command)
		}
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "private_key") || strings.Contains(out.Summary(), "NEVER_PRINT") ||
		!strings.Contains(out.Summary(), "PMTU not measured") || !strings.Contains(out.Summary(), "5/5") {
		t.Fatalf("WSS false PMTU claim or secret leak: %s", out.Summary())
	}
}

func TestWSSPrivateQualityRejectsChangedRouteAndLocalIdentityBeforeProbing(t *testing.T) {
	link := diagnosticLink()
	link.Backend = domain.BackendWireGuardWSS
	link.Encapsulation = domain.EncapUDP
	link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 443}
	for _, tc := range []struct {
		name   string
		mutate func(*privateWSSQualityRunner)
	}{
		{"wrong private route", func(r *privateWSSQualityRunner) { r.routeDevice = "eth0" }},
		{"wrong local source", func(r *privateWSSQualityRunner) { r.routeSource = "10.80.20.9" }},
		{"wrong saved address", func(r *privateWSSQualityRunner) { r.localPrefix = link.Addresses.Peer }},
		{"interface down", func(r *privateWSSQualityRunner) { r.linkUp = false }},
		{"untrusted ifindex", func(r *privateWSSQualityRunner) { r.addressIndex = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newPrivateWSSQualityRunner()
			tc.mutate(r)
			_, err := ObservePrivateLinkQuality(context.Background(), link, "stltest0", r, false)
			if err == nil {
				t.Fatal("invalid owned Link admitted to ping")
			}
			if tc.name == "wrong private route" || tc.name == "wrong local source" {
				public := RoutePreflightError(err)
				if public == nil || public.ReasonCode != "diagnostic_private_route_unverified" || public.NextStep == "" {
					t.Fatalf("private route failure lost its guidance: %v", err)
				}
			}
			if r.pingTotalRequests != 0 {
				t.Fatal("probe escaped failed preflight")
			}
		})
	}
}

func TestPrivateInnerDatagramSampleDoesNotInventOuterPMTU(t *testing.T) {
	link := diagnosticLink()
	link.Backend = domain.BackendWireGuardWSS
	link.Encapsulation = domain.EncapUDP
	link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 443}
	for _, tc := range []struct {
		name        string
		limit       int
		reply, want string
	}{
		{"full echo", 1400, "", "reply"},
		{"size rejection", 1280, "", "too_large"},
		{"truncated echo", 1400, "64 bytes from 10.80.20.1: icmp_seq=1 ttl=64 time=0.045 ms\n1 packets transmitted, 1 received, 0% packet loss\n", "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newPrivateWSSQualityRunner()
			r.pingMax, r.fullSizeReply = tc.limit, tc.reply
			report, err := ObservePrivateLinkQuality(context.Background(), link, "stltest0", r, true)
			if err != nil || report.InnerDatagramSample == nil || report.InnerDatagramSample.RequestedBytes != 1400 || report.InnerDatagramSample.Outcome != tc.want ||
				report.MTU.Verified || report.MTU.SelectedMTU != 0 || report.Quality.PacketsReceived != 5 || r.pingTotalRequests != 6 {
				t.Fatalf("sample=%+v report=%+v err=%v calls=%d", report.InnerDatagramSample, report, err, r.pingTotalRequests)
			}
			if !strings.Contains(report.Summary(), "not outer PMTU") {
				t.Fatal(report.Summary())
			}
		})
	}
	for _, after := range []int{4, 5} {
		r := newPrivateWSSQualityRunner()
		r.mutateAfterProbe = after
		if _, err := ObservePrivateLinkQuality(context.Background(), link, "stltest0", r, true); err == nil {
			t.Fatalf("interface replacement after probe %d accepted", after)
		}
		if r.pingTotalRequests != after+1 {
			t.Fatalf("unexpected extra probes: %d", r.pingTotalRequests)
		}
	}
}
