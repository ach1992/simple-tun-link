package linux

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

type fakeRunner struct {
	result CommandResult
	err    error
	name   string
	args   []string
}

func (r *fakeRunner) Run(_ context.Context, name string, args ...string) (CommandResult, error) {
	r.name = name
	r.args = append([]string(nil), args...)
	return r.result, r.err
}

func TestRouteResolverUsesActualPeerAndPreferredSource(t *testing.T) {
	runner := &fakeRunner{result: CommandResult{Stdout: []byte(`[{"dst":"203.0.113.9","gateway":"192.0.2.1","dev":"eth0","prefsrc":"192.0.2.10"}]`)}}
	resolver := RouteResolver{Runner: runner}
	peer := netip.MustParseAddr("203.0.113.9")

	route, err := resolver.Resolve(context.Background(), peer)
	if err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{"-4", "-json", "route", "get", "203.0.113.9"}
	if runner.name != "ip" || !reflect.DeepEqual(runner.args, wantArgs) {
		t.Fatalf("command = %q %#v, want ip %#v", runner.name, runner.args, wantArgs)
	}
	if route.Source != netip.MustParseAddr("192.0.2.10") || route.Device != "eth0" || route.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("route = %#v", route)
	}
}

func TestRouteResolverObservesSelectedSourcePolicy(t *testing.T) {
	peer := netip.MustParseAddr("203.0.113.9")
	local := netip.MustParseAddr("198.51.100.1")
	want := []string{"-4", "-json", "route", "get", peer.String(), "from", local.String()}
	for _, tc := range []struct {
		name, response string
		fail           bool
	}{
		{"bound policy route", `[{"dst":"203.0.113.9","dev":"qa301b","from":"198.51.100.1","table":"301","mtu":1400}]`, false},
		{"preferred source differs", `[{"dev":"qa301b","from":"198.51.100.1","prefsrc":"192.0.2.1","mtu":1400}]`, false},
		{"missing bound source", `[{"dev":"qa301b","prefsrc":"198.51.100.1"}]`, true},
		{"wrong bound source", `[{"dev":"qa301b","from":"192.0.2.1","prefsrc":"198.51.100.1"}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{result: CommandResult{Stdout: []byte(tc.response)}}
			route, err := (RouteResolver{Runner: runner}).ResolveFrom(context.Background(), peer, local)
			if !reflect.DeepEqual(runner.args, want) || (err != nil) != tc.fail {
				t.Fatalf("route=%+v err=%v args=%v", route, err, runner.args)
			}
			if !tc.fail && (route.Source != local || route.Device != "qa301b" || route.MTU != 1400) {
				t.Fatalf("incorrect bound route: %+v", route)
			}
		})
	}
	runner := &fakeRunner{err: errors.New("network unavailable")}
	if _, err := (RouteResolver{Runner: runner}).ResolveFrom(context.Background(), peer, local); !errors.Is(err, runner.err) || !reflect.DeepEqual(runner.args, want) {
		t.Fatalf("source-specific failure was lost or retried unbound: %v %v", err, runner.args)
	}
	runner.args = nil
	if _, err := (RouteResolver{Runner: runner}).ResolveFrom(context.Background(), peer, netip.MustParseAddr("::1")); err == nil || len(runner.args) != 0 {
		t.Fatal("invalid source family reached kernel")
	}
}

func TestRouteResolverSupportsIPv6AndSourceFallback(t *testing.T) {
	runner := &fakeRunner{result: CommandResult{Stdout: []byte(`[{"dst":"2001:db8::20","dev":"ens3","src":"2001:db8::10"}]`)}}
	peer := netip.MustParseAddr("2001:db8::20")

	route, err := (RouteResolver{Runner: runner}).Resolve(context.Background(), peer)
	if err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{"-6", "-json", "route", "get", "2001:db8::20"}
	if !reflect.DeepEqual(runner.args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", runner.args, wantArgs)
	}
	if route.Source != netip.MustParseAddr("2001:db8::10") || route.Gateway.IsValid() {
		t.Fatalf("route = %#v", route)
	}
}

func TestRouteResolverRejectsMissingSourceAndAmbiguousRows(t *testing.T) {
	peer := netip.MustParseAddr("203.0.113.9")
	for name, payload := range map[string]string{
		"missing source": `[{"dst":"203.0.113.9","dev":"eth0"}]`,
		"multiple rows":  `[{"dev":"eth0","prefsrc":"192.0.2.10"},{"dev":"eth1","prefsrc":"192.0.2.11"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			runner := &fakeRunner{result: CommandResult{Stdout: []byte(payload)}}
			if _, err := (RouteResolver{Runner: runner}).Resolve(context.Background(), peer); err == nil {
				t.Fatal("expected route validation failure")
			}
		})
	}
}

func TestRouteResolverPropagatesCommandFailure(t *testing.T) {
	cause := errors.New("ip failed")
	runner := &fakeRunner{err: cause}
	_, err := (RouteResolver{Runner: runner}).Resolve(context.Background(), netip.MustParseAddr("203.0.113.9"))
	if err == nil || !errors.Is(err, cause) {
		t.Fatalf("err = %v, want wrapped command failure", err)
	}
}

func TestRouteResolverReportsOptionalRouteMTU(t *testing.T) {
	cases := []struct {
		name    string
		json    string
		wantMTU int
		wantErr bool
	}{
		{"top level", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","mtu":1410}]`, 1410, false},
		{"nested metric", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","metrics":{"mtu":1390}}]`, 1390, false},
		{"iproute2 array metric", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","metrics":[{"mtu":1500}]}]`, 1500, false},
		{"array lower than top-level", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","mtu":1600,"metrics":[{"mtu":1450}]}]`, 1450, false},
		{"array negative MTU", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","metrics":[{"mtu":-1}]}]`, 0, true},
		{"ambiguous multiple metric rows", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","metrics":[{"mtu":1500},{"mtu":1400}]}]`, 0, true},
		{"invalid metric shape", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","metrics":"1500"}]`, 0, true},
		{"both use lower", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","mtu":1450,"metrics":{"mtu":1390}}]`, 1390, false},
		{"not specified", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10"}]`, 0, false},
		{"invalid negative", `[{"dst":"203.0.113.9","dev":"eth0","prefsrc":"192.0.2.10","mtu":-1}]`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{result: CommandResult{Stdout: []byte(tc.json)}}
			route, err := (RouteResolver{Runner: runner}).Resolve(context.Background(), netip.MustParseAddr("203.0.113.9"))
			if (err != nil) != tc.wantErr || (err == nil && route.MTU != tc.wantMTU) {
				t.Fatalf("Route.MTU=%d err=%v; want %d error=%v", route.MTU, err, tc.wantMTU, tc.wantErr)
			}
		})
	}
}

// Test double for a capture-bounded host inventory read. It must never
// turn a call to RunBounded into an unchecked unbounded success.
func (r *fakeRunner) RunBounded(ctx context.Context, limits CaptureLimits, name string, args ...string) (CommandResult, error) {
	if limits.Stdout <= 0 || limits.Stderr <= 0 {
		return CommandResult{}, ErrOutputLimit
	}
	if err := ctx.Err(); err != nil {
		return CommandResult{}, err
	}
	output, err := r.Run(ctx, name, args...)
	if len(output.Stdout) > limits.Stdout || len(output.Stderr) > limits.Stderr {
		return CommandResult{}, ErrOutputLimit
	}
	return output, err
}
