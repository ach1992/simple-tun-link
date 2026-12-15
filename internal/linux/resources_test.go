package linux

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

type resourceRunner struct {
	output map[string]string
	stderr map[string]string
	err    map[string]error
}

func (r resourceRunner) Run(_ context.Context, name string, args ...string) (CommandResult, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	if err := r.err[key]; err != nil {
		return CommandResult{}, err
	}
	out, ok := r.output[key]
	if !ok {
		return CommandResult{}, fmt.Errorf("unexpected command %s", key)
	}
	return CommandResult{Stdout: []byte(out), Stderr: []byte(r.stderr[key])}, nil
}

func TestCollisionInspectorFindsCommonHostCollisionsAndOwner(t *testing.T) {
	runner := resourceRunner{output: map[string]string{
		"ip -json link show":            `[{"ifname":"stl0","ifalias":"stl:lnk_0123456789abcdef0123456789abcdef"},{"ifname":"eth0"}]`,
		"ip -json address show":         `[{"ifname":"stl0","addr_info":[{"local":"10.80.20.0","prefixlen":31}]},{"ifname":"eth0","addr_info":[{"local":"192.0.2.10","prefixlen":24}]}]`,
		"ip -json route show table all": `[{"dst":"10.80.30.0/24","dev":"eth0"},{"dst":"default","dev":"eth0"},{"dst":"0.0.0.0/0","dev":"eth0"}]`,
		"ss -H -u -a -n":                "UNCONN 0 0 0.0.0.0:4500 0.0.0.0:*\n",
	}}
	inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
	claims := []domain.ResourceClaim{
		{Kind: domain.ResourceInterface, Key: "stl0"},
		{Kind: domain.ResourceLinkSubnet, Key: "10.80.20.0/31"},
		{Kind: domain.ResourceLinkSubnet, Key: "10.80.30.0/25"},
		{Kind: domain.ResourceUDPListenPort, Key: "4500"},
	}
	got, err := inspector.Inspect(context.Background(), claims)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 4 {
		t.Fatalf("conflicts = %#v, want at least four observations", got)
	}
	owner := domain.LinkID("lnk_0123456789abcdef0123456789abcdef")
	foundOwnedInterface := false
	for _, observed := range got {
		if observed.Claim.Kind == domain.ResourceInterface && observed.Claim.Key == "stl0" {
			foundOwnedInterface = true
			if observed.Owner != owner {
				t.Fatalf("interface owner = %q, want %q", observed.Owner, owner)
			}
		}
	}
	if !foundOwnedInterface {
		t.Fatal("interface collision not reported")
	}
	// Explicit /0 notation is still a default route, not a
	// claim against every possible private Link subnet.
	unrelated, err := inspector.Inspect(context.Background(), []domain.ResourceClaim{
		{Kind: domain.ResourceLinkSubnet, Key: "172.30.0.0/31"},
	})
	if err != nil || len(unrelated) != 0 {
		t.Fatalf("default route blocked an unused Link /31: %+v %v", unrelated, err)
	}
}

func TestCollisionInspectorRequiresExplicitProbeForSpecificKinds(t *testing.T) {
	runner := resourceRunner{output: map[string]string{
		"ip -json link show":            "[]",
		"ip -json address show":         "[]",
		"ip -json route show table all": "[]",
		"ss -H -u -a -n":                "",
	}}
	claim := domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "gre:key:100"}
	inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
	if _, err := inspector.Inspect(context.Background(), []domain.ResourceClaim{claim}); err == nil {
		t.Fatal("expected missing backend-specific collision probe to fail closed")
	}

	called := false
	inspector.Extra = map[string]ResourceProbe{
		domain.ResourceBackendID: ResourceProbeFunc(func(_ context.Context, got domain.ResourceClaim) ([]ObservedResource, error) {
			called = true
			if got.Canonical() != claim.Canonical() {
				t.Fatalf("probe claim = %#v, want %#v", got, claim)
			}
			return nil, nil
		}),
	}
	if _, err := inspector.Inspect(context.Background(), []domain.ResourceClaim{claim}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("backend-specific probe was not called")
	}
}

func TestParseUDPListenersHandlesIPv4AndIPv6(t *testing.T) {
	got, err := parseUDPListeners("UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\nUNCONN 0 0 [::]:4500 [::]:*\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[51820]; !ok {
		t.Fatal("missing UDP port 51820")
	}
	if _, ok := got[4500]; !ok {
		t.Fatal("missing UDP port 4500")
	}
}

func TestCollisionInspectorIncludesBareHostRoutes(t *testing.T) {
	runner := resourceRunner{output: map[string]string{
		"ip -json link show":            "[]",
		"ip -json address show":         "[]",
		"ip -json route show table all": `[{"dst":"10.88.2.1","dev":"eth0"}]`,
		"ss -H -u -a -n":                "",
	}}
	inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
	conflicts, err := inspector.Inspect(context.Background(), []domain.ResourceClaim{
		{Kind: domain.ResourceLinkSubnet, Key: "10.88.2.0/31"},
	})
	if err != nil || len(conflicts) != 1 || conflicts[0].Claim.Key != "10.88.2.1/32" {
		t.Fatalf("bare host route was not reserved: %+v %v", conflicts, err)
	}
}

func TestLiveUDPVacancyIncludesNativeIPsecWithoutPerLinkClaims(t *testing.T) {
	for _, port := range []string{"500", "4500", "51821", "52211"} {
		t.Run(port, func(t *testing.T) {
			runner := resourceRunner{output: map[string]string{
				"ip -json link show": "[]", "ip -json address show": "[]",
				"ip -json route show table all": "[]",
				"ss -H -u -a -n":                "UNCONN 0 0 0.0.0.0:" + port + " 0.0.0.0:*\n",
			}}
			inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
			vacant, err := inspector.Vacant(context.Background(), []domain.ResourceClaim{
				{Kind: domain.ResourceUDPListenPort, Key: port},
			})
			if err != nil || vacant {
				t.Fatalf("live UDP %s listener treated as vacant: %t, %v", port, vacant, err)
			}
		})
	}
	// Missing host evidence is not proof of vacancy.
	inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: resourceRunner{
		err: map[string]error{"ss -H -u -a -n": fmt.Errorf("cannot inspect")},
		output: map[string]string{
			"ip -json link show": "[]", "ip -json address show": "[]",
			"ip -json route show table all": "[]",
		},
	}}}
	if vacant, err := inspector.Vacant(context.Background(), []domain.ResourceClaim{
		{Kind: domain.ResourceUDPListenPort, Key: "500"},
	}); err == nil || vacant {
		t.Fatalf("ambiguous listener inventory accepted: %t, %v", vacant, err)
	}
}

// A connected UDP socket is not listed by ss -l, but it still owns its
// local port. QUIC's two local UDP claims must not mistake it for vacancy.
func TestLiveUDPVacancyIncludesConnectedBoundSockets(t *testing.T) {
	for _, tc := range []struct {
		name, port, row string
	}{
		{"dial-helper-ipv4", "52211", "ESTAB 0 0 127.0.0.1:52211 127.0.0.1:9000\n"},
		{"kernel-wg-ipv4", "51821", "ESTAB 0 0 192.0.2.50:51821 198.51.100.51:51820\n"},
		{"dial-helper-ipv6", "52211", "ESTAB 0 0 [::1]:52211 [::1]:9000\n"},
		{"kernel-wg-ipv6", "51821", "ESTAB 0 0 [::1]:51821 [::1]:51820\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := resourceRunner{output: map[string]string{
				"ip -json link show": "[]", "ip -json address show": "[]",
				"ip -json route show table all": "[]",
				"ss -H -u -l -n":                "", // reproduce the pre-fix blind spot
				"ss -H -u -a -n":                tc.row,
			}}
			inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
			vacant, err := inspector.Vacant(context.Background(), []domain.ResourceClaim{
				{Kind: domain.ResourceUDPListenPort, Key: tc.port},
			})
			if err != nil || vacant {
				t.Fatalf("connected bound UDP %s mistakenly vacant: vacant=%t err=%v", tc.port, vacant, err)
			}
		})
	}
}

func TestLiveUDPVacancyFailsClosedOnMalformedOrPartialAllStateInventory(t *testing.T) {
	for _, tc := range []struct {
		name, stdout, stderr string
	}{
		{"missing-peer-column", "ESTAB 0 0 127.0.0.1:52211\n", ""},
		{"invalid-connected-port", "ESTAB 0 0 [::1]:bad [::1]:9000\n", ""},
		{"warning-with-valid-row", "ESTAB 0 0 127.0.0.1:52211 127.0.0.1:9000\n", "ss warning may contain sensitive detail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := resourceRunner{output: map[string]string{
				"ip -json link show": "[]", "ip -json address show": "[]",
				"ip -json route show table all": "[]",
				"ss -H -u -a -n":                tc.stdout,
			}, stderr: map[string]string{"ss -H -u -a -n": tc.stderr}}
			inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
			vacant, err := inspector.Vacant(context.Background(), []domain.ResourceClaim{
				{Kind: domain.ResourceUDPListenPort, Key: "51821"},
			})
			if err == nil || vacant || strings.Contains(err.Error(), tc.stderr) && tc.stderr != "" {
				t.Fatalf("unverified all-state UDP inventory was trusted or leaked: %t %v", vacant, err)
			}
		})
	}
}

func TestCollisionInventoryRetainsMASQUEAttributionWithoutGrantingNativeOwnership(t *testing.T) {
	alias := "stl:masque:lnk_0123456789abcdef0123456789abcdef"
	runner := resourceRunner{output: map[string]string{
		"ip -json link show":            fmt.Sprintf(`[{"ifname":"stlm0123456789a","ifalias":%q}]`, alias),
		"ip -json address show":         `[{"ifname":"stlm0123456789a","addr_info":[{"local":"10.80.20.2","prefixlen":32}]}]`,
		"ip -json route show table all": `[{"dst":"10.80.20.1","dev":"stlm0123456789a"}]`,
		"ss -H -u -a -n":                "",
	}}
	i := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
	got, err := i.Inspect(context.Background(), []domain.ResourceClaim{{Kind: domain.ResourceLinkSubnet, Key: "10.80.20.0/30"}})
	if err != nil || len(got) != 3 {
		t.Fatalf("observations: %+v %v", got, err)
	}
	for _, r := range got {
		if r.Owner != "" || r.Interface != "stlm0123456789a" || r.Alias != alias {
			t.Fatalf("attribution changed ownership: %+v", r)
		}
	}
}

func TestInterfaceClaimsDoNotRequireUnrelatedInventories(t *testing.T) {
	runner := resourceRunner{output: map[string]string{"ip -json link show": `[{"ifname":"stl0","ifalias":"stl:lnk_0123456789abcdef0123456789abcdef"}]`}}
	inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: runner}}
	ctx := context.Background()
	claim := domain.ResourceClaim{Kind: domain.ResourceInterface, Key: "stl0"}
	result, err := inspector.Inspect(ctx, []domain.ResourceClaim{claim})
	if err != nil || len(result) != 1 {
		t.Fatalf("interface-only inspection: %v %v", result, err)
	}
	if _, err = inspector.Inspect(ctx, []domain.ResourceClaim{claim, {Kind: domain.ResourceUDPListenPort, Key: "4500"}}); err == nil {
		t.Fatal("required socket inventory failure ignored")
	}
	runner.output["ip -json link show"] = "null"
	if _, err = inspector.Inspect(ctx, []domain.ResourceClaim{claim}); err == nil {
		t.Fatal("null interface inventory accepted")
	}
}

func TestCollisionInspectorRejectsIncompleteNetworkInventory(t *testing.T) {
	for _, command := range []string{"ip -json address show", "ip -json route show table all"} {
		for _, partial := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/partial=%t", command, partial), func(t *testing.T) {
				r := resourceRunner{output: map[string]string{"ip -json link show": "[]", "ip -json address show": "[]", "ip -json route show table all": "[]"}, stderr: map[string]string{}}
				if partial {
					r.stderr[command] = "Dump was interrupted; PRIVATE_DIAGNOSTIC"
				} else {
					r.output[command] = "null"
				}
				inspector := CollisionInspector{Snapshotter: HostSnapshotter{Runner: r}}
				vacant, err := inspector.Vacant(context.Background(), []domain.ResourceClaim{{Kind: domain.ResourceLinkSubnet, Key: "10.80.20.0/31"}})
				if err == nil || vacant {
					t.Fatal("incomplete network inventory proved vacancy")
				}
				if strings.Contains(err.Error(), "PRIVATE_DIAGNOSTIC") {
					t.Fatal("raw diagnostic leaked")
				}
			})
		}
	}
}
