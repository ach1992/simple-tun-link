package managedmtu

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/gre"
	"github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type managedRunner struct {
	ifaces      map[string]mtuInterface
	routeMTU    int
	boundDevice string
	boundSource string
	routeErr    error
	calls       int
}

func (r *managedRunner) Run(_ context.Context, binary string, args ...string) (linux.CommandResult, error) {
	r.calls++
	if binary != "ip" {
		return linux.CommandResult{}, fmt.Errorf("unexpected command")
	}
	if len(args) == 7 && args[5] == "from" && args[0] == "-4" && args[1] == "-json" &&
		args[2] == "route" && args[3] == "get" && args[4] == "127.0.0.1" && args[6] == "127.0.0.1" {
		return linux.CommandResult{Stdout: []byte(`[{"dst":"127.0.0.1","dev":"lo","from":"127.0.0.1"}]`)}, nil
	}
	if len(args) == 7 && args[5] == "from" && args[0] == "-4" && args[1] == "-json" &&
		args[2] == "route" && args[3] == "get" && args[4] == "198.51.100.20" {
		if r.routeErr != nil {
			return linux.CommandResult{}, r.routeErr
		}
		dev, src := r.boundDevice, r.boundSource
		if dev == "" {
			dev = "eth0"
		}
		if src == "" {
			src = args[6]
		}
		jsonBytes, _ := json.Marshal([]any{map[string]any{
			"dst": args[4], "dev": dev, "from": src, "mtu": r.routeMTU,
		}})
		return linux.CommandResult{Stdout: jsonBytes}, nil
	}
	if len(args) == 5 && args[0] == "-json" && args[1] == "link" &&
		args[2] == "show" && args[3] == "dev" {
		i, exists := r.ifaces[args[4]]
		if !exists {
			return linux.CommandResult{}, fmt.Errorf("device not found")
		}
		raw, _ := json.Marshal([]mtuInterface{i})
		return linux.CommandResult{Stdout: raw}, nil
	}
	return linux.CommandResult{}, fmt.Errorf("unexpected ip inspection")
}

func managedLink(t *testing.T) domain.Link {
	t.Helper()
	link := domain.Link{
		ID:        "lnk_11111111111111111111111111111111",
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.10"), Peer: netip.MustParseAddr("198.51.100.20")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.20.30.0/31"), Peer: netip.MustParsePrefix("10.20.30.1/31")},
		Backend:   domain.BackendGRE, Encapsulation: domain.EncapNative,
		MTU: domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300},
	}
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	return link
}

func managerFixture(t *testing.T) (HostMTUManager, *managedRunner, domain.Link, []domain.ResourceClaim) {
	t.Helper()
	link := managedLink(t)
	name, err := gre.InterfaceName(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := linux.OwnerTag(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	runner := &managedRunner{routeMTU: 1500, ifaces: map[string]mtuInterface{
		name:   {IfName: name, IfIndex: 91, IfAlias: alias, MTU: 1500},
		"eth0": {IfName: "eth0", IfIndex: 2, MTU: 1500},
	}}
	manager := HostMTUManager{Runner: runner,
		SetByIndex: func(_ context.Context, index, value int) error {
			for name, entry := range runner.ifaces {
				if entry.IfIndex == index {
					entry.MTU = value
					runner.ifaces[name] = entry
					return nil
				}
			}
			return errors.New("no such pinned interface index")
		},
	}
	return manager, runner, link, []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: name}}
}

func TestManagedLocalManualAutoAndRollback(t *testing.T) {
	ctx := context.Background()
	manager, runner, link, claims := managerFixture(t)
	undo, changed, err := manager.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link}, false, claims, 0)
	if err != nil || !changed || undo == nil || runner.ifaces[claims[0].Key].MTU != 1300 {
		t.Fatalf("manual application: changed=%v err=%v", changed, err)
	}
	if err := undo(ctx); err != nil || runner.ifaces[claims[0].Key].MTU != 1500 {
		t.Fatalf("manual rollback failed: %v", err)
	}
	link.MTU = domain.MTUPolicy{Mode: domain.MTUAuto}
	undo, changed, err = manager.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link}, false, claims, 0)
	if err != nil || !changed || undo == nil || runner.ifaces[claims[0].Key].MTU != 1280 {
		t.Fatalf("conservative Auto application: changed=%v err=%v", changed, err)
	}
	// Repeated Engine Ensure/reapply is idempotent when the policy is already applied.
	prior := link
	noUndo, again, err := manager.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Prior: &prior, Link: link}, true, claims, 0)
	if err != nil || again || noUndo != nil {
		t.Fatalf("idempotent reapply unexpectedly changed Link: %v %v", again, err)
	}
}

func TestManagedMTULegacyOwnershipAndConstraintGuards(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		change func(*HostMTUManager, *managedRunner, *domain.Link, *[]domain.ResourceClaim)
		before bool
	}{
		{"unmanaged", func(_ *HostMTUManager, _ *managedRunner, l *domain.Link, _ *[]domain.ResourceClaim) {
			l.MTU = domain.MTUPolicy{}
		}, false},
		{"excessive", func(_ *HostMTUManager, _ *managedRunner, l *domain.Link, _ *[]domain.ResourceClaim) {
			l.MTU.Bytes = 1499
		}, false},
		{"bad_owner", func(_ *HostMTUManager, r *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) {
			v := r.ifaces[(*c)[0].Key]
			v.IfAlias = "owned-by-other"
			r.ifaces[(*c)[0].Key] = v
		}, false},
		{"missing_claim", func(_ *HostMTUManager, _ *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) { *c = nil }, false},
		{"uncommitted_adoption", func(_ *HostMTUManager, _ *managedRunner, _ *domain.Link, _ *[]domain.ResourceClaim) {}, true},
		{"unknown_underlay", func(_ *HostMTUManager, r *managedRunner, _ *domain.Link, _ *[]domain.ResourceClaim) {
			delete(r.ifaces, "eth0")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, r, l, c := managerFixture(t)
			tc.change(&m, r, &l, &c)
			count := r.calls
			undo, changed, err := m.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: l}, tc.before, c, 0)
			if tc.name == "unmanaged" {
				if err != nil || changed || undo != nil || r.calls != count {
					t.Fatalf("unmanaged path mutated/inspected: %v %v", changed, err)
				}
			} else if err == nil || changed || undo != nil {
				t.Fatalf("unexpected unsafe acceptance: %v %v", changed, err)
			}
		})
	}
}

func TestManagedMTURollbackRefusesIdentityDrift(t *testing.T) {
	ctx := context.Background()
	manager, runner, link, claims := managerFixture(t)
	undo, changed, err := manager.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link}, false, claims, 0)
	if err != nil || !changed {
		t.Fatal(err)
	}
	target := runner.ifaces[claims[0].Key]
	target.IfIndex = 92 // a replacement interface at the same name
	runner.ifaces[claims[0].Key] = target
	if err := undo(ctx); err == nil {
		t.Fatal("guarded undo modified a replacement interface")
	}
	if runner.ifaces[claims[0].Key].MTU != 1300 {
		t.Fatal("wrong MTU changed after identity drift")
	}
}

func TestManagedMTUAllNativeBackendsHaveLocalOwnershipAndOverhead(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		backend domain.Backend
		encap   domain.Encapsulation
	}{
		{"gre_native", domain.BackendGRE, domain.EncapNative},
		{"gre_fou", domain.BackendGRE, domain.EncapFOU},
		{"gre_gue", domain.BackendGRE, domain.EncapGUE},
		{"ipip_native", domain.BackendIPIP, domain.EncapNative},
		{"ipip_fou", domain.BackendIPIP, domain.EncapFOU},
		{"ipip_gue", domain.BackendIPIP, domain.EncapGUE},
		{"wireguard", domain.BackendWireGuard, domain.EncapUDP},
		{"ipsec_esp", domain.BackendIPsec, domain.EncapESP},
		{"ipsec_nat_t", domain.BackendIPsec, domain.EncapNATT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, link, _ := managerFixture(t)
			link.Backend, link.Encapsulation = tc.backend, tc.encap
			if (link.Backend == domain.BackendGRE || link.Backend == domain.BackendIPIP) &&
				(link.Encapsulation == domain.EncapFOU || link.Encapsulation == domain.EncapGUE) {
				link.GRE = domain.GREOptions{}
				if link.Backend == domain.BackendGRE {
					link.GRE.UDPPort = 35000
				}
			}
			if link.Backend == domain.BackendWireGuard {
				pub1 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
				pub2 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
				link.WireGuard = domain.WireGuardOptions{
					LocalPublicKey: pub1, PeerPublicKey: pub2, ListenPort: 51820, PeerPort: 51821,
				}
			}
			if err := link.Validate(); err != nil {
				t.Fatal(err)
			}
			name, overhead, err := mtuIdentity(link)
			if err != nil || overhead <= 0 {
				t.Fatalf("backend identity/overhead: %s %d %v", name, overhead, err)
			}
			alias, _ := linux.OwnerTag(link.ID)
			runner := &managedRunner{routeMTU: 1500, ifaces: map[string]mtuInterface{
				name:   {IfIndex: 44, IfName: name, IfAlias: alias, MTU: 1500},
				"eth0": {IfIndex: 2, IfName: "eth0", MTU: 1500},
			}}
			manager := HostMTUManager{Runner: runner, SetByIndex: func(_ context.Context, idx, bytes int) error {
				if idx != 44 {
					return errors.New("wrong index")
				}
				v := runner.ifaces[name]
				v.MTU = bytes
				runner.ifaces[name] = v
				return nil
			}}
			claims := []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: name}}
			undo, changed, err := manager.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link}, false, claims, 44)
			if err != nil || !changed || undo == nil || runner.ifaces[name].MTU != 1300 {
				t.Fatalf("backend managed MTU failed: changed=%v mtu=%d err=%v", changed, runner.ifaces[name].MTU, err)
			}
			if err := undo(ctx); err != nil || runner.ifaces[name].MTU != 1500 {
				t.Fatalf("backend managed undo failed: %v", err)
			}
		})
	}
}

// The Remove compensation must restore the *captured* managed MTU, not
// recalculate Auto or infer the kernel default of a newly created l2tpeth.
func l2tpRemoveMTUFixture(t *testing.T, mode domain.MTUMode) (HostMTUManager, *managedRunner, domain.Link, []domain.ResourceClaim, mtuInterface) {
	t.Helper()
	m, r, link, claims := managerFixture(t)
	oldName := claims[0].Key
	link.Backend = domain.BackendL2TPv3
	link.MTU.Mode = mode
	if mode == domain.MTUAuto {
		link.MTU.Bytes = 0
	}
	name, err := l2tpv3.InterfaceName(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	original := r.ifaces[oldName]
	delete(r.ifaces, oldName)
	original.IfName = name
	if mode == domain.MTUAuto {
		original.MTU = 1280
	} else {
		original.MTU = link.MTU.Bytes
	}
	r.ifaces[name] = original
	claims[0].Key = name
	return m, r, link, claims, original
}

func TestNativeManagedRemoveRestoresCapturedMTU(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []domain.Backend{domain.BackendGRE, domain.BackendIPIP, domain.BackendWireGuard} {
		t.Run(string(kind), func(t *testing.T) {
			_, _, link, _ := managerFixture(t)
			link.Backend = kind
			if kind == domain.BackendWireGuard {
				link.Encapsulation = domain.EncapUDP
				link.WireGuard = domain.WireGuardOptions{
					LocalPublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
					PeerPublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
					ListenPort:     51820, PeerPort: 51821,
				}
			}
			name, _, err := mtuIdentity(link)
			if err != nil {
				t.Fatal(err)
			}
			alias, _ := linux.OwnerTag(link.ID)
			r := &managedRunner{ifaces: map[string]mtuInterface{name: {IfIndex: 44, IfName: name, IfAlias: alias, MTU: 1271}}}
			writes := 0
			m := HostMTUManager{Runner: r, SetByIndex: func(_ context.Context, index, value int) error {
				if index != 109 {
					t.Fatal("wrong reconstruction index")
				}
				v := r.ifaces[name]
				v.MTU = value
				r.ifaces[name] = v
				writes++
				return nil
			}}
			restore, err := m.CaptureNativeRemove(ctx, link, 44, []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: name}})
			if err != nil {
				t.Fatal(err)
			}
			v := r.ifaces[name]
			v.IfIndex = 109
			v.MTU = 1500
			r.ifaces[name] = v
			if err = restore(ctx, 109); err != nil || r.ifaces[name].MTU != 1271 || writes != 1 {
				t.Fatalf("did not restore actual MTU: %v", err)
			}
		})
	}
}

func TestL2TPManagedMTUCompensation(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []domain.MTUMode{domain.MTUManual, domain.MTUAuto} {
		t.Run(string(mode), func(t *testing.T) {
			m, r, link, claims, original := l2tpRemoveMTUFixture(t, mode)
			restore, err := m.CaptureNativeRemove(ctx, link, original.IfIndex, claims)
			if err != nil {
				t.Fatal(err)
			}
			// Original session was deleted and the replacement l2tpeth
			// received a new ifindex and a default MTU.
			recreated := original
			recreated.IfIndex = 109
			recreated.MTU = 1500
			r.ifaces[claims[0].Key] = recreated
			r.routeMTU = 0 // Remove restore must not recompute underlay policy.
			if err := restore(ctx, recreated.IfIndex); err != nil {
				t.Fatalf("compensation: %v", err)
			}
			if got := r.ifaces[claims[0].Key]; got.IfIndex != 109 || got.MTU != original.MTU {
				t.Fatalf("original managed MTU not restored: old=%+v now=%+v", original, got)
			}
		})
	}
	t.Run("untouched original interface is not rewritten", func(t *testing.T) {
		m, r, link, claims, original := l2tpRemoveMTUFixture(t, domain.MTUManual)
		writes := 0
		m.SetByIndex = func(context.Context, int, int) error { writes++; return nil }
		restore, err := m.CaptureNativeRemove(ctx, link, original.IfIndex, claims)
		if err != nil || restore(ctx, original.IfIndex) != nil || writes != 0 {
			t.Fatalf("original interface was unnecessarily mutated: err=%v writes=%d", err, writes)
		}
		_ = r
	})
}

func TestL2TPManagedMTURemoveIdentityAndFailureGuards(t *testing.T) {
	ctx := context.Background()
	for _, scenario := range []string{
		"foreign replacement", "changed witness", "reused original index",
		"setter error", "setter no effect", "original interface MTU drift",
	} {
		t.Run(scenario, func(t *testing.T) {
			m, r, link, claims, original := l2tpRemoveMTUFixture(t, domain.MTUManual)
			if scenario == "setter error" {
				m.SetByIndex = func(context.Context, int, int) error {
					return errors.New("injected netlink error")
				}
			} else if scenario == "setter no effect" {
				m.SetByIndex = func(context.Context, int, int) error { return nil }
			}
			restore, err := m.CaptureNativeRemove(ctx, link, original.IfIndex, claims)
			if err != nil {
				t.Fatal(err)
			}
			name := claims[0].Key
			newIndex := 109
			newIface := original
			newIface.IfIndex = newIndex
			newIface.MTU = 1500
			switch scenario {
			case "foreign replacement":
				newIface.IfAlias = "foreign-owner"
			case "changed witness":
				newIndex = 110
			case "reused original index":
				newIface.IfIndex = original.IfIndex
				newIndex = original.IfIndex
			case "original interface MTU drift":
				newIface.IfIndex = original.IfIndex
				newIndex = original.IfIndex
			}
			r.ifaces[name] = newIface
			if err := restore(ctx, newIndex); err == nil {
				t.Fatal("uncertain/foreign MTU compensation incorrectly succeeded")
			}
			if got := r.ifaces[name]; got.MTU != 1500 {
				t.Fatalf("unverified compensation modified a foreign/drifted MTU: %+v", got)
			}
		})
	}
	for _, scenario := range []string{"missing writer", "wrong original index", "foreign owner", "missing claim"} {
		t.Run(scenario, func(t *testing.T) {
			m, r, link, claims, original := l2tpRemoveMTUFixture(t, domain.MTUAuto)
			idx := original.IfIndex
			switch scenario {
			case "missing writer":
				m.SetByIndex = nil
			case "wrong original index":
				idx++
			case "foreign owner":
				foreign := original
				foreign.IfAlias = "another-tool"
				r.ifaces[claims[0].Key] = foreign
			case "missing claim":
				claims = nil
			}
			_, err := m.CaptureNativeRemove(ctx, link, idx, claims)
			if err == nil {
				t.Fatal("invalid managed MTU capture allowed a destructive Remove")
			}
		})
	}
}

// MASQUE applies MTU while creating its original TUN, including the helper's
// packet-buffer limit; the Engine must verify that result without rewriting
// only the kernel MTU and silently splitting those two limits.
func masqueMTUFixture(t *testing.T, policy domain.MTUPolicy) (HostMTUManager, *managedRunner, domain.Link, []domain.ResourceClaim) {
	t.Helper()
	link := domain.Link{
		ID:            "lnk_2a410000000000000000000000000001",
		Backend:       domain.BackendMASQUE,
		Encapsulation: domain.EncapTLS,
		Underlay:      domain.Underlay{Local: netip.MustParseAddr("2001:db8::1"), Peer: netip.MustParseAddr("2001:db8::2")},
		Addresses:     domain.LinkAddresses{Local: netip.MustParsePrefix("10.252.97.1/32"), Peer: netip.MustParsePrefix("10.252.97.2/32")},
		MASQUE:        domain.MASQUEOptions{Role: "listen", TCPPort: 49476, TLSServerName: "2001:db8::1", MaterialSHA256: strings.Repeat("a", 64)},
		MTU:           policy,
	}
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	name, err := masque.AgentInterfaceName(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	mtu := 1280
	if policy.Mode == domain.MTUManual {
		mtu = policy.Bytes
	}
	runner := &managedRunner{ifaces: map[string]mtuInterface{
		name: {IfIndex: 94, IfName: name, IfAlias: "stl:masque:" + string(link.ID), MTU: mtu},
	}}
	m := HostMTUManager{Runner: runner, SetByIndex: func(context.Context, int, int) error {
		t.Fatal("MASQUE helper-owned MTU must not be rewritten by the Engine")
		return nil
	}}
	return m, runner, link, []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: name}}
}

func TestMASQUEManagedMTUIsVerifiedWithoutSecondWriter(t *testing.T) {
	for _, policy := range []domain.MTUPolicy{
		{Mode: domain.MTUManual, Bytes: 1400},
		{Mode: domain.MTUManual, Bytes: 1308},
		{Mode: domain.MTUAuto},
	} {
		t.Run(fmt.Sprintf("%s_%d", policy.Mode, policy.Bytes), func(t *testing.T) {
			m, r, l, claims := masqueMTUFixture(t, policy)
			// A hosted MASQUE TUN requires only an owner/MTU inspector.
			m.SetByIndex = nil
			undo, changed, err := m.Apply(context.Background(), backend.Request{Operation: backend.OperationEnsure, Link: l}, false, claims, 0)
			if err != nil || changed || undo != nil || r.calls != 1 {
				t.Fatalf("MASQUE helper's exact MTU not admitted: changed=%t inspect_calls=%d err=%v", changed, r.calls, err)
			}
			prior := l
			undo, changed, err = m.Apply(context.Background(), backend.Request{Operation: backend.OperationEnsure, Prior: &prior, Link: l}, true, claims, 0)
			if err != nil || changed || undo != nil {
				t.Fatalf("MASQUE repeated exact owner/MTU verification failed: changed=%t err=%v", changed, err)
			}
		})
	}
}

func TestMASQUEManagedMTURefusesForeignOrDriftedOriginal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*managedRunner, *domain.Link, *[]domain.ResourceClaim)
		existed bool
	}{
		{"other_owner", func(r *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) {
			o := r.ifaces[(*c)[0].Key]
			o.IfAlias = "stl:masque:lnk_ffffffffffffffffffffffffffffffff"
			r.ifaces[(*c)[0].Key] = o
		}, false},
		{"generic_owner_tag", func(r *managedRunner, l *domain.Link, c *[]domain.ResourceClaim) {
			o := r.ifaces[(*c)[0].Key]
			o.IfAlias = "stl:" + string(l.ID)
			r.ifaces[(*c)[0].Key] = o
		}, false},
		{"wrong_mtu", func(r *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) {
			o := r.ifaces[(*c)[0].Key]
			o.MTU--
			r.ifaces[(*c)[0].Key] = o
		}, false},
		{"foreign_index", func(r *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) {
			o := r.ifaces[(*c)[0].Key]
			o.IfIndex = 0
			r.ifaces[(*c)[0].Key] = o
		}, false},
		{"missing_interface", func(r *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) { delete(r.ifaces, (*c)[0].Key) }, false},
		{"unclaimed_interface", func(_ *managedRunner, _ *domain.Link, c *[]domain.ResourceClaim) { *c = nil }, false},
		{"uncommitted_adoption", func(_ *managedRunner, _ *domain.Link, _ *[]domain.ResourceClaim) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, r, l, claims := masqueMTUFixture(t, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1400})
			tc.change(r, &l, &claims)
			undo, changed, err := m.Apply(context.Background(), backend.Request{Operation: backend.OperationEnsure, Link: l}, tc.existed, claims, 0)
			if err == nil || changed || undo != nil {
				t.Fatalf("unsafe MASQUE host admitted: changed=%t err=%v", changed, err)
			}
		})
	}
}

func TestManagedMTUReadOnlyPreflightAndVerification(t *testing.T) {
	ctx := context.Background()
	m, r, l, claims := managerFixture(t)
	if err := m.ValidateDesired(ctx, l); err != nil {
		t.Fatal(err)
	}
	req := backend.Request{Operation: backend.OperationEnsure, Link: l, Prior: &l}
	if err := m.Verify(ctx, req, claims, 91); err == nil {
		t.Fatal("drifted MTU verified")
	}
	if r.ifaces[claims[0].Key].MTU != 1500 {
		t.Fatal("verification mutated MTU")
	}
	if _, _, err := m.Apply(ctx, req, true, claims, 91); err != nil {
		t.Fatal(err)
	}
	m.SetByIndex = func(context.Context, int, int) error { t.Fatal("verification attempted mutation"); return nil }
	if err := m.Verify(ctx, req, claims, 91); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(ctx, req, claims, 92); err == nil {
		t.Fatal("changed interface generation verified")
	}
	r.routeMTU = 1200
	if err := m.ValidateDesired(ctx, l); err == nil {
		t.Fatal("unsafe local MTU preflight accepted")
	}
}

// A legitimate secondary source may select its own route, device and PMTU.
// Never accept a default-source route or a contradictory bound response.
func TestManagedMTUUsesCommittedSecondarySourceAndPolicyRoute(t *testing.T) {
	m, r, l, claims := managerFixture(t)
	l.Underlay.Local = netip.MustParseAddr("192.0.2.11")
	r.boundDevice = "eth1"
	r.ifaces["eth1"] = mtuInterface{IfName: "eth1", IfIndex: 3, MTU: 1400}
	r.routeMTU = 1350
	req := backend.Request{Operation: backend.OperationEnsure, Link: l}
	undo, changed, err := m.Apply(context.Background(), req, false, claims, 0)
	if err != nil || !changed || r.ifaces[claims[0].Key].MTU != 1300 {
		t.Fatalf("selected source route: changed=%v err=%v", changed, err)
	}
	if err := undo(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.MTU.Bytes = 1340 // greater than the source-bound route ceiling
	req.Link = l
	if _, changed, err := m.Apply(context.Background(), req, false, claims, 0); err == nil || changed {
		t.Fatalf("source-bound PMTU ignored: changed=%v err=%v", changed, err)
	}
	l.MTU.Bytes = 1300
	req.Link = l
	r.boundSource = "192.0.2.10"
	if _, changed, err := m.Apply(context.Background(), req, false, claims, 0); err == nil || changed {
		t.Fatalf("contradictory source accepted: changed=%v err=%v", changed, err)
	}
}

func TestManagedMTUSourceRouteFailureIsActionableAndSecretFree(t *testing.T) {
	m, r, l, claims := managerFixture(t)
	const secret = "PRIVATE_COMMAND_OUTPUT"
	r.routeErr = errors.New(secret)
	undo, changed, err := m.Apply(context.Background(), backend.Request{Operation: backend.OperationEnsure, Link: l}, false, claims, 0)
	if err == nil || changed || undo != nil || !errors.Is(err, r.routeErr) {
		t.Fatalf("unexpected outcome: changed=%v error=%v", changed, err)
	}
	public := stlerr.Public(stlerr.WithEvidence(err, stlerr.OperationEvidence{Stage: "mtu_apply", HostMutation: "not_attempted"}))
	raw, marshalErr := json.Marshal(public)
	if marshalErr != nil || public.ReasonCode != "managed_mtu_source_route_unverified" ||
		!strings.Contains(public.NextStep, "route get <peer> from <local>") ||
		public.Evidence.InitiatingStage != "mtu_source_route" ||
		public.Evidence.InitiatingReason != public.ReasonCode ||
		strings.Contains(string(raw), secret) || strings.Contains(err.Error(), secret) {
		t.Fatalf("incorrect public diagnostic: %s, %v", raw, marshalErr)
	}
}
