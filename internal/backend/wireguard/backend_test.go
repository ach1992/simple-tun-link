package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type fakeKernel struct {
	requiredReadError error
	telemetryRead     func(string) (linux.CommandResult, error)
	localUnderlay     netip.Addr
	target            observedLink
	others            []observedLink
	calls             [][]string
	fail              string
	wantSecret        string
	exposedSecret     bool
	publicKeyOverride string // malformed literal for explicit inspection-denial tests
	presharedDrift    bool
	addressExtra      map[string]any
	extraIPV6         bool
	deletedInterfaces int
}

func (f *fakeKernel) Run(_ context.Context, binary string, args ...string) (linux.CommandResult, error) {
	f.calls = append(f.calls, append([]string{binary}, args...))
	if strings.Contains(strings.Join(args, " "), f.wantSecret) && f.wantSecret != "" {
		f.exposedSecret = true
	}
	if f.fail == "ip-add" && len(args) >= 2 && args[0] == "link" && args[1] == "add" {
		return linux.CommandResult{}, errors.New("synthetic add failure")
	}
	switch {
	case binary == "ip" && reflect.DeepEqual(args, []string{"-json", "link", "show"}):
		rows := make([]map[string]any, 0)
		for _, candidate := range append(append([]observedLink(nil), f.others...), f.target) {
			if candidate.Exists {
				rows = append(rows, map[string]any{"ifindex": candidate.IfIndex, "ifname": candidate.Name, "ifalias": candidate.Alias})
			}
		}
		raw, _ := json.Marshal(rows)
		return linux.CommandResult{Stdout: raw}, nil
	case binary == "ip" && reflect.DeepEqual(args, []string{"-json", "address", "show"}):
		if !f.localUnderlay.IsValid() {
			return linux.CommandResult{}, errors.New("fixture local underlay missing")
		}
		raw := fmt.Sprintf(`[{"ifname":"eth0","addr_info":[{"family":"inet","local":%q,"prefixlen":24}]}]`, f.localUnderlay.String())
		return linux.CommandResult{Stdout: []byte(raw)}, nil
	case binary == "ip" && reflect.DeepEqual(args, []string{"-details", "-json", "link", "show", "type", "wireguard"}):
		if !f.target.Exists {
			return linux.CommandResult{Stdout: []byte("[]")}, nil
		}
		raw, _ := json.Marshal([]any{map[string]any{"ifindex": f.target.IfIndex, "ifname": f.target.Name, "ifalias": f.target.Alias, "flags": func() []string {
			if f.target.Up {
				return []string{"UP"}
			}
			return []string{}
		}(), "linkinfo": map[string]any{"info_kind": "wireguard"}}})
		return linux.CommandResult{Stdout: raw}, nil
	case binary == "ip" && len(args) == 5 && args[0] == "-json" && args[1] == "address":
		addrs := []any{}
		for _, v := range f.target.IPv4Addresses {
			row := map[string]any{"family": "inet", "local": v.Addr().String(), "prefixlen": v.Bits()}
			for key, value := range f.addressExtra {
				row[key] = value
			}
			addrs = append(addrs, row)
		}
		if f.extraIPV6 {
			addrs = append(addrs, map[string]any{"family": "inet6", "local": "fe80::1234", "prefixlen": 64})
		}
		raw, _ := json.Marshal([]any{map[string]any{"ifindex": f.target.IfIndex, "ifname": f.target.Name, "addr_info": addrs}})
		return linux.CommandResult{Stdout: raw}, nil
	case binary == "ip" && len(args) == 5 && args[0] == "link" && args[1] == "add":
		f.target = observedLink{Exists: true, IfIndex: 17, Name: args[2]}
		if f.fail == "ip-add-after" {
			return linux.CommandResult{}, errors.New("synthetic add failure after kernel effect")
		}
		return linux.CommandResult{}, nil
	case binary == "wg" && reflect.DeepEqual(args, []string{"show", "interfaces"}):
		if f.fail == "wg-observation" {
			return linux.CommandResult{}, errors.New("synthetic wg unavailable")
		}
		var interfaces []string
		for _, candidate := range append(append([]observedLink(nil), f.others...), f.target) {
			if candidate.Exists {
				interfaces = append(interfaces, candidate.Name)
			}
		}
		return linux.CommandResult{Stdout: []byte(strings.Join(interfaces, " ") + "\n")}, nil
	case binary == "wg" && len(args) == 3 && args[0] == "show":
		iface, field := args[1], args[2]
		if iface == "all" {
			var lines []string
			all := append(append([]observedLink(nil), f.others...), f.target)
			for _, candidate := range all {
				if !candidate.Exists {
					continue
				}
				switch field {
				case "listen-port":
					lines = append(lines, fmt.Sprintf("%s %d", candidate.Name, candidate.ListenPort))
				case "public-key":
					value := candidate.PublicKey
					if value == "" {
						value = "(none)"
					}
					lines = append(lines, fmt.Sprintf("%s %s", candidate.Name, value))
				}
			}
			return linux.CommandResult{Stdout: []byte(strings.Join(lines, "\n"))}, nil
		}
		if !f.target.Exists || iface != f.target.Name {
			return linux.CommandResult{}, errors.New("missing fake WG interface")
		}
		var value string
		switch field {
		case "public-key":
			if f.fail == "required-public-key" {
				if f.requiredReadError != nil {
					return linux.CommandResult{}, f.requiredReadError
				}
				return linux.CommandResult{}, errors.New("injected required identity failure")
			}
			value = f.target.PublicKey
			if value == "" {
				value = "(none)"
			}
			if f.publicKeyOverride != "" {
				value = f.publicKeyOverride
			}
		case "listen-port":
			value = strconv.Itoa(int(f.target.ListenPort))
		case "fwmark":
			value = "off"
			if f.target.FwMark != 0 {
				value = fmt.Sprintf("0x%x", f.target.FwMark)
			}
		case "preshared-keys":
			if len(f.target.Peers) == 1 {
				value = f.target.Peers[0] + "\t(none)"
				if f.presharedDrift {
					value = f.target.Peers[0] + "\t" + strings.Repeat("X", 43) + "="
				}
			}
		case "peers":
			value = strings.Join(f.target.Peers, "\n")
		case "allowed-ips":
			if len(f.target.Peers) == 1 {
				allowed := f.target.AllowedIPs
				if allowed == "" {
					allowed = "(none)"
				}
				value = f.target.Peers[0] + "\t" + strings.ReplaceAll(allowed, ",", " ")
			}
		case "endpoints":
			if len(f.target.Peers) == 1 {
				ep := f.target.Endpoint
				if ep == "" {
					ep = "(none)"
				}
				value = f.target.Peers[0] + "\t" + ep
			}
		case "persistent-keepalive":
			if len(f.target.Peers) == 1 {
				keepalive := strconv.Itoa(int(f.target.Keepalive))
				if f.target.Keepalive == 0 {
					keepalive = "off"
				}
				value = f.target.Peers[0] + "\t" + keepalive
			}
		case "latest-handshakes":
			if f.telemetryRead != nil {
				return f.telemetryRead(field)
			}
			if len(f.target.Peers) == 1 {
				value = f.target.Peers[0] + "\t1700000000"
			}
		case "transfer":
			if f.telemetryRead != nil {
				return f.telemetryRead(field)
			}
			if len(f.target.Peers) == 1 {
				value = f.target.Peers[0] + "\t1234\t5678"
			}
		default:
			return linux.CommandResult{}, errors.New("unexpected WG show request: " + field)
		}
		return linux.CommandResult{Stdout: []byte(value + "\n")}, nil
	}
	return linux.CommandResult{}, errors.New("unexpected fake command")
}

// Test runner's output is bounded by the deterministic fake inventory.
func (f *fakeKernel) RunBounded(ctx context.Context, limits linux.CaptureLimits, binary string, args ...string) (linux.CommandResult, error) {
	if limits.Stdout <= 0 || limits.Stderr <= 0 {
		return linux.CommandResult{}, linux.ErrOutputLimit
	}
	if err := ctx.Err(); err != nil {
		return linux.CommandResult{}, err
	}
	if binary == "ss" && (len(args) == 5 && reflect.DeepEqual(args[:4], []string{"-H", "-u", "-l", "-n"}) && strings.HasPrefix(args[4], "sport = :")) {
		return linux.CommandResult{}, nil // fixed synthetic host has no UDP sockets
	}
	out, err := f.Run(ctx, binary, args...)
	if len(out.Stdout) > limits.Stdout || len(out.Stderr) > limits.Stderr {
		return linux.CommandResult{}, linux.ErrOutputLimit
	}
	return out, err
}

func (f *fakeKernel) RunWithFiles(_ context.Context, binary string, files []*os.File, args ...string) (linux.CommandResult, error) {
	if binary != "wg" || len(files) != 1 || len(args) != 14 || args[0] != "set" || args[4] != "private-key" || args[5] != "/proc/self/fd/3" {
		return linux.CommandResult{}, fmt.Errorf("unexpected fake WG configuration command")
	}
	raw, err := io.ReadAll(files[0])
	if err != nil {
		return linux.CommandResult{}, err
	}
	if strings.TrimSpace(string(raw)) != f.wantSecret {
		return linux.CommandResult{}, errors.New("wrong private FD")
	}
	f.calls = append(f.calls, append([]string{binary}, args...))
	for _, arg := range args {
		if strings.Contains(arg, f.wantSecret) {
			f.exposedSecret = true
		}
	}
	key, err := DecodePrivateKey(strings.TrimSpace(string(raw)))
	if err != nil {
		return linux.CommandResult{}, err
	}
	pub, err := key.PublicKey()
	if err != nil {
		return linux.CommandResult{}, err
	}
	f.target.PublicKey = pub
	p, _ := strconv.Atoi(args[3])
	f.target.ListenPort = uint16(p)
	f.target.Peers = []string{args[7]}
	f.target.Endpoint = args[9]
	f.target.AllowedIPs = args[11]
	ka, _ := strconv.Atoi(args[13])
	f.target.Keepalive = uint16(ka)
	return linux.CommandResult{}, nil
}

type fakeRoute struct{ source netip.Addr }

func (r fakeRoute) Resolve(_ context.Context, _ netip.Addr) (linux.Route, error) {
	return linux.Route{Source: r.source, Device: "eth0"}, nil
}

type fakeFirewall struct {
	exists bool
	rule   linux.InboundFirewallRule
}

func (f *fakeFirewall) HasInbound(_ context.Context, _ domain.LinkID, r linux.InboundFirewallRule) (bool, error) {
	return f.exists && r == f.rule, nil
}
func (f *fakeFirewall) HasOwnedInbound(_ context.Context, _ domain.LinkID, _ bool) (bool, error) {
	return f.exists, nil
}
func (f *fakeFirewall) ObserveOwnedInbound(ctx context.Context, id domain.LinkID, ipv6 bool) (linux.InboundFirewallObservation, error) {
	rule, present, err := f.FindOwnedInbound(ctx, id, ipv6)
	return linux.InboundFirewallObservation{Rule: rule, Present: present}, err
}
func (f *fakeFirewall) FindOwnedInbound(_ context.Context, _ domain.LinkID, _ bool) (linux.InboundFirewallRule, bool, error) {
	return f.rule, f.exists, nil
}
func (f *fakeFirewall) EnsureInboundLocked(_ context.Context, _ domain.LinkID, r linux.InboundFirewallRule) (func(context.Context) error, bool, error) {
	prev := f.exists
	f.exists = true
	f.rule = r
	return func(context.Context) error { f.exists = prev; return nil }, !prev, nil
}
func (f *fakeFirewall) RemoveInboundLocked(_ context.Context, _ domain.LinkID, r linux.InboundFirewallRule) (func(context.Context) error, bool, error) {
	if !f.exists || f.rule != r {
		return nil, false, nil
	}
	f.exists = false
	return func(context.Context) error { f.exists = true; return nil }, true, nil
}

type fakeCollisions struct{ conflicts []linux.ObservedResource }

func (f fakeCollisions) Inspect(_ context.Context, claims []domain.ResourceClaim) ([]linux.ObservedResource, error) {
	var out []linux.ObservedResource
	for _, claim := range claims {
		for _, obs := range f.conflicts {
			same, e := domain.ResourceClaimsConflict(claim, obs.Claim)
			if e != nil {
				return nil, e
			}
			if same {
				out = append(out, obs)
			}
		}
	}
	return out, nil
}

func fixture(t *testing.T) (*Backend, domain.Link, *KeyStore, *fakeKernel, *fakeFirewall) {
	t.Helper()
	local, localPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	link := domain.Link{ID: "lnk_0123456789abcdef0123456789abcdef", Underlay: domain.Underlay{Local: netip.MustParseAddr("192.0.2.10"), Peer: netip.MustParseAddr("192.0.2.20")}, Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.80.50.0/31"), Peer: netip.MustParsePrefix("10.80.50.1/31")}, Backend: domain.BackendWireGuard, Encapsulation: domain.EncapUDP, WireGuard: domain.WireGuardOptions{LocalPublicKey: localPub, PeerPublicKey: peerPub, ListenPort: 51871, PeerPort: 51872, LocalKeepalive: 25}}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	keys, err := NewKeyStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.PutNew(link.ID, local); err != nil {
		t.Fatal(err)
	}
	fake := &fakeKernel{wantSecret: local.SecretWireValue(), localUnderlay: link.Underlay.Local}
	fw := &fakeFirewall{}
	b, err := New(Options{Runner: fake, Routes: fakeRoute{link.Underlay.Local}, Firewall: fw, Collisions: fakeCollisions{}, Keys: keys,
		LookupIndex: func(name string) (int, error) {
			if !fake.target.Exists {
				return 0, errors.New("not found")
			}
			return fake.target.IfIndex, nil
		},
		SetAlias: func(_ context.Context, index int, alias string) error {
			fake.target.Alias = alias
			fake.target.Owner = link.ID
			return nil
		},
		AddAddress: func(_ context.Context, index int, prefix netip.Prefix) error {
			fake.target.IPv4Addresses = []netip.Prefix{prefix}
			return nil
		},
		SetUp: func(_ context.Context, index int) error { fake.target.Up = true; return nil },
		DeleteLink: func(_ context.Context, index int) error {
			fake.deletedInterfaces++
			fake.target = observedLink{}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, link, keys, fake, fw
}

func TestWireGuardOwnedLifecycleNoSecretInArgs(t *testing.T) {
	b, link, keys, kernel, fw := fixture(t)
	ctx := context.Background()
	obs, err := b.Inspect(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	p, err := b.Plan(ctx, req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(ctx, req, obs, p); err != nil {
		t.Fatal(err)
	}
	undo, err := b.Apply(ctx, req, obs, p)
	if err != nil {
		t.Fatal(err)
	}
	if undo == nil {
		t.Fatal("missing rollback")
	}
	if _, err := b.Verify(ctx, req); err != nil {
		t.Fatal(err)
	}
	if !fw.exists || kernel.exposedSecret {
		t.Fatal("firewall missing or credential leaked to command arguments")
	}
	obs, err = b.Inspect(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	req.OwnedResources = p.Resources()
	again, err := b.Plan(ctx, req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Empty() {
		t.Fatal("idempotent ensure should be empty")
	}
	if err := b.Validate(ctx, req, obs, again); err != nil {
		t.Fatal(err)
	}
	remove := core.Request{Operation: core.OperationRemove, Link: link, Prior: &link, OwnedResources: p.Resources()}
	old, err := b.Plan(ctx, remove, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(ctx, remove, obs, old); err != nil {
		t.Fatal(err)
	}
	_, err = b.Apply(ctx, remove, obs, old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Verify(ctx, remove); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Load(link.ID); err != nil {
		t.Fatalf("remove must not silently lose private key: %v", err)
	}
}

func TestWireGuardRejectsCredentialMismatchBeforeHostMutation(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	_, wrongPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	link.WireGuard.LocalPublicKey = wrongPub
	obs, err := b.Inspect(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Plan(context.Background(), core.Request{Operation: core.OperationEnsure, Link: link}, obs); err == nil {
		t.Fatal("mismatched credential accepted")
	}
	if len(kernel.calls) == 0 || kernel.target.Exists {
		t.Fatal("should only inspect, never mutate")
	}
}

func TestWireGuardRollbackAfterSafePartialCreate(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	b.addAddress = func(context.Context, int, netip.Prefix) error {
		return errors.New("synthetic address failure without publication")
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	obs, err := b.Inspect(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.Plan(context.Background(), req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(context.Background(), req, obs, p); err != nil {
		t.Fatal(err)
	}
	undo, err := b.Apply(context.Background(), req, obs, p)
	if err == nil || undo == nil {
		t.Fatal("expected failure with owned rollback")
	}
	if err := undo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if kernel.target.Exists {
		t.Fatal("owned incomplete WireGuard interface was not deleted")
	}
}

func TestWireGuardRollbackPreservesChangedState(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	b.addAddress = func(context.Context, int, netip.Prefix) error {
		kernel.target.IPv4Addresses = []netip.Prefix{netip.MustParsePrefix("10.44.1.1/32")}
		return errors.New("ambiguous foreign address")
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	obs, _ := b.Inspect(context.Background(), link)
	p, err := b.Plan(context.Background(), req, obs)
	if err != nil {
		t.Fatal(err)
	}
	undo, err := b.Apply(context.Background(), req, obs, p)
	if err == nil || undo == nil {
		t.Fatal("expected failure")
	}
	if err := undo(context.Background()); err == nil {
		t.Fatal("rollback should fail closed on unexpected address")
	}
	if !kernel.target.Exists {
		t.Fatal("drifted interface must be preserved")
	}
}

func TestWireGuardBackendInvalidAndForeignState(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	obs, _ := b.Inspect(context.Background(), link)
	p, _ := b.Plan(context.Background(), req, obs)
	kernel.target = observedLink{Exists: true, IfIndex: 17, Name: "stlwg0123456789", Alias: "foreign", Owner: ""}
	current, err := b.Inspect(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(context.Background(), req, current, p); err == nil {
		t.Fatal("foreign interface accepted")
	}
	link.WireGuard.ListenPort = 0
	if err := validateLink(link); err == nil {
		t.Fatal("port-free activation accepted")
	}
	if _, err := parseLinks([]byte("null")); err == nil {
		t.Fatal("absent JSON treated as empty host")
	}
}

func TestWireGuardDiagnosticsIdentityBoundAndSecretFree(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	ctx := context.Background()
	obs, err := b.Inspect(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	p, err := b.Plan(ctx, req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Apply(ctx, req, obs, p); err != nil {
		t.Fatal(err)
	}
	got, err := b.DiagnosticState(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	if got.Interface == "" || got.PeerPublicKey != link.WireGuard.PeerPublicKey ||
		(got.LatestHandshakeUnix == nil || *got.LatestHandshakeUnix != 1700000000) || (got.RXBytes == nil || *got.RXBytes != 1234) || (got.TXBytes == nil || *got.TXBytes != 5678) || kernel.exposedSecret {
		t.Fatalf("WireGuard status invalid or leaked sensitive material: %+v", got)
	}
	kernel.target.Peers = []string{link.WireGuard.LocalPublicKey}
	if _, err = b.DiagnosticState(ctx, link); err == nil {
		t.Fatal("peer identity drift accepted during diagnostic observation")
	}
	for _, call := range kernel.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "private-key") && !strings.Contains(joined, "/proc/self/fd/3") {
			t.Fatal("private key read through unsafe WG status/argv path")
		}
		if strings.Contains(joined, "dump") || strings.Contains(joined, "preshared") {
			t.Fatal("secret-bearing WG introspection used")
		}
	}
}

func TestWireGuardMultiLinkKernelPortAndPublicIdentityCollisions(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	ctx := context.Background()
	obs, err := b.Inspect(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	p, err := b.Plan(ctx, req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(ctx, req, obs, p); err != nil {
		t.Fatal(err)
	}
	kernel.others = []observedLink{{Exists: true, IfIndex: 99, Name: "unmanaged-wg", ListenPort: link.WireGuard.ListenPort, PublicKey: link.WireGuard.PeerPublicKey}}
	if err := b.Validate(ctx, req, obs, p); err == nil {
		t.Fatal("accepted a foreign WireGuard listener on same port")
	}
	kernel.others[0].ListenPort = 61330
	kernel.others[0].PublicKey = link.WireGuard.LocalPublicKey
	if err := b.Validate(ctx, req, obs, p); err == nil {
		t.Fatal("accepted a foreign WireGuard interface using local public identity")
	}
}

func TestWireGuardGenericHostListenerCollision(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	b.collisions = fakeCollisions{conflicts: []linux.ObservedResource{{Claim: domain.ResourceClaim{
		Kind: domain.ResourceUDPListenPort, Key: strconv.Itoa(int(link.WireGuard.ListenPort)),
	}, Source: "foreign-UDP"}}}
	obs, err := b.Inspect(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	p, err := b.Plan(context.Background(), req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(context.Background(), req, obs, p); err == nil {
		t.Fatal("accepted occupied UDP port")
	}
	if kernel.target.Exists {
		t.Fatal("collision mutated host state")
	}
}

// Models the real wireguard-tools unkeyed representation, not the old fake
// runner's blank-line response. The exact post-add/new-interface stage must
// pass before an owner tag is assigned; on a later alias failure the captured
// ifindex is safely removed without ever touching a foreign device.
func TestWireGuardRealStyleUnsetKeyAllowsFirstCreateAndPreAliasRollback(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	name, err := InterfaceName(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = kernel.Run(context.Background(), "ip", "link", "add", name, "type", "wireguard"); err != nil {
		t.Fatal(err)
	}
	result, err := kernel.Run(context.Background(), "wg", "show", name, "public-key")
	if err != nil || strings.TrimSpace(string(result.Stdout)) != "(none)" {
		t.Fatalf("fake must model real unkeyed wg output: %q %v", result.Stdout, err)
	}
	p := creationProgress{IfIndex: kernel.target.IfIndex, Created: true}
	if err = b.verifyCreation(context.Background(), link, name, p); err != nil {
		t.Fatalf("real-style preconfiguration rejected: %v", err)
	}
	if err = b.rollbackCreatedInterface(context.Background(), link, name, p); err != nil || kernel.target.Exists {
		t.Fatalf("unowned preconfiguration rollback failed: %v, state=%+v", err, kernel.target)
	}
	aliasCalls := 0
	b.setAlias = func(context.Context, int, string) error {
		aliasCalls++
		return errors.New("synthetic ownership-alias failure")
	}
	obs, err := b.Inspect(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationEnsure, Link: link}
	wanted, err := b.Plan(context.Background(), req, obs)
	if err != nil {
		t.Fatal(err)
	}
	undo, err := b.Apply(context.Background(), req, obs, wanted)
	if err == nil || undo == nil || aliasCalls != 1 {
		t.Fatalf("did not reach alias after validating real unkeyed state: %v, calls=%d", err, aliasCalls)
	}
	if err = undo(context.Background()); err != nil || kernel.target.Exists {
		t.Fatalf("pre-alias failure stranded owned ifindex: %v state=%+v", err, kernel.target)
	}
	b.setAlias = func(_ context.Context, _ int, alias string) error {
		kernel.target.Alias = alias
		kernel.target.Owner = link.ID
		return nil
	}
	obs, err = b.Inspect(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	wanted, err = b.Plan(context.Background(), req, obs)
	if err != nil {
		t.Fatal(err)
	}
	undo, err = b.Apply(context.Background(), req, obs, wanted)
	if err != nil {
		t.Fatalf("real-style first creation did not finish: %v", err)
	}
	if _, err = b.Verify(context.Background(), req); err != nil {
		t.Fatalf("configured interface was not verified: %v", err)
	}
	if undo == nil || kernel.exposedSecret {
		t.Fatal("missing rollback or secret leaked")
	}
}

func TestWireGuardPublicKeyInspectionRejectsMalformedNonemptyValues(t *testing.T) {
	b, link, _, kernel, _ := fixture(t)
	name, err := InterfaceName(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = kernel.Run(context.Background(), "ip", "link", "add", name, "type", "wireguard"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "none", "(none) extra", "garbage", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "dG9vLXNtYWxs"} {
		kernel.publicKeyOverride = bad
		// Override of empty is not representable with the test seam, so
		// test that invalidity through the parser directly below.
		if bad == "" {
			if _, err := parseObservedPublicKey([]byte("\n")); err == nil {
				t.Fatal("blank public-key output accepted")
			}
			continue
		}
		if bad == "(none) extra" { /* only the exact sentinel is allowed */
		}
		if _, err := b.Inspect(context.Background(), link); err == nil {
			t.Fatalf("malformed public key %q accepted", bad)
		}
	}
}

// A real Engine transaction (with only the Linux hooks replaced) proves
// that a destructive Remove does not begin until the credential needed for
// recreation is available, owner-protected and identity-bound. All host
// mutation is local fake state; no privileged networking is executed.
func engineFixture(t *testing.T) (*app.Engine, *Backend, domain.Link, *KeyStore, *fakeKernel, *fakeFirewall, *failureCommitStore) {
	t.Helper()
	b, link, keys, kernel, fw := fixture(t)
	registry, err := core.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &failureCommitStore{Store: state.NewFileStore(keys.stateRoot)}
	engine, err := app.New(registry, wrapped, state.NewLockManager(keys.stateRoot))
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Ensure(context.Background(), link)
	if err != nil || result.LinkID != link.ID || !result.Changed {
		t.Fatalf("cannot establish committed test Link: result=%+v err=%v", result, err)
	}
	return engine, b, link, keys, kernel, fw, wrapped
}

type failureCommitStore struct {
	state.Store
	failUpdate       bool
	attemptedUpdates int
}

func (s *failureCommitStore) Update(ctx context.Context, update func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		before := append([]state.LinkRecord(nil), snapshot.Links...)
		if err := update(snapshot); err != nil {
			return err
		}
		if s.failUpdate && (len(before) != len(snapshot.Links) || len(before) > 0 && !reflect.DeepEqual(before, snapshot.Links)) {
			s.attemptedUpdates++
			return errors.New("synthetic desired-state commit failure before publication")
		}
		return nil
	})
}

func TestWireGuardEngineRemoveRejectsUnrecoverableCredentialBeforeAnyMutation(t *testing.T) {
	cases := []struct {
		name   string
		damage func(*testing.T, *KeyStore, domain.Link)
	}{
		{"missing", func(t *testing.T, s *KeyStore, l domain.Link) {
			t.Helper()
			if err := os.Remove(filepath.Join(s.stateRoot, "credentials", string(l.ID)+".wgkey")); err != nil {
				t.Fatal(err)
			}
		}},
		{"unsafe-permissions", func(t *testing.T, s *KeyStore, l domain.Link) {
			t.Helper()
			if err := os.Chmod(filepath.Join(s.stateRoot, "credentials", string(l.ID)+".wgkey"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"public-identity-mismatch", func(t *testing.T, s *KeyStore, l domain.Link) {
			t.Helper()
			replacement := testGeneratedKey(t)
			if err := os.WriteFile(filepath.Join(s.stateRoot, "credentials", string(l.ID)+".wgkey"), []byte(replacement.SecretWireValue()+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine, _, link, keys, kernel, fw, store := engineFixture(t)
			before := kernel.target
			beforeRule := fw.rule
			stateBefore, err := store.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !before.Exists || !before.Up || !fw.exists {
				t.Fatal("test setup was not fully live")
			}
			tc.damage(t, keys, link)
			if result, err := engine.Remove(context.Background(), link.ID); err == nil {
				t.Fatalf("unrecoverable Remove returned success: %+v", result)
			}
			if !reflect.DeepEqual(kernel.target, before) || !fw.exists || fw.rule != beforeRule {
				t.Fatalf("unsafe Remove mutated interface or firewall: before=%+v after=%+v firewall=%+v", before, kernel.target, fw)
			}
			after, err := store.Load(context.Background())
			if err != nil || !reflect.DeepEqual(stateBefore, after) {
				t.Fatalf("failed Remove changed committed desired state: before=%+v after=%+v err=%v", stateBefore, after, err)
			}
		})
	}
}

func TestWireGuardRemoveApplyRechecksCredentialImmediatelyBeforeFirstMutation(t *testing.T) {
	_, b, link, keys, kernel, fw, store := engineFixture(t)
	ctx := context.Background()
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, found := snapshot.Find(link.ID)
	if !found {
		t.Fatal("missing committed Link")
	}
	obs, err := b.Inspect(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationRemove, Link: link, Prior: &link, OwnedResources: record.OwnedResources}
	p, err := b.Plan(ctx, req, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Validate(ctx, req, obs, p); err != nil {
		t.Fatalf("healthy credential rejected by Remove preflight: %v", err)
	}
	before := kernel.target
	rule := fw.rule
	// Models external credential damage between Engine's locked Validate
	// and the backend's first actual destructive Apply step.
	if err = os.Remove(filepath.Join(keys.stateRoot, "credentials", string(link.ID)+".wgkey")); err != nil {
		t.Fatal(err)
	}
	undo, err := b.Apply(ctx, req, obs, p)
	if err == nil || undo != nil {
		t.Fatal("Remove Apply did not fail before any mutation after credential drift")
	}
	if !reflect.DeepEqual(kernel.target, before) || !fw.exists || fw.rule != rule {
		t.Fatal("Apply modified host despite credential drift")
	}
}

func TestWireGuardEngineRemoveCommitFailureRestoresExactOwnedState(t *testing.T) {
	engine, _, link, keys, kernel, fw, store := engineFixture(t)
	ctx := context.Background()
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original := kernel.target
	originalRule := fw.rule
	store.failUpdate = true
	result, err := engine.Remove(ctx, link.ID)
	if err == nil || result.Removed {
		t.Fatalf("synthetic pre-publication commit failure was not reported: %+v, %v", result, err)
	}
	if store.attemptedUpdates != 1 || kernel.deletedInterfaces != 1 {
		t.Fatalf("did not exercise Remove delete + commit boundary: commits=%d deletes=%d", store.attemptedUpdates, kernel.deletedInterfaces)
	}
	if !kernel.target.Exists || !kernel.target.Up || !kernel.target.matches(link, original.Name) ||
		kernel.target.IfIndex <= 0 || kernel.target.Alias != original.Alias ||
		kernel.target.PublicKey != original.PublicKey || kernel.target.ListenPort != original.ListenPort ||
		kernel.target.Endpoint != original.Endpoint || kernel.target.Keepalive != original.Keepalive ||
		len(kernel.target.IPv4Addresses) != 1 || kernel.target.IPv4Addresses[0] != link.Addresses.Local {
		t.Fatalf("Remove compensation did not reconstruct exact owned interface: before=%+v after=%+v", original, kernel.target)
	}
	if !fw.exists || fw.rule != originalRule {
		t.Fatal("Remove compensation did not recreate exact firewall rule")
	}
	after, err := store.Load(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("pre-publication commit failure changed desired state: before=%+v after=%+v err=%v", before, after, err)
	}
	if _, err = keys.Load(link.ID); err != nil {
		t.Fatal("protected key needed for rollback was lost", err)
	}
}

// A nested WireGuard Link must still be removable if its parent underlay
// tunnel was removed first. Its original INPUT rule is owned by this Link;
// the current fallback/default route is not permission to rewrite that rule.
func TestWireGuardRemoveAfterParentRouteChangedUsesOriginalFirewallOwnership(t *testing.T) {
	engine, b, link, _, kernel, firewall, store := engineFixture(t)
	beforeRule := firewall.rule
	b.routes = fakeRoute{source: netip.MustParseAddr("203.0.113.44")}
	result, err := engine.Remove(context.Background(), link.ID)
	if err != nil || !result.Removed || !result.Changed {
		t.Fatalf("cannot remove committed nested WireGuard after underlay loss: result=%+v err=%v", result, err)
	}
	if kernel.target.Exists || firewall.exists || kernel.deletedInterfaces != 1 {
		t.Fatalf("owned resources not removed: interface=%+v firewall=%+v", kernel.target, firewall)
	}
	if firewall.rule != beforeRule {
		t.Fatal("removal switched to a route-derived firewall identity")
	}
	snapshot, err := store.Load(context.Background())
	if err != nil || len(snapshot.Links) != 0 {
		t.Fatalf("committed Link survived verified removal: %+v err=%v", snapshot.Links, err)
	}
}

func TestWireGuardRemoveRouteDriftRejectsAlteredOwnedFirewall(t *testing.T) {
	engine, b, link, _, kernel, firewall, store := engineFixture(t)
	b.routes = fakeRoute{source: netip.MustParseAddr("203.0.113.44")}
	beforeInterface := kernel.target
	firewall.rule.InputInterface = "otherdevice"
	if _, err := engine.Remove(context.Background(), link.ID); err == nil {
		t.Fatal("altered firewall identity must block Remove")
	}
	if !reflect.DeepEqual(kernel.target, beforeInterface) || !firewall.exists || kernel.deletedInterfaces != 0 {
		t.Fatal("unverified firewall identity permitted destructive mutation")
	}
	snapshot, err := store.Load(context.Background())
	if err != nil || len(snapshot.Links) != 1 {
		t.Fatal("failed Remove changed committed state", err)
	}
}

func TestWireGuardRoutedAllowedIPsCanonicalReadback(t *testing.T) {
	_, l, _, _, _ := fixture(t)
	local, err := domain.NewIPv4PrefixSet([]string{"198.51.100.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := domain.NewIPv4PrefixSet([]string{"203.0.113.2/32", "198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	l.WireGuardRouting = domain.WireGuardRouting{Local: local, Peer: peer}
	allowed := l.WireGuardPeerAllowedIPs()
	v := allowed.Values()
	for i, j := 0, len(v)-1; i < j; i, j = i+1, j-1 {
		v[i], v[j] = v[j], v[i]
	}
	got, err := parsePeerAllowedIPs([]byte(l.WireGuard.PeerPublicKey+"\t"+strings.Join(v, " ")+"\n"), l.WireGuard.PeerPublicKey)
	if err != nil || got != allowed.WireGuardArgument() {
		t.Fatal("native multi-prefix observation mismatch")
	}
	if _, err := parsePeerAllowedIPs([]byte("wrong-peer\t"+strings.Join(v, " ")), l.WireGuard.PeerPublicKey); err == nil {
		t.Fatal("foreign peer accepted")
	}
}

type inactiveWireGuardKernel struct {
	*fakeKernel
	inactive        bool
	userspaceVacant bool
}

func (r *inactiveWireGuardKernel) WireGuardUserspaceEndpointsAbsent(context.Context) bool {
	return r.userspaceVacant
}
func (r *inactiveWireGuardKernel) KernelResourceFamilyInactive(_ context.Context, family string) bool {
	return r.inactive && family == "wireguard"
}
func (r *inactiveWireGuardKernel) Run(ctx context.Context, bin string, args ...string) (linux.CommandResult, error) {
	cmd := strings.Join(args, " ")
	if cmd == "-details -json link show type wireguard" || bin == "wg" {
		return linux.CommandResult{}, errors.New("kernel/tools unavailable")
	}
	return r.fakeKernel.Run(ctx, bin, args...)
}
func TestWireGuardEngineRemoveAfterKernelFamilyLoss(t *testing.T) {
	engine, b, link, _, k, fw, store := engineFixture(t)
	k.target = observedLink{}
	runner := &inactiveWireGuardKernel{fakeKernel: k}
	b.runner = runner
	ctx := context.Background()
	if _, err := engine.Remove(ctx, link.ID); err == nil {
		t.Fatal("unknown vacancy accepted")
	}
	if !fw.exists {
		t.Fatal("failed removal changed firewall")
	}
	runner.inactive = true
	if _, err := engine.Remove(ctx, link.ID); err == nil {
		t.Fatal("kernel absence accepted with unknown userspace WG identity")
	}
	if !fw.exists {
		t.Fatal("unknown userspace identity changed firewall")
	}
	runner.userspaceVacant = true
	if _, err := b.Inspect(ctx, link); err == nil {
		t.Fatal("ordinary inspection accepted failed inventory")
	}
	if _, err := engine.Remove(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
	snap, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Links) != 0 || fw.exists {
		t.Fatal("committed Link or firewall remains")
	}
	if k.deletedInterfaces != 0 {
		t.Fatal("attempted to delete nonexistent interface")
	}
}

type partialWGInventory struct {
	*fakeKernel
	command string
}

func (r partialWGInventory) Run(ctx context.Context, bin string, args ...string) (linux.CommandResult, error) {
	result, err := r.fakeKernel.Run(ctx, bin, args...)
	if strings.Join(args, " ") == r.command && err == nil {
		result.Stderr = []byte("Dump was interrupted; PRIVATE_DIAGNOSTIC")
	}
	return result, err
}
func TestWireGuardRemoveRejectsPartialInventory(t *testing.T) {
	for _, field := range []string{"links", "address", "public-key"} {
		t.Run(field, func(t *testing.T) {
			engine, b, link, _, k, _, store := engineFixture(t)
			cmd := "-details -json link show type wireguard"
			if field == "address" {
				cmd = "-json address show dev " + k.target.Name
			}
			if field == "public-key" {
				cmd = "show " + k.target.Name + " public-key"
			}
			b.runner = partialWGInventory{fakeKernel: k, command: cmd}
			_, err := engine.Remove(context.Background(), link.ID)
			if err == nil {
				t.Fatal("partial inventory permitted Remove")
			}
			if strings.Contains(err.Error(), "PRIVATE_DIAGNOSTIC") {
				t.Fatal("raw diagnostic leaked")
			}
			snapshot, err := store.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if _, found := snapshot.Find(link.ID); !found || !k.target.Exists || k.deletedInterfaces != 0 {
				t.Fatal("unverified inventory modified Link")
			}
		})
	}
}

type filteredVacancyRunner struct {
	*fakeKernel
	unfiltered string
}

func (r filteredVacancyRunner) Run(ctx context.Context, bin string, args ...string) (linux.CommandResult, error) {
	if strings.Join(args, " ") == "-json link show" {
		return linux.CommandResult{Stdout: []byte(r.unfiltered)}, nil
	}
	return r.fakeKernel.Run(ctx, bin, args...)
}
func TestWireGuardRemoveVerifyRequiresUnfilteredVacancy(t *testing.T) {
	b, l, _, k, _ := fixture(t)
	k.target = observedLink{}
	name, _ := InterfaceName(l.ID)
	alias, _ := linux.OwnerTag(l.ID)
	for _, row := range []string{`[{"ifindex":81,"ifname":"renamed-tunnel","ifalias":"` + alias + `"}]`, `[{"ifindex":81,"ifname":"` + name + `","ifalias":"` + alias + `"}]`} {
		b.runner = filteredVacancyRunner{fakeKernel: k, unfiltered: row}
		if _, err := b.Verify(core.WithRemovalObservation(context.Background(), l.ID), core.Request{Operation: core.OperationRemove, Link: l, Prior: &l}); err == nil {
			t.Fatal("owned local interface was reported absent")
		}
	}
}
