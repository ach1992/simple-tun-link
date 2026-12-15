package l2tpv3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/pairing"
)

func testLink() domain.Link {
	return domain.Link{
		ID:      "lnk_1234567890abcdef1234567890abcdef",
		Backend: domain.BackendL2TPv3, Encapsulation: domain.EncapNative,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.1"), Peer: netip.MustParseAddr("198.51.100.2")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.253.115.1/30"), Peer: netip.MustParsePrefix("10.253.115.2/30")},
	}
}
func TestIdentityPairingAndValidation(t *testing.T) {
	l := testLink()
	id, err := identityFor(l)
	if err != nil {
		t.Fatal(err)
	}
	other := pairing.Invert(l)
	peer, err := identityFor(other)
	if err != nil {
		t.Fatal(err)
	}
	if id.name != peer.name || id.tunnel != peer.peerTunnel || id.peerTunnel != peer.tunnel ||
		id.session != peer.peerSession || id.peerSession != peer.session || id.mac != peer.peerMAC || id.peerMAC != peer.mac {
		t.Fatalf("L2TP ids and MAC are not correctly reciprocal: %+v %+v", id, peer)
	}
	if len(id.name) > 15 || id.tunnel == id.session || id.peerTunnel == id.peerSession {
		t.Fatal("L2TP invalid identifiers")
	}
	if _, err := Overhead(l); err != nil {
		t.Fatal(err)
	}
	offer, err := pairing.NewQuickOffer(l, nil)
	if err != nil {
		t.Fatal(err)
	}
	url, err := offer.EncodeSetupLink()
	if err != nil {
		t.Fatal(err)
	}
	copied, err := pairing.DecodeSetupLink(url)
	if err != nil {
		t.Fatal(err)
	}
	if copied.ReceiverLink() != other {
		t.Fatalf("L2TP pairing receiver differed: %#v vs %#v", copied.ReceiverLink(), other)
	}
	bad := l
	bad.Encapsulation = domain.EncapUDP
	if bad.Validate() == nil {
		t.Fatal("UDP L2TPv3 mistakenly accepted as Direct-IP")
	}
	bad = l
	bad.Addresses.Peer = netip.MustParsePrefix("10.253.116.2/30")
	if bad.Validate() == nil {
		t.Fatal("L2TPv3 disjoint peer prefix accepted")
	}
	bad = l
	bad.Addresses.Local = netip.MustParsePrefix("10.253.115.1/32")
	bad.Addresses.Peer = netip.MustParsePrefix("10.253.115.2/32")
	if bad.Validate() == nil {
		t.Fatal("L2TPv3 /32 Ethernet unicast unusable peer accepted")
	}
	bad = l
	bad.Addresses.Local = netip.MustParsePrefix("10.253.115.0/30")
	if bad.Validate() == nil {
		t.Fatal("L2TPv3 network address accepted as a unicast endpoint")
	}
	bad = l
	bad.Addresses.Peer = netip.MustParsePrefix("10.253.115.3/30")
	if bad.Validate() == nil {
		t.Fatal("L2TPv3 broadcast address accepted as a unicast endpoint")
	}
	bad = l
	bad.Addresses.Local = netip.MustParsePrefix("10.253.115.0/31")
	bad.Addresses.Peer = netip.MustParsePrefix("10.253.115.1/31")
	if err := bad.Validate(); err != nil {
		t.Fatalf("legitimate RFC3021 /31 Ethernet pair rejected: %v", err)
	}

}

type fakeKernel struct {
	requiredReadError error
	counterRead       func() (linux.CommandResult, error)
	link              domain.Link
	id                identity
	tunnels           []tunnel
	sessions          []session
	ifc               *iface
	otherInterfaces   []iface
	adminWrites       []bool
	addr              []netip.Prefix
	neigh             []neighbor
	ipv6              []map[string]any
	onAddNeighbor     func()
	onAddSession      func()
	nextIfIndex       int
	fail              string
	failOnce          string
	skipSessionDelete bool
	failAfter         string
	failAfterErr      error
	calls             []string
}

func newFakeKernel(t *testing.T, l domain.Link) *fakeKernel {
	t.Helper()
	id, e := identityFor(l)
	if e != nil {
		t.Fatal(e)
	}
	return &fakeKernel{link: l, id: id}
}

// Model a netlink mutation committed by the kernel followed by an
// iproute2 timeout/exit error. A pre-effect error is not equivalent.
func (h *fakeKernel) afterEffect(command string) error {
	if h.failAfter == "" || !strings.Contains(command, h.failAfter) {
		return nil
	}
	if h.failAfterErr != nil {
		return h.failAfterErr
	}
	return errors.New("injected command error AFTER kernel effect")
}

// Match the qualified Linux NETDEV_DOWN behavior: flush the peer entry.
func (h *fakeKernel) setAdmin(ix int, up bool) error {
	if h.ifc == nil || h.ifc.IfIndex != ix {
		return fmt.Errorf("wrong admin index")
	}
	op := "admin down"
	if up {
		op = "admin up"
	}
	h.adminWrites = append(h.adminWrites, up)
	if h.fail == op {
		return errors.New("injected pre-effect admin failure")
	}
	if up {
		if len(h.neigh) != 1 || h.neigh[0].LLAddr != h.id.peerMAC {
			return errors.New("activation without exact prepared neighbor")
		}
		if !slices.Contains(h.ifc.Flags, "UP") {
			h.ifc.Flags = append(h.ifc.Flags, "UP")
		}
	} else {
		h.ifc.Flags = slices.DeleteFunc(h.ifc.Flags, func(f string) bool { return f == "UP" })
		h.neigh = nil
	}
	return h.afterEffect(op)
}

func (h *fakeKernel) Run(_ context.Context, binary string, args ...string) (linux.CommandResult, error) {
	joined := strings.Join(args, " ")
	h.calls = append(h.calls, joined)
	if h.failOnce != "" && strings.Contains(joined, h.failOnce) {
		h.failOnce = ""
		return linux.CommandResult{}, errors.New("injected transient inspection failure")
	}
	if h.fail != "" && strings.Contains(joined, h.fail) {
		if h.requiredReadError != nil {
			return linux.CommandResult{}, h.requiredReadError
		}
		return linux.CommandResult{}, errors.New("injected command failure")
	}
	encode := func(v any) (linux.CommandResult, error) {
		b, _ := json.Marshal(v)
		if string(b) == "null" {
			b = []byte("[]")
		}
		return linux.CommandResult{Stdout: b}, nil
	}
	switch {
	case joined == "-json address show":
		return encode([]map[string]any{{"ifname": "eth0", "addr_info": []map[string]any{{"family": "inet", "local": h.link.Underlay.Local.String(), "prefixlen": 24}}}})
	case joined == "-json l2tp show tunnel":
		return encode(h.tunnels)
	case joined == "-json l2tp show session":
		return encode(h.sessions)
	case joined == "-json link show":
		rows := append([]iface{}, h.otherInterfaces...)
		if h.ifc != nil {
			rows = append(rows, *h.ifc)
		}
		return encode(rows)
	case strings.HasPrefix(joined, "-json address show dev "):
		if h.ifc == nil {
			return linux.CommandResult{}, errors.New("interface missing")
		}
		row := map[string]any{"ifindex": h.ifc.IfIndex, "ifname": h.ifc.IfName, "addr_info": []map[string]any{}}
		list := []map[string]any{}
		for _, a := range h.addr {
			list = append(list, map[string]any{"family": "inet", "local": a.Addr().String(), "prefixlen": a.Bits()})
		}
		list = append(list, h.ipv6...)
		row["addr_info"] = list
		return encode([]any{row})
	case strings.HasPrefix(joined, "-json neigh show dev "):
		return encode(h.neigh)
	case strings.HasPrefix(joined, "-statistics -json link show dev "):
		if h.counterRead != nil {
			return h.counterRead()
		}
		return encode([]map[string]any{{"ifindex": h.ifc.IfIndex, "ifname": h.ifc.IfName, "stats64": map[string]any{
			"rx": map[string]any{"packets": uint64(5), "bytes": uint64(1024), "errors": uint64(0)},
			"tx": map[string]any{"packets": uint64(7), "bytes": uint64(2048), "errors": uint64(0)},
		}}})
	case strings.HasPrefix(joined, "l2tp add tunnel "):
		h.tunnels = append(h.tunnels, tunnel{TunnelID: h.id.tunnel, PeerTunnel: h.id.peerTunnel, Encap: "IP", Local: h.link.Underlay.Local.String(), Peer: h.link.Underlay.Peer.String()})
		return linux.CommandResult{}, h.afterEffect(joined)
	case strings.HasPrefix(joined, "l2tp add session "):
		h.sessions = append(h.sessions, session{TunnelID: h.id.tunnel, PeerTunnelID: h.id.peerTunnel, SessionID: h.id.session, PeerSessionID: h.id.peerSession, Interface: h.id.name})
		if h.nextIfIndex == 0 {
			h.nextIfIndex = 122
		}
		h.nextIfIndex++
		h.ifc = &iface{IfIndex: h.nextIfIndex, IfName: h.id.name, Address: "de:ad:be:ef:00:00", Flags: []string{"BROADCAST"}}
		if h.onAddSession != nil {
			h.onAddSession()
		}
		return linux.CommandResult{}, h.afterEffect(joined)
	case strings.HasPrefix(joined, "l2tp del session "):
		if h.ifc == nil {
			return linux.CommandResult{}, errors.New("no session")
		}
		if h.skipSessionDelete {
			return linux.CommandResult{}, nil
		}
		h.sessions = slices.DeleteFunc(h.sessions, func(s session) bool {
			return s.TunnelID == h.id.tunnel && s.SessionID == h.id.session
		})
		h.ifc = nil
		h.addr = nil
		h.neigh = nil
		h.ipv6 = nil
		return linux.CommandResult{}, h.afterEffect(joined)
	case strings.HasPrefix(joined, "l2tp del tunnel "):
		for _, session := range h.sessions {
			if session.TunnelID == h.id.tunnel {
				return linux.CommandResult{}, errors.New("session still attached")
			}
		}
		h.tunnels = slices.DeleteFunc(h.tunnels, func(t tunnel) bool {
			return t.TunnelID == h.id.tunnel
		})
		return linux.CommandResult{}, h.afterEffect(joined)
	default:
		return linux.CommandResult{}, fmt.Errorf("unexpected kernel command %q", joined)
	}
}

type fakeRoutes struct{ source netip.Addr }

func (r fakeRoutes) Resolve(_ context.Context, _ netip.Addr) (linux.Route, error) {
	return linux.Route{Source: r.source, Device: "eth0"}, nil
}

type fakeFirewall struct{ active bool }

func (f *fakeFirewall) HasInbound(_ context.Context, _ domain.LinkID, _ linux.InboundFirewallRule) (bool, error) {
	return f.active, nil
}
func (f *fakeFirewall) HasOwnedInbound(_ context.Context, _ domain.LinkID, _ bool) (bool, error) {
	return f.active, nil
}
func (f *fakeFirewall) ObserveOwnedInbound(ctx context.Context, id domain.LinkID, ipv6 bool) (linux.InboundFirewallObservation, error) {
	rule, present, err := f.FindOwnedInbound(ctx, id, ipv6)
	return linux.InboundFirewallObservation{Rule: rule, Present: present}, err
}
func (f *fakeFirewall) FindOwnedInbound(_ context.Context, _ domain.LinkID, _ bool) (linux.InboundFirewallRule, bool, error) {
	if !f.active {
		return linux.InboundFirewallRule{}, false, nil
	}
	l := testLink()
	return linux.InboundFirewallRule{
		Peer: l.Underlay.Peer, Local: l.Underlay.Local,
		InputInterface: "eth0", Protocol: 115,
	}, true, nil
}
func (f *fakeFirewall) EnsureInboundLocked(_ context.Context, _ domain.LinkID, _ linux.InboundFirewallRule) (func(context.Context) error, bool, error) {
	old := f.active
	f.active = true
	return func(_ context.Context) error { f.active = old; return nil }, !old, nil
}
func (f *fakeFirewall) RemoveInboundLocked(_ context.Context, _ domain.LinkID, _ linux.InboundFirewallRule) (func(context.Context) error, bool, error) {
	had := f.active
	f.active = false
	return func(context.Context) error { f.active = had; return nil }, had, nil
}

type fakeCollisions struct{ conflicts []linux.ObservedResource }

func (c fakeCollisions) Inspect(_ context.Context, _ []domain.ResourceClaim) ([]linux.ObservedResource, error) {
	return c.conflicts, nil
}
func testBackend(t *testing.T, l domain.Link, k *fakeKernel, fw *fakeFirewall, collision fakeCollisions) *Backend {
	t.Helper()
	b, err := New(Options{Runner: k, Routes: fakeRoutes{source: l.Underlay.Local}, Firewall: fw, Collisions: collision,
		SetAlias: func(_ context.Context, ix int, v string) error {
			if k.ifc == nil || ix != k.ifc.IfIndex {
				return fmt.Errorf("wrong alias index")
			}
			k.ifc.IfAlias = v
			return nil
		},
		SetMAC: func(_ context.Context, ix int, v string) error {
			if k.ifc == nil || ix != k.ifc.IfIndex {
				return fmt.Errorf("wrong MAC index")
			}
			k.ifc.Address = v
			return nil
		},
		AddAddress: func(_ context.Context, ix int, p netip.Prefix) error {
			if k.ifc == nil || ix != k.ifc.IfIndex {
				return fmt.Errorf("wrong address index")
			}
			k.addr = []netip.Prefix{p}
			return nil
		},
		SetUp:    func(_ context.Context, ix int) error { return k.setAdmin(ix, true) },
		SetAdmin: func(_ context.Context, ix int, up bool) error { return k.setAdmin(ix, up) },
		AddNeighbor: func(_ context.Context, ix int, peer netip.Addr, mac string) error {
			if k.onAddNeighbor != nil {
				k.onAddNeighbor()
			}
			if k.fail == "neighbor add" {
				return errors.New("injected exclusive neighbor add failure")
			}
			if k.ifc == nil || k.ifc.IfIndex != ix || peer != k.link.Addresses.Peer.Addr() {
				return fmt.Errorf("neighbor operation not pinned to original ifindex/peer")
			}
			if len(k.neigh) != 0 {
				return fmt.Errorf("exclusive neighbor exists: %w", unix.EEXIST)
			}
			k.neigh = []neighbor{{Dst: peer.String(), LLAddr: mac, State: json.RawMessage("[\"PERMANENT\"]")}}
			return k.afterEffect("neighbor add")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func exercise(t *testing.T, b *Backend, req core.Request) (core.Plan, core.Rollback, error) {
	t.Helper()
	ctx := context.Background()
	obs, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return nil, nil, err
	}
	p, err := b.Plan(ctx, req, obs)
	if err != nil {
		return nil, nil, err
	}
	if err = b.Validate(ctx, req, obs, p); err != nil {
		return p, nil, err
	}
	cb, err := b.Apply(ctx, req, obs, p)
	if err != nil {
		return p, cb, err
	}
	_, err = b.Verify(ctx, req)
	return p, cb, err
}
func TestBackendLifecycleAndOwnership(t *testing.T) {
	l := testLink()
	k := newFakeKernel(t, l)
	fw := &fakeFirewall{}
	b := testBackend(t, l, k, fw, fakeCollisions{})
	p, _, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: l})
	if err != nil {
		t.Fatal(err)
	}
	if p.Empty() || len(p.Resources()) < 5 {
		t.Fatal("new Link has no exact resources")
	}
	if !fw.active || k.ifc == nil || k.ifc.IfAlias != "stl:"+string(l.ID) || !reflect.DeepEqual(k.addr, []netip.Prefix{l.Addresses.Local}) {
		t.Fatal("L2TP creation missing expected state")
	}
	ds, err := b.DiagnosticState(context.Background(), l)
	if err != nil || (ds.RXPackets == nil || *ds.RXPackets != 5) || (ds.TXBytes == nil || *ds.TXBytes != 2048) {
		t.Fatalf("incorrect read-only state: %+v %v", ds, err)
	}
	p2, _, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Prior: &l, Link: l, OwnedResources: p.Resources()})
	if err != nil || !p2.Empty() {
		t.Fatalf("idempotent Ensure changed backend: p=%#v err=%v", p2, err)
	}
	// Deleting the L2TP Ethernet interface would delete an unrelated
	// neighbor entry. The removal gate must fail before removing the firewall.
	k.neigh = append(k.neigh, neighbor{Dst: "10.253.115.3", LLAddr: "02:00:00:00:00:01", State: json.RawMessage(`["PERMANENT"]`)})
	_, _, err = exercise(t, b, core.Request{Operation: core.OperationRemove, Prior: &l, Link: l, OwnedResources: p.Resources()})
	if err == nil || !fw.active || k.ifc == nil {
		t.Fatal("unsafe Remove deleted a Link that contained an unrelated neighbor")
	}
	k.neigh = k.neigh[:1]

	p3, _, err := exercise(t, b, core.Request{Operation: core.OperationRemove, Prior: &l, Link: l, OwnedResources: p.Resources()})
	if err != nil || p3.Empty() {
		t.Fatalf("Remove failed: %v", err)
	}
	if fw.active || k.ifc != nil || len(k.tunnels) != 0 || len(k.sessions) != 0 {
		t.Fatal("Remove leaked kernel or firewall resources")
	}
}
func TestForeignAndNoOwnershipCannotBeAdopted(t *testing.T) {
	l := testLink()
	k := newFakeKernel(t, l)
	k.ifc = &iface{IfIndex: 222, IfName: k.id.name, Address: k.id.mac}
	fw := &fakeFirewall{}
	b := testBackend(t, l, k, fw, fakeCollisions{})
	_, _, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: l})
	if err == nil {
		t.Fatal("foreign interface name adopted")
	}
	if k.ifc == nil || k.ifc.IfIndex != 222 || len(k.tunnels) != 0 {
		t.Fatal("foreign resource mutated")
	}
	k.ifc = nil
	b = testBackend(t, l, k, fw, fakeCollisions{conflicts: []linux.ObservedResource{{Owner: "", Claim: domain.ResourceClaim{Kind: domain.ResourceLinkSubnet, Key: l.Addresses.Local.Masked().String()}}}})
	_, _, err = exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: l})
	if err == nil || len(k.tunnels) != 0 {
		t.Fatal("overlapping address/route collision not rejected")
	}
}
func TestFailedCreateRollsBackExactResources(t *testing.T) {
	l := testLink()
	k := newFakeKernel(t, l)
	fw := &fakeFirewall{}
	b := testBackend(t, l, k, fw, fakeCollisions{})
	k.fail = "neighbor add"
	_, undo, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: l})
	if err == nil || undo == nil {
		t.Fatalf("expected partial failure with undo, got %v", err)
	}
	k.fail = ""
	if err = undo(context.Background()); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if k.ifc != nil || len(k.tunnels) != 0 || len(k.sessions) != 0 || fw.active {
		t.Fatal("rollback leaked own resources")
	}
}
func TestPeerIdentityResourceConflict(t *testing.T) {
	a := testLink()
	id, err := identityFor(a)
	if err != nil {
		t.Fatal(err)
	}
	if id.tunnel == id.session || id.peerTunnel == id.peerSession {
		t.Fatal("same resource IDs")
	}
	// Simulate a different Link occupying the 32-bit host-wide tunnel ID:
	k := newFakeKernel(t, a)
	k.tunnels = []tunnel{{TunnelID: id.tunnel, PeerTunnel: id.peerTunnel, Encap: "IP", Local: a.Underlay.Local.String(), Peer: a.Underlay.Peer.String()}}
	b := testBackend(t, a, k, &fakeFirewall{}, fakeCollisions{})
	_, _, err = exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: a})
	if err == nil {
		t.Fatal("existing uncommitted tunnel adopted")
	}
	if !slices.Equal(k.tunnels, []tunnel{{TunnelID: id.tunnel, PeerTunnel: id.peerTunnel, Encap: "IP", Local: a.Underlay.Local.String(), Peer: a.Underlay.Peer.String()}}) {
		t.Fatal("foreign tunnel unexpectedly modified")
	}
}
func TestDifferentLinkIDsStable(t *testing.T) {
	one := testLink()
	two := one
	two.ID = "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	a, e := identityFor(one)
	if e != nil {
		t.Fatal(e)
	}
	b, e := identityFor(two)
	if e != nil {
		t.Fatal(e)
	}
	if a.tunnel == b.tunnel || a.session == b.session || a.mac == b.mac {
		t.Fatal("distinct Link ID identities unexpectedly collide")
	}
	if got := strconv.Itoa(len(one.Addresses.Peer.Addr().String())); got == "" {
		t.Fatal("unexpected empty peer")
	}
}

// Test double for a capture-bounded host inventory read. It must never
// turn a call to RunBounded into an unchecked unbounded success.
func (r *fakeKernel) RunBounded(ctx context.Context, limits linux.CaptureLimits, name string, args ...string) (linux.CommandResult, error) {
	if limits.Stdout <= 0 || limits.Stderr <= 0 {
		return linux.CommandResult{}, linux.ErrOutputLimit
	}
	if err := ctx.Err(); err != nil {
		return linux.CommandResult{}, err
	}
	output, err := r.Run(ctx, name, args...)
	if len(output.Stdout) > limits.Stdout || len(output.Stderr) > limits.Stderr {
		return linux.CommandResult{}, linux.ErrOutputLimit
	}
	return output, err
}

type brokenL2TPRemoveRoute struct{}

func (brokenL2TPRemoveRoute) Resolve(context.Context, netip.Addr) (linux.Route, error) {
	return linux.Route{}, errors.New("unreachable peer")
}

func TestL2TPv3RemoveOwnedTunnelWithoutUnderlayRoute(t *testing.T) {
	link := testLink()
	k := newFakeKernel(t, link)
	fw := &fakeFirewall{}
	b := testBackend(t, link, k, fw, fakeCollisions{})
	created, _, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: link})
	if err != nil {
		t.Fatal(err)
	}
	fw.active = false // firewall already disappeared, committed kernel still owned
	b.routes = brokenL2TPRemoveRoute{}
	removed, _, err := exercise(t, b, core.Request{Operation: core.OperationRemove, Prior: &link, Link: link, OwnedResources: created.Resources()})
	if err != nil || removed.Empty() {
		t.Fatalf("Remove depended on unreachable underlay: plan=%+v err=%v", removed, err)
	}
	if fw.active || k.ifc != nil || len(k.tunnels) != 0 || len(k.sessions) != 0 {
		t.Fatal("L2TPv3 owned resources remained")
	}
}

func TestOptionalCounterAcquisitionRevalidatesRuntime(t *testing.T) {
	for _, scenario := range []string{"unavailable", "zero", "contradiction", "replaced", "required unavailable", "neighbor missing", "canceled", "interrupted", "interrupted revalidation"} {
		t.Run(scenario, func(t *testing.T) {
			l := testLink()
			k := newFakeKernel(t, l)
			b := testBackend(t, l, k, &fakeFirewall{}, fakeCollisions{})
			if _, _, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: l}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			index := k.ifc.IfIndex
			k.counterRead = func() (linux.CommandResult, error) {
				switch scenario {
				case "zero", "contradiction":
					i := index
					if scenario == "contradiction" {
						i++
					}
					return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"stats64":{"rx":{"packets":0},"tx":{"packets":0}}}]`, i, k.ifc.IfName))}, nil
				case "replaced":
					k.ifc.IfIndex++
				case "required unavailable":
					k.fail = "-json l2tp show tunnel"
				case "neighbor missing":
					k.neigh = nil
				case "canceled":
					cancel()
				case "interrupted":
					return linux.CommandResult{}, context.DeadlineExceeded
				case "interrupted revalidation":
					k.fail = "-json l2tp show tunnel"
					k.requiredReadError = context.DeadlineExceeded
				}
				return linux.CommandResult{}, errors.New("injected supplementary statistics failure")
			}
			writes := len(k.adminWrites)
			got, err := b.DiagnosticState(ctx, l)
			switch scenario {
			case "unavailable", "zero":
				if err != nil || got.IfIndex != index {
					t.Fatalf("verified runtime discarded: %+v %v", got, err)
				}
				if scenario == "unavailable" && (got.RXPackets != nil || got.TXPackets != nil) {
					t.Fatal("invented statistics")
				}
				if scenario == "zero" && (got.RXPackets == nil || *got.RXPackets != 0 || got.TXPackets == nil || *got.TXPackets != 0) {
					t.Fatal("measured zero lost")
				}
			default:
				if err == nil || got.IfIndex != 0 {
					t.Fatalf("unverified runtime accepted: %+v %v", got, err)
				}
			}
			if len(k.adminWrites) != writes {
				t.Fatal("diagnostic mutated runtime")
			}
		})
	}
}

type inactiveL2TPKernel struct {
	*fakeKernel
	inactive bool
}

func (k *inactiveL2TPKernel) KernelResourceFamilyInactive(_ context.Context, module string) bool {
	return module == "l2tp_core" && k.inactive
}
func TestL2TPv3RemoveAfterKernelFamilyLoss(t *testing.T) {
	link := testLink()
	k := newFakeKernel(t, link)
	fw := &fakeFirewall{}
	b := testBackend(t, link, k, fw, fakeCollisions{})
	created, _, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: link})
	if err != nil {
		t.Fatal(err)
	}
	k.tunnels = nil
	k.sessions = nil
	k.ifc = nil
	k.addr = nil
	k.neigh = nil
	k.fail = "-json l2tp show tunnel"
	runner := &inactiveL2TPKernel{fakeKernel: k, inactive: true}
	b.runner = runner
	b.routes = brokenL2TPRemoveRoute{}
	ctx := context.Background()
	scoped := core.WithRemovalObservation(ctx, link.ID)
	if _, err = b.Inspect(ctx, link); err == nil {
		t.Fatal("ordinary inspection accepted failed inventory")
	}
	runner.inactive = false
	if _, err = b.Inspect(scoped, link); err == nil {
		t.Fatal("unproven core vacancy accepted")
	}
	runner.inactive = true
	k.otherInterfaces = []iface{{IfIndex: 333, IfName: k.id.name}}
	if _, err = b.Inspect(scoped, link); err == nil {
		t.Fatal("foreign interface accepted")
	}
	k.otherInterfaces = nil
	k.fail = "-json l2tp show session"
	if _, err = b.Inspect(scoped, link); err == nil {
		t.Fatal("failed session dump masked")
	}
	k.fail = "-json l2tp show tunnel"
	remove := core.Request{Operation: core.OperationRemove, Link: link, Prior: &link, OwnedResources: created.Resources()}
	obs, err := b.Inspect(scoped, link)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.Plan(scoped, remove, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Validate(scoped, remove, obs, p); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Apply(scoped, remove, obs, p); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Verify(scoped, remove); err != nil {
		t.Fatal(err)
	}
	if fw.active {
		t.Fatal("owned firewall remained")
	}
	if _, err = b.ObserveLocalRecovery(scoped, link); err != nil {
		t.Fatal(err)
	}
}
func TestL2TPv3NullInventoryRejected(t *testing.T) {
	if _, err := parseJSON[tunnel]([]byte("null"), "tunnel"); err == nil {
		t.Fatal("null inventory accepted")
	}
}

type partialL2TPInventory struct {
	*fakeKernel
	command string
}

func (r partialL2TPInventory) Run(ctx context.Context, bin string, args ...string) (linux.CommandResult, error) {
	result, err := r.fakeKernel.Run(ctx, bin, args...)
	if strings.Join(args, " ") == r.command && err == nil {
		result.Stderr = []byte("Dump was interrupted; PRIVATE_DIAGNOSTIC")
	}
	return result, err
}
func TestL2TPRemovalRejectsPartialInventory(t *testing.T) {
	for _, cmd := range []string{"-json l2tp show tunnel", "-json l2tp show session", "-json link show"} {
		t.Run(cmd, func(t *testing.T) {
			l := testLink()
			k := newFakeKernel(t, l)
			b := testBackend(t, l, k, &fakeFirewall{}, fakeCollisions{})
			b.runner = partialL2TPInventory{fakeKernel: k, command: cmd}
			_, err := b.Inspect(core.WithRemovalObservation(context.Background(), l.ID), l)
			if err == nil {
				t.Fatal("partial L2TP inventory accepted as complete")
			}
			if strings.Contains(err.Error(), "PRIVATE_DIAGNOSTIC") {
				t.Fatal("raw inventory diagnostic leaked")
			}
		})
	}
}
