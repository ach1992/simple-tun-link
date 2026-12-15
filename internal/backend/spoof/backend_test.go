package spoof

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

type fixtureHost struct {
	current                   HostObservation
	starts, stops, preflights int
}

func (h *fixtureHost) Inspect(context.Context, domain.Link) (HostObservation, error) {
	return h.current, nil
}
func (h *fixtureHost) VerifyLocalAttachment(_ context.Context, link domain.Link, before HostObservation) (core.LocalActivation, error) {
	if before != h.current {
		return core.LocalActivation{State: "unknown"}, nil
	}
	return (observation{link: link, host: h.current}).LocalActivation(), nil
}
func (h *fixtureHost) Preflight(context.Context, domain.Link, bool) error { h.preflights++; return nil }
func (h *fixtureHost) StartObserved(_ context.Context, _ domain.Link, before HostObservation) (HostObservation, core.Rollback, error) {
	if h.current != before {
		return h.current, nil, errors.New("changed host")
	}
	h.starts++
	h.current = HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true, InterfaceExists: true, InterfaceOwned: true, AddressReady: true, PeerRoute: true, RuntimeReady: true, InterfaceIndex: 20 + h.starts, HelperPID: 100 + h.starts, HelperInvocationID: strconv.Itoa(h.starts)}
	return h.current, func(context.Context) error { h.current = before; return nil }, nil
}
func (h *fixtureHost) StopObserved(_ context.Context, _ domain.Link, before HostObservation) (core.Rollback, error) {
	if h.current != before {
		return nil, errors.New("changed host")
	}
	h.stops++
	h.current = HostObservation{}
	return func(context.Context) error { h.current = before; return nil }, nil
}
func spoofFixture(t *testing.T, outer string) domain.Link {
	t.Helper()
	id, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	key[0] = 1
	link := domain.Link{
		ID: id, Backend: domain.BackendSpoof, Encapsulation: domain.EncapUDP,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("10.244.62.207"), Peer: netip.MustParseAddr("10.244.62.198")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.245.62.1/32"), Peer: netip.MustParsePrefix("10.245.62.2/32")},
		Spoof: domain.SpoofOptions{Role: "creator", SourceFile: "/root/stl/spoof/sources.txt", ListenPort: 42001, PeerPort: 42002,
			BindIPv4: netip.MustParseAddr("10.244.62.207"), LocalPublicKey: base64.RawURLEncoding.EncodeToString(key),
			MaterialSHA256: strings.Repeat("a", 64), OuterProtocol: outer},
	}
	if outer == "icmp" {
		link.Encapsulation = domain.EncapNative
	}
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	return link
}
func TestSpoofBackendOfflineEnsureAndExactOwnerRemove(t *testing.T) {
	for _, outer := range []string{"", "icmp"} {
		t.Run(outer, func(t *testing.T) {
			ctx := context.Background()
			link := spoofFixture(t, outer)
			host := &fixtureHost{}
			b, err := New(host)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := b.Inspect(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			req := core.Request{Operation: core.OperationEnsure, Link: link}
			planned, err := b.Plan(ctx, req, observed)
			if err != nil {
				t.Fatal(err)
			}
			if planned.Empty() {
				t.Fatal("offline Link should still start original local helper")
			}
			claims := planned.Resources()
			if len(claims) != 7 {
				t.Fatalf("unexpected claim count %+v", claims)
			}
			if !slices.IsSortedFunc(claims, func(a, c domain.ResourceClaim) int { return strings.Compare(a.Canonical(), c.Canonical()) }) {
				t.Fatal("expected canonical resource ordering for Engine resource collision checks")
			}
			if err = b.Validate(ctx, req, observed, planned); err != nil {
				t.Fatalf("offline preflight forbidden unexpectedly: %v", err)
			}
			if _, err = b.Apply(ctx, req, observed, planned); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Verify(ctx, req); err != nil {
				t.Fatalf("local helper verification unexpectedly demanded peer: %v", err)
			}
			if host.starts != 1 || host.preflights != 1 {
				t.Fatalf("host did not start once %+v", host)
			}
			observed, err = b.Inspect(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			planned, err = b.Plan(ctx, req, observed)
			if err != nil {
				t.Fatal(err)
			}
			if !planned.Empty() {
				t.Fatal("idempotent Ensure planned a duplicate start")
			}
			prior := link
			remove := core.Request{Operation: core.OperationRemove, Link: link, Prior: &prior, OwnedResources: claims}
			planned, err = b.Plan(ctx, remove, observed)
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Validate(ctx, remove, observed, planned); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Apply(ctx, remove, observed, planned); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Verify(ctx, remove); err != nil {
				t.Fatal(err)
			}
			if host.stops != 1 {
				t.Fatal("original local helper not stopped exactly once")
			}
		})
	}
}
func TestSpoofBackendRejectsForeignResourceAndUncommittedRemove(t *testing.T) {
	ctx := context.Background()
	link := spoofFixture(t, "icmp")
	for _, observed := range []HostObservation{
		{UnitExists: true, UnitOwned: false},
		{InterfaceExists: true, InterfaceOwned: false},
		{InterfaceExists: true, InterfaceOwned: true, UnitExists: true, UnitOwned: true, UnitActive: false},
	} {
		host := &fixtureHost{current: observed}
		b, _ := New(host)
		got, _ := b.Inspect(ctx, link)
		req := core.Request{Operation: core.OperationEnsure, Link: link}
		p, err := b.Plan(ctx, req, got)
		if err != nil {
			t.Fatal(err)
		}
		if b.Validate(ctx, req, got, p) == nil {
			t.Fatalf("foreign/orphan host resource was silently adopted: %+v", observed)
		}
		if host.preflights != 0 {
			t.Fatal("foreign resource reached preflight")
		}
	}
	h := &fixtureHost{}
	b, _ := New(h)
	obs, _ := b.Inspect(ctx, link)
	req := core.Request{Operation: core.OperationRemove, Link: link}
	p, _ := b.Plan(ctx, req, obs)
	if b.Validate(ctx, req, obs, p) == nil {
		t.Fatal("uncommitted Spoof retirement accepted")
	}
}
func TestSpoofOuterProtocolClaimsDoNotShareWrongPortNamespace(t *testing.T) {
	udp := spoofFixture(t, "")
	icmp := udp
	icmp.Encapsulation = domain.EncapNative
	icmp.Spoof.OuterProtocol = "icmp"
	a, err := expectedClaims(udp)
	if err != nil {
		t.Fatal(err)
	}
	b, err := expectedClaims(icmp)
	if err != nil {
		t.Fatal(err)
	}
	var udpPort, icmpID bool
	for _, c := range a {
		if c.Kind == domain.ResourceUDPListenPort {
			udpPort = true
		}
	}
	for _, c := range b {
		if c.Kind == domain.ResourceBackendID && strings.HasPrefix(c.Key, "spoof/icmp-receive-id/") {
			icmpID = true
		}
		if c.Kind == domain.ResourceUDPListenPort {
			t.Fatal("ICMP profile erroneously claims ordinary UDP receive port")
		}
	}
	if !udpPort || !icmpID {
		t.Fatal("missing independent profile resource claims")
	}
}

// A reverse proxy/NAT router advertises one port but the original Link
// actually binds another. Engine claims/locks must track real listeners,
// including local alternate binds, not external paired destinations.
func TestSpoofClaimUsesLocalPostDNATPortNotAdvertisedPort(t *testing.T) {
	link := spoofFixture(t, "auto")
	link.Spoof.BindIPv4 = netip.MustParseAddr("10.10.22.3")
	link.Spoof.BindPort = 49117
	link.Spoof.BindAlternates = "10.10.22.3:49118"
	link.Spoof.LocalAlternates = "203.0.113.23:48118"
	link.Underlay.Local = netip.MustParseAddr("203.0.113.22")
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	claims, err := expectedClaims(link)
	if err != nil {
		t.Fatal(err)
	}
	has := func(kind, key string) bool {
		return slices.Contains(claims, domain.ResourceClaim{Kind: kind, Key: key})
	}
	for _, real := range []string{"49117", "49118"} {
		if !has(domain.ResourceUDPListenPort, real) ||
			!has(domain.ResourceBackendID, "spoof/icmp-receive-id/"+real) ||
			!has(domain.ResourceBackendID, "spoof/raw-receive-id/"+real) {
			t.Fatalf("real NAT receiver port %s omitted from collision/ownership claims: %+v", real, claims)
		}
	}
	for _, external := range []string{"42001", "48118"} {
		if has(domain.ResourceUDPListenPort, external) ||
			has(domain.ResourceBackendID, "spoof/icmp-receive-id/"+external) ||
			has(domain.ResourceBackendID, "spoof/raw-receive-id/"+external) {
			t.Fatalf("advertised-but-unbound port %s falsely reserved: %+v", external, claims)
		}
	}
}

func TestSpoofObserveLocalActivationReadOnly(t *testing.T) {
	link := spoofFixture(t, "")
	host := &fixtureHost{current: HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true, InterfaceExists: true, InterfaceOwned: true, AddressReady: true, PeerRoute: true, RuntimeReady: true, InterfaceIndex: 21}}
	b, err := New(host)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := expectedClaims(link)
	if err != nil {
		t.Fatal(err)
	}
	a, err := b.ObserveLocalActivation(t.Context(), link, claims)
	if err != nil || a.State != "up" || a.IfIndex != 21 {
		t.Fatalf("valid observation: %+v %v", a, err)
	}
	if _, err = b.ObserveLocalActivation(t.Context(), link, nil); err == nil {
		t.Fatal("accepted unowned claim")
	}
	host.current.InterfaceIndex = 0
	a, err = b.ObserveLocalActivation(t.Context(), link, claims)
	if err != nil || a.State != "unknown" {
		t.Fatalf("missing index fabricated: %+v %v", a, err)
	}
	if host.starts != 0 || host.stops != 0 || host.preflights != 0 {
		t.Fatal("observer performed effects")
	}
}

// Exercise the real adapter plans, generation-bound callbacks and verification.
// No peer, packet discovery or actual host effects are needed for this test.
func TestSpoofLocalLifecyclePlansAndRollback(t *testing.T) {
	ctx := t.Context()
	l := spoofFixture(t, "")
	h := &fixtureHost{}
	b, err := New(h)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := expectedClaims(l)
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Operation: core.OperationEnsure, Link: l}
	run := func(r core.Request, changed bool) (core.Rollback, core.LocalActivation) {
		t.Helper()
		o, err := b.Inspect(ctx, l)
		if err != nil {
			t.Fatal(err)
		}
		p, err := b.Plan(ctx, r, o)
		if err != nil || p.Empty() == changed {
			t.Fatalf("plan %v, %v", p, err)
		}
		if err := b.Validate(ctx, r, o, p); err != nil {
			t.Fatal(err)
		}
		var undo core.Rollback
		if changed {
			undo, err = b.Apply(ctx, r, o, p)
			if err != nil || undo == nil {
				t.Fatalf("apply %v", err)
			}
		}
		v, err := b.Verify(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.(*plan).VerifyAppliedObservation(v); err != nil {
			t.Fatal(err)
		}
		return undo, v.(observation).LocalActivation()
	}
	_, first := run(req, true)
	req.Prior, req.OwnedResources = &l, claims
	req.Operation = core.OperationPause
	undo, a := run(req, true)
	if a.State != "absent" || h.stops != 1 {
		t.Fatal("pause did not collect runtime")
	}
	if err := undo(ctx); err != nil || h.current.InterfaceIndex != first.IfIndex {
		t.Fatal("pause compensation lost original")
	}
	_, _ = run(req, true)
	_, _ = run(req, false)
	req.Operation, req.ResumePaused = core.OperationEnsure, true
	_, resumed := run(req, true)
	if resumed.IfIndex == first.IfIndex {
		t.Fatal("resume did not establish new runtime")
	}
	_, _ = run(req, false)
	req.ResumePaused, req.RestartLocal = false, true
	previous := h.current
	undo, restarted := run(req, true)
	if restarted.IfIndex == resumed.IfIndex {
		t.Fatal("explicit restart did not recreate runtime")
	}
	if err := undo(ctx); err != nil || h.current != previous {
		t.Fatal("restart compensation lost prior runtime")
	}
	// A stale plan must not stop a replacement, even with matching name/claims.
	o, _ := b.Inspect(ctx, l)
	p, _ := b.Plan(ctx, req, o)
	h.current.HelperInvocationID = "replacement"
	newObs, _ := b.Inspect(ctx, l)
	before := h.stops
	if b.Validate(ctx, req, newObs, p) == nil || h.stops != before {
		t.Fatal("stale restart generation accepted")
	}
	req.OwnedResources = nil
	p, _ = b.Plan(ctx, req, newObs)
	if b.Validate(ctx, req, newObs, p) == nil {
		t.Fatal("restart accepted missing claims")
	}
}

func TestSpoofVacantRemoveNeedsNoStartPrerequisites(t *testing.T) {
	for _, outer := range []string{"", "icmp"} {
		t.Run(outer, func(t *testing.T) {
			ctx := context.Background()
			link := spoofFixture(t, outer)
			host := &fixtureHost{}
			b, err := New(host)
			if err != nil {
				t.Fatal(err)
			}
			claims, err := expectedClaims(link)
			if err != nil {
				t.Fatal(err)
			}
			req := core.Request{Operation: core.OperationRemove, Link: link, Prior: &link, OwnedResources: claims}
			obs, err := b.Inspect(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			p, err := b.Plan(ctx, req, obs)
			if err != nil {
				t.Fatal(err)
			}
			if !p.Empty() {
				t.Fatal("vacant host requires mutation")
			}
			if err = b.Validate(ctx, req, obs, p); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Verify(ctx, req); err != nil {
				t.Fatal(err)
			}
			if host.preflights != 0 || host.stops != 0 || host.starts != 0 {
				t.Fatal("vacant removal requested helper prerequisites")
			}
		})
	}
}
