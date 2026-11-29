package app

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	masqueb "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type managedMASQUEFakeHost struct {
	value     masqueb.HostObservation
	starts    int
	stops     int
	failStart bool
	failStop  bool
}

func (h *managedMASQUEFakeHost) Inspect(context.Context, domain.Link) (masqueb.HostObservation, error) {
	return h.value, nil
}
func (h *managedMASQUEFakeHost) Preflight(context.Context, domain.Link, bool) error { return nil }
func (h *managedMASQUEFakeHost) Start(_ context.Context, link domain.Link) (core.Rollback, error) {
	h.starts++
	before := h.value
	h.value = masqueb.HostObservation{
		UnitExists: true, UnitOwned: true, UnitActive: true,
		InterfaceExists: true, InterfaceOwned: true, InterfaceIndex: 11,
		LocalAddress: link.Addresses.Local, PeerRoute: true, RuntimeReady: true,
	}
	undo := func(context.Context) error { h.value = before; return nil }
	if h.failStart {
		return undo, errors.New("simulated failure after exact unit was started")
	}
	return undo, nil
}
func (h *managedMASQUEFakeHost) Stop(context.Context, domain.Link) (core.Rollback, error) {
	h.stops++
	before := h.value
	h.value = masqueb.HostObservation{}
	undo := func(context.Context) error { h.value = before; return nil }
	if h.failStop {
		return nil, core.ErrIndeterminateHostEffect
	}
	return undo, nil
}

type managedMASQUERetirer struct{ calls int }

func (r *managedMASQUERetirer) RetireMatching(context.Context, domain.Link) error {
	r.calls++
	return nil
}

func testMASQUEDesired() domain.Link {
	return domain.Link{
		ID:      "lnk_f0123456789abcde01f0123456789abc",
		Backend: domain.BackendMASQUE, Encapsulation: domain.EncapTLS,
		Underlay: domain.Underlay{
			Local: netip.MustParseAddr("2a10:ed40::1"), Peer: netip.MustParseAddr("2a01:4f8::2"),
		},
		Addresses: domain.LinkAddresses{
			Local: netip.MustParsePrefix("10.252.97.2/32"),
			Peer:  netip.MustParsePrefix("10.252.97.1/32"),
		},
		MASQUE: domain.MASQUEOptions{
			Role: "dial", TCPPort: 38443, TLSServerName: "masque.test",
			MaterialSHA256: strings.Repeat("d", 64),
		},
	}
}

func testMASQUEEngine(t *testing.T, root string, h masqueb.Host, r *managedMASQUERetirer) (*Engine, *state.FileStore) {
	t.Helper()
	b, err := masqueb.New(h)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := core.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	engine, err := New(reg, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	engine.SetMASQUERetirementStore(r)
	return engine, store
}

func TestMASQUEEngineEndToEndStateAndExactRetirement(t *testing.T) {
	ctx := context.Background()
	host := &managedMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
	link := testMASQUEDesired()
	if link.Validate() != nil {
		t.Fatal("invalid test Link")
	}
	count := 0
	res, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { count++; return nil }, nil)
	if err != nil || !res.Changed || host.starts != 1 || count != 1 {
		t.Fatalf("MASQUE original Ensure failed: %v %+v", err, res)
	}
	doc, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	saved, exists := doc.Find(link.ID)
	if !exists || len(doc.MASQUEOperations) != 0 || len(saved.MASQUELastEffectNonce) != 64 {
		t.Fatalf("MASQUE journal did not commit atomically: %+v", doc)
	}
	// Repeated Ensure must not spawn another service or advance the original
	// generation. It must not re-issue credentials.
	res, err = engine.Ensure(ctx, link)
	if err != nil || res.Changed || host.starts != 1 {
		t.Fatalf("MASQUE duplicate Ensure not idempotent: %v %+v", err, res)
	}
	if _, err = engine.Remove(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
	doc, err = store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receipt, exists := doc.FindMASQUERemovalReceipt(link.ID)
	if !exists || !receipt.Retired || receipt.Purpose != "removed" || len(doc.Links) != 0 || len(doc.MASQUEOperations) != 0 ||
		host.stops != 1 || retirer.calls != 1 {
		t.Fatalf("MASQUE committed Remove/retirement not atomic: %+v %+v", doc, host)
	}
	if _, err := engine.Ensure(ctx, link); err == nil {
		t.Fatal("reused an already-retired MASQUE original identity")
	}
}

func TestMASQUEEngineCrashJournalRecoveryNeverAdoptsHost(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	host := &managedMASQUEFakeHost{failStart: true}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, root, host, retirer)
	link := testMASQUEDesired()
	_, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil)
	if err == nil {
		t.Fatal("simulated host creation failure reported success")
	}
	snap, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, pending := snap.FindMASQUEOperation(link.ID); !pending || len(snap.Links) != 0 {
		t.Fatalf("pre-effect journal missing after failed mutation: %+v", snap)
	}
	restarted, _ := testMASQUEEngine(t, root, host, retirer)
	host.value = masqueb.HostObservation{UnitExists: true, UnitOwned: false}
	if _, err := restarted.ReconcileMASQUE(ctx, link.ID); err == nil {
		t.Fatal("reconciliation adopted a foreign service")
	}
	host.value = masqueb.HostObservation{}
	rec, err := restarted.ReconcileMASQUE(ctx, link.ID)
	if err != nil || rec.Recovery != "abandoned_uncommitted" || !rec.OriginalRetired {
		t.Fatalf("MASQUE absent original reconcile failed: %v %+v", err, rec)
	}
	doc, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receipt, exists := doc.FindMASQUERemovalReceipt(link.ID)
	if !exists || !receipt.Retired || receipt.Purpose != "abandoned" || len(doc.MASQUEOperations) != 0 {
		t.Fatalf("MASQUE failed original not durably tombstoned: %+v", doc)
	}
	if _, err := restarted.Ensure(ctx, link); err == nil {
		t.Fatal("reused abandoned original identity")
	}
}

func TestMASQUEEngineRecoveryOfInterruptedRemove(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	host := &managedMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, root, host, retirer)
	link := testMASQUEDesired()
	if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	host.failStop = true
	if _, err := engine.Remove(ctx, link.ID); err == nil {
		t.Fatal("uncertain stop was reported successful")
	}
	doc, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.MASQUEOperations) != 1 || len(doc.Links) != 1 {
		t.Fatal("interrupted Remove lost committed Link or pre-effect journal")
	}
	restarted, _ := testMASQUEEngine(t, root, host, retirer)
	recovered, err := restarted.ReconcileMASQUE(ctx, link.ID)
	if err != nil || !recovered.CommittedRemoved || !recovered.OriginalRetired {
		t.Fatalf("interrupted Remove exact recovery failed: %+v %v", recovered, err)
	}
	doc, err = store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Links) != 0 || len(doc.MASQUEOperations) != 0 {
		t.Fatal("failed durable MASQUE Remove recovery")
	}
}

func TestMASQUEPublicTLSModeRequiresNewLinkIdentity(t *testing.T) {
	ctx := context.Background()
	host := &managedMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
	link := testMASQUEDesired()
	link.MASQUE.PublicTLS = true
	res, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil)
	if err != nil || !res.Changed {
		t.Fatalf("public TLS initial commit: %+v %v", res, err)
	}
	record, ok := func() (state.LinkRecord, bool) {
		snapshot, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot.Find(link.ID)
	}()
	if !ok || !record.Desired.MASQUE.PublicTLS {
		t.Fatal("public TLS mode was not committed in canonical Link State")
	}
	res, err = engine.Ensure(ctx, link)
	if err != nil || res.Changed {
		t.Fatalf("idempotent same-mode Ensure: %+v %v", res, err)
	}
	oldApply := host.starts
	changed := link
	changed.MASQUE.PublicTLS = false
	if _, err := engine.Ensure(ctx, changed); err == nil || host.starts != oldApply {
		t.Fatal("in-place MASQUE security mode transition reached host Apply")
	}
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	saved, ok := snapshot.Find(link.ID)
	if !ok || saved.Desired != link {
		t.Fatal("conflicting authentication change modified committed Link")
	}
	res, err = engine.Remove(ctx, link.ID)
	if err != nil || !res.Removed {
		t.Fatalf("public TLS owned remove: %+v %v", res, err)
	}
}

// Each simulated host effect is keyed by the exact Link identity, like the
// real per-Link systemd unit/TUN. These tests exercise the actual Engine and
// file State; they do not claim installed-host or reboot acceptance.
type independentMASQUEFakeHost map[domain.LinkID]*managedMASQUEFakeHost

func (h independentMASQUEFakeHost) forLink(link domain.Link) *managedMASQUEFakeHost {
	if h[link.ID] == nil {
		h[link.ID] = &managedMASQUEFakeHost{}
	}
	return h[link.ID]
}
func (h independentMASQUEFakeHost) Inspect(ctx context.Context, link domain.Link) (masqueb.HostObservation, error) {
	return h.forLink(link).Inspect(ctx, link)
}
func (h independentMASQUEFakeHost) Preflight(ctx context.Context, link domain.Link, existing bool) error {
	return h.forLink(link).Preflight(ctx, link, existing)
}
func (h independentMASQUEFakeHost) Start(ctx context.Context, link domain.Link) (core.Rollback, error) {
	return h.forLink(link).Start(ctx, link)
}
func (h independentMASQUEFakeHost) Stop(ctx context.Context, link domain.Link) (core.Rollback, error) {
	return h.forLink(link).Stop(ctx, link)
}

func TestMASQUEH3AndH2IndependentRestoreAndPortOwnership(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	host := independentMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, root, host, retirer)
	makeLink := func(id, local, peer string, h3 bool, port uint16) domain.Link {
		l := testMASQUEDesired()
		l.ID = domain.LinkID("lnk_" + strings.Repeat(id, 32))
		l.Addresses.Local = netip.MustParsePrefix(local)
		l.Addresses.Peer = netip.MustParsePrefix(peer)
		l.MASQUE.Role = "listen"
		l.MASQUE.TCPPort = port
		if h3 {
			l.MASQUE.Transport = domain.MASQUETransportH3
			l.MASQUE.TCPPort, l.MASQUE.UDPPort = 0, port
		}
		return l
	}
	h2 := makeLink("a", "10.252.101.1/32", "10.252.101.2/32", false, 38443)
	h3 := makeLink("b", "10.252.102.1/32", "10.252.102.2/32", true, 38443)
	h3.MASQUE.ServerTrust = domain.MASQUEServerTrustSystem
	h3.MASQUE.PublicTLS = true
	sibling := makeLink("c", "10.252.103.1/32", "10.252.103.2/32", true, 38444)
	links := []domain.Link{h2, h3, sibling}
	for _, l := range links {
		if res, err := engine.EnsureWithMASQUEProvision(ctx, l, func() error { return nil }, nil); err != nil || !res.Changed {
			t.Fatalf("initial independent Link %s: %+v %v", l.ID, res, err)
		}
	}
	conflict := makeLink("e", "10.252.104.1/32", "10.252.104.2/32", true, 38443)
	if _, err := engine.EnsureWithMASQUEProvision(ctx, conflict, func() error { return nil }, nil); err == nil || host.forLink(conflict).starts != 0 {
		t.Fatal("duplicate H3 UDP listener reached host start")
	}
	changed := h3
	changed.MASQUE.ServerTrust = ""
	if _, err := engine.Ensure(ctx, changed); err == nil || host.forLink(h3).starts != 1 {
		t.Fatal("in-place trust change reached host start")
	}
	changed = h3
	changed.MASQUE.Transport = domain.MASQUETransportH2
	changed.MASQUE.TCPPort, changed.MASQUE.UDPPort = 38445, 0
	if _, err := engine.Ensure(ctx, changed); err == nil || host.forLink(h3).starts != 1 {
		t.Fatal("in-place transport change reached host start")
	}
	// Simulate the loss of ephemeral runtime on all Links, with committed
	// State intact. Restore must replay each exact original identity.
	for _, l := range links {
		host.forLink(l).value = masqueb.HostObservation{}
	}
	restarted, _ := testMASQUEEngine(t, root, host, retirer)
	if results, err := restarted.RestoreAll(ctx); err != nil || len(results) != len(links) {
		t.Fatalf("independent original restore: %+v %v", results, err)
	}
	snapshot, err := store.Load(ctx)
	if err != nil || len(snapshot.Links) != len(links) || len(snapshot.MASQUEOperations) != 0 {
		t.Fatalf("unexpected restored State: %+v %v", snapshot, err)
	}
	for _, l := range links {
		record, ok := snapshot.Find(l.ID)
		if !ok || record.Desired != l || host.forLink(l).starts != 2 || !host.forLink(l).value.RuntimeReady {
			t.Fatalf("restore did not preserve %s", l.ID)
		}
	}
	if _, err := restarted.Remove(ctx, h3.ID); err != nil {
		t.Fatal(err)
	}
	snapshot, err = store.Load(ctx)
	if err != nil || len(snapshot.Links) != 2 || len(snapshot.MASQUEOperations) != 0 || retirer.calls != 1 {
		t.Fatalf("selected removal affected other State: %+v %v", snapshot, err)
	}
	receipt, ok := snapshot.FindMASQUERemovalReceipt(h3.ID)
	if !ok || !receipt.Retired || host.forLink(h3).value.RuntimeReady {
		t.Fatal("selected H3 original was not retired")
	}
	for _, l := range []domain.Link{h2, sibling} {
		if saved, ok := snapshot.Find(l.ID); !ok || saved.Desired != l || host.forLink(l).stops != 0 || !host.forLink(l).value.RuntimeReady {
			t.Fatalf("sibling Link %s disturbed", l.ID)
		}
	}
}
