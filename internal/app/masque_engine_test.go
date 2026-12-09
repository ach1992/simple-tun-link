package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	masqueb "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type managedMASQUEFakeHost struct {
	value                    masqueb.HostObservation
	starts                   int
	stops                    int
	failStart                bool
	failStop                 bool
	replacementAddressError  error
	replacementUnderlayError error
	replacementMaterialError error
	configuredQueue          domain.TXQueuePolicy
	configuredMTU            int
}

func (h *managedMASQUEFakeHost) Inspect(_ context.Context, link domain.Link) (masqueb.HostObservation, error) {
	o := h.value
	if o.UnitExists && (h.configuredQueue != link.TXQueue || h.configuredMTU != link.MASQUERuntimeMTU()) {
		o.UnitOwned, o.RuntimeReady = false, false
	}
	return o, nil
}
func (h *managedMASQUEFakeHost) CheckReplacementAddresses(context.Context, core.AddressRelease, bool) error {
	return h.replacementAddressError
}
func (h *managedMASQUEFakeHost) Preflight(_ context.Context, _ domain.Link, nonStarting bool) error {
	if h.replacementMaterialError != nil {
		return h.replacementMaterialError
	}
	if !nonStarting {
		return h.replacementUnderlayError
	}
	return nil
}
func (h *managedMASQUEFakeHost) Start(_ context.Context, link domain.Link, _ masqueb.HostObservation) (masqueb.HostObservation, core.Rollback, error) {
	h.starts++
	before := h.value
	priorQueue, priorMTU := h.configuredQueue, h.configuredMTU
	h.configuredQueue, h.configuredMTU = link.TXQueue, link.MASQUERuntimeMTU()
	h.value = masqueb.HostObservation{
		UnitExists: true, UnitOwned: true, UnitActive: true,
		InterfaceExists: true, InterfaceOwned: true, InterfaceIndex: 11,
		LocalAddress: link.Addresses.Local, PeerRoute: true, RuntimeReady: true,
		TXQueueKnown: link.TXQueue.Managed, TXQueuePackets: link.TXQueue.Packets, MTUBytes: link.MASQUERuntimeMTU(),
	}
	undo := func(context.Context) error {
		h.value = before
		h.configuredQueue, h.configuredMTU = priorQueue, priorMTU
		return nil
	}
	if h.failStart {
		return h.value, undo, errors.New("simulated failure after exact unit was started")
	}
	return h.value, undo, nil
}
func (h *managedMASQUEFakeHost) Stop(_ context.Context, link domain.Link, _ masqueb.HostObservation) (core.Rollback, error) {
	if h.value.UnitExists && (h.configuredQueue != link.TXQueue || h.configuredMTU != link.MASQUERuntimeMTU()) {
		return nil, errors.New("wrong configured original queue policy")
	}
	h.stops++
	before, priorQueue, priorMTU := h.value, h.configuredQueue, h.configuredMTU
	h.value = masqueb.HostObservation{}
	undo := func(context.Context) error {
		h.value = before
		h.configuredQueue, h.configuredMTU = priorQueue, priorMTU
		return nil
	}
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
func (h independentMASQUEFakeHost) Start(ctx context.Context, link domain.Link, before masqueb.HostObservation) (masqueb.HostObservation, core.Rollback, error) {
	return h.forLink(link).Start(ctx, link, before)
}
func (h independentMASQUEFakeHost) Stop(ctx context.Context, link domain.Link, before masqueb.HostObservation) (core.Rollback, error) {
	return h.forLink(link).Stop(ctx, link, before)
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

// Interrupt exactly the State publication after the durable reservation;
// never mistake failure to prepare the journal for a failed host commit.
type masqueCommitFaultStore struct {
	state.Store
	publish bool
	failed  bool
}

func (s *masqueCommitFaultStore) Update(ctx context.Context, fn func(*state.Snapshot) error) error {
	before, err := s.Store.Load(ctx)
	if err != nil {
		return err
	}
	if s.failed || len(before.MASQUEOperations) == 0 {
		return s.Store.Update(ctx, fn)
	}
	s.failed = true
	if s.publish {
		if err := s.Store.Update(ctx, fn); err != nil {
			return err
		}
		// An ordinary I/O error without a typed PublicationError still
		// requires exact readback of the new effect nonce.
		return errors.New("injected error after State publication")
	}
	return errors.New("injected error before State publication")
}

func TestMASQUEReapplyCommitFailureDistinguishesEffectGeneration(t *testing.T) {
	for _, publish := range []bool{false, true} {
		name := "before-publication"
		if publish {
			name = "after-publication"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			host := &managedMASQUEFakeHost{}
			retirer := &managedMASQUERetirer{}
			engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
			link := testMASQUEDesired()
			if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
				t.Fatal(err)
			}
			before, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			prior, _ := before.Find(link.ID)
			host.value = masqueb.HostObservation{} // verified absent after local host loss
			fault := &masqueCommitFaultStore{Store: store, publish: publish}
			engine.store = fault
			_, err = engine.Repair(ctx, link.ID, nil)
			ev := stlerr.EvidenceOf(err)
			if err == nil || !fault.failed || ev == nil || ev.Stage != "state_commit" {
				t.Fatalf("expected State commit failure: %v, evidence=%+v", err, ev)
			}
			current, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			record, exists := current.Find(link.ID)
			if !exists || record.Desired != prior.Desired || !slices.Equal(record.OwnedResources, prior.OwnedResources) {
				t.Fatalf("committed original changed: %+v", record)
			}
			pending, reserved := current.FindMASQUEOperation(link.ID)
			if publish {
				if reserved || record.MASQUELastEffectNonce == prior.MASQUELastEffectNonce || !host.value.RuntimeReady ||
					ev.DesiredState != "visible_unconfirmed" || ev.Rollback != "not_attempted" {
					t.Fatalf("published repair was compensated or misclassified: %+v, %+v", current, ev)
				}
			} else {
				if !reserved || pending.PriorEffectNonce != prior.MASQUELastEffectNonce ||
					record.MASQUELastEffectNonce != prior.MASQUELastEffectNonce || host.value.UnitExists || host.value.InterfaceExists ||
					ev.DesiredState != "prior_verified" || ev.Rollback != "completed_unverified" {
					t.Fatalf("definitive failure did not preserve prior intent and compensate host: %+v, %+v", current, ev)
				}
				engine.store = store
				rec, err := engine.ReconcileMASQUE(ctx, link.ID)
				if err != nil || rec.Recovery != "committed_original_retained" || rec.OriginalRetired {
					t.Fatalf("exact absence recovery failed: %+v %v", rec, err)
				}
			}
			if retirer.calls != 0 {
				t.Fatal("repair failure retired original credentials")
			}
		})
	}
}

func TestMASQUERepeatedExactAbsenceRecoveryRetainsLatestReceiptAndSibling(t *testing.T) {
	ctx := context.Background()
	host := independentMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
	link := testMASQUEDesired()
	sibling := link
	sibling.ID = "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sibling.Addresses.Local = netip.MustParsePrefix("10.252.98.2/32")
	sibling.Addresses.Peer = netip.MustParsePrefix("10.252.98.1/32")
	for _, l := range []domain.Link{link, sibling} {
		if _, err := engine.EnsureWithMASQUEProvision(ctx, l, func() error { return nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	previousReceipt := ""
	for i := 0; i < 3; i++ {
		before, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		prior, _ := before.Find(link.ID)
		siblingBefore, _ := before.Find(sibling.ID)
		h := host.forLink(link)
		h.value = masqueb.HostObservation{}
		h.failStart = true
		if _, err := engine.Repair(ctx, link.ID, nil); err == nil {
			t.Fatal("injected repair failure was successful")
		}
		pendingState, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		op, found := pendingState.FindMASQUEOperation(link.ID)
		if !found || op.PriorEffectNonce != prior.MASQUELastEffectNonce || op.Nonce == previousReceipt {
			t.Fatalf("new pending effect not bound to original: %+v", op)
		}
		// Neither a same-name foreign service nor an incomplete observation
		// is absence; an old recovery receipt cannot clear this new journal.
		h.value = masqueb.HostObservation{UnitExists: true}
		if _, err := engine.ReconcileMASQUE(ctx, link.ID); err == nil {
			t.Fatal("recovered through foreign service")
		}
		h.value = masqueb.HostObservation{}
		recovered, err := engine.ReconcileMASQUE(ctx, link.ID)
		if err != nil || recovered.Recovery != "committed_original_retained" || recovered.OriginalRetired {
			t.Fatalf("cycle %d recovery failed: %+v %v", i, recovered, err)
		}
		after, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rec, found := after.FindMASQUERecoveryReceipt(link.ID)
		record, present := after.Find(link.ID)
		siblingAfter, siblingPresent := after.Find(sibling.ID)
		if !found || rec.OriginalNonce != op.Nonce || len(after.MASQUERecoveryReceipts) != 1 ||
			len(after.MASQUEOperations) != 0 || !present || !reflect.DeepEqual(record, prior) ||
			!siblingPresent || !reflect.DeepEqual(siblingAfter, siblingBefore) ||
			!host.forLink(sibling).value.RuntimeReady || retirer.calls != 0 {
			t.Fatalf("cycle %d recovery altered original/sibling, retained stale history or retired material: %+v", i, after)
		}
		previousReceipt = rec.OriginalNonce
		h.failStart = false
		if _, err := engine.Repair(ctx, link.ID, nil); err != nil {
			t.Fatalf("cycle %d cannot repair recovered original: %v", i, err)
		}
	}
	if _, err := engine.Remove(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
	after, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	retired, exists := after.FindMASQUERemovalReceipt(link.ID)
	if !exists || !retired.Retired || retirer.calls != 1 || len(after.Links) != 1 ||
		!host.forLink(sibling).value.RuntimeReady {
		t.Fatal("ordinary removal after repeated recovery did not preserve independent sibling")
	}
}

func TestMASQUEPublicationReadbackRequiresExactNonceAndConsumedJournal(t *testing.T) {
	ctx := context.Background()
	host := &managedMASQUEFakeHost{}
	engine, store := testMASQUEEngine(t, t.TempDir(), host, &managedMASQUERetirer{})
	link := testMASQUEDesired()
	if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := snapshot.Find(link.ID)
	req := core.Request{Link: link, Operation: core.OperationEnsure, Prior: &link, OwnedResources: prior.OwnedResources}
	prepared, err := engine.prepareMASQUEOperation(ctx, req, prior, prior.OwnedResources)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !masqueJournalMatches(pending, link.ID, prepared) || masquePublished(pending, req, prior, prior.OwnedResources, prepared) {
		t.Fatal("prior committed record and pending journal mistaken for publication")
	}
	pending.DeleteMASQUEOperation(link.ID)
	if masqueJournalMatches(pending, link.ID, prepared) || masquePublished(pending, req, prior, prior.OwnedResources, prepared) {
		t.Fatal("missing journal and stale nonce mistaken for publication")
	}
	next := prior
	next.MASQUELastEffectNonce = prepared.Nonce
	pending.Upsert(next)
	if !masquePublished(pending, req, prior, prior.OwnedResources, prepared) {
		t.Fatal("exact new effect publication not recognized")
	}
	pending.MASQUEOperations = append(pending.MASQUEOperations, prepared)
	if masquePublished(pending, req, prior, prior.OwnedResources, prepared) {
		t.Fatal("publication admitted while journal still pending")
	}
	pending.MASQUEOperations[0].Nonce = strings.Repeat("1", 64)
	if masqueJournalMatches(pending, link.ID, prepared) {
		t.Fatal("different pending effect mistaken for original")
	}
}

func TestMASQUEManagedLocalActivationAndSibling(t *testing.T) {
	ctx := context.Background()
	host := independentMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
	h2 := testMASQUEDesired()
	h3 := h2
	h3.ID = domain.LinkID("lnk_" + strings.Repeat("a", 32))
	h3.Addresses.Local = netip.MustParsePrefix("10.252.98.2/32")
	h3.Addresses.Peer = netip.MustParsePrefix("10.252.98.1/32")
	h3.MASQUE.Transport = domain.MASQUETransportH3
	h3.MASQUE.UDPPort, h3.MASQUE.TCPPort = h3.MASQUE.TCPPort, 0
	for _, link := range []domain.Link{h2, h3} {
		if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	load := func(id domain.LinkID) state.LinkRecord {
		t.Helper()
		doc, err := store.Load(ctx)
		if err != nil || len(doc.MASQUEOperations) != 0 {
			t.Fatalf("unexpected pending transaction: %v", err)
		}
		record, found := doc.Find(id)
		if !found {
			t.Fatal("missing committed original")
		}
		return record
	}
	for _, link := range []domain.Link{h2, h3} {
		other := h3
		if link == h3 {
			other = h2
		}
		sibling := load(other.ID)
		siblingHost := *host.forLink(other)
		before := load(link.ID)
		h := host.forLink(link)
		change := func(action, want string, mutated bool) {
			t.Helper()
			result, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: action})
			if err != nil || result.Changed != mutated || result.LocalActivation == nil || result.LocalActivation.State != want {
				t.Fatalf("%s: %+v %v", action, result, err)
			}
		}
		change("pause", "absent", true)
		paused := load(link.ID)
		if !paused.Paused || paused.MASQUELastEffectNonce == before.MASQUELastEffectNonce ||
			paused.Desired != before.Desired || !slices.Equal(paused.OwnedResources, before.OwnedResources) {
			t.Fatal("Pause did not retain the exact saved owner in a distinct effect")
		}
		change("pause", "absent", false)
		if _, err := engine.Ensure(ctx, link); err == nil {
			t.Fatal("ordinary Ensure resumed paused Link")
		}
		if _, err := engine.Repair(ctx, link.ID, nil); err == nil {
			t.Fatal("Repair resumed paused Link")
		}
		if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "restart"}); err == nil {
			t.Fatal("Restart resumed paused Link")
		}
		starts := h.starts
		if _, err := engine.RestoreAll(ctx); err != nil || h.starts != starts {
			t.Fatalf("Restore replayed paused Link: %v", err)
		}
		change("resume", "up", true)
		resumed := load(link.ID)
		if resumed.Paused || resumed.MASQUELastEffectNonce == paused.MASQUELastEffectNonce {
			t.Fatal("Resume did not commit new active generation")
		}
		change("resume", "up", false)
		change("restart", "up", true)
		restarted := load(link.ID)
		if restarted.MASQUELastEffectNonce == resumed.MASQUELastEffectNonce || restarted.Paused {
			t.Fatal("Restart did not commit distinct active generation")
		}
		// Ready/absent qualification, not adoption of a partial/foreign effect.
		ready := h.value
		h.value.RuntimeReady = false
		stops := h.stops
		if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err == nil || h.stops != stops {
			t.Fatal("Pause stopped a partial runtime")
		}
		h.value = ready
		h.value.UnitOwned = false
		h.value.RuntimeReady = false
		if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "restart"}); err == nil || h.stops != stops {
			t.Fatal("Restart admitted foreign ownership")
		}
		h.value = masqueb.HostObservation{} // independently observed active-intent drift
		change("resume", "up", true)
		if !reflect.DeepEqual(load(other.ID), sibling) || !reflect.DeepEqual(*host.forLink(other), siblingHost) || retirer.calls != 0 {
			t.Fatal("selected local activation disturbed sibling or credentials")
		}
	}
	// Removal while paused must not start or stop a helper or retire a sibling.
	if _, err := engine.ActivateSaved(ctx, h2.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	h := host.forLink(h2)
	starts, stops := h.starts, h.stops
	if _, err := engine.Remove(ctx, h2.ID); err != nil || h.starts != starts || h.stops != stops || retirer.calls != 1 {
		t.Fatalf("paused Remove performed a host effect or lost material retirement: %v", err)
	}
}

func TestMASQUELocalActivationPublicationAndRecovery(t *testing.T) {
	for _, action := range []string{"pause", "resume", "restart"} {
		for _, publish := range []bool{false, true} {
			t.Run(action+"-published-"+fmt.Sprint(publish), func(t *testing.T) {
				ctx := context.Background()
				host := &managedMASQUEFakeHost{}
				retirer := &managedMASQUERetirer{}
				engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
				link := testMASQUEDesired()
				if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
					t.Fatal(err)
				}
				if action == "resume" {
					if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err != nil {
						t.Fatal(err)
					}
				}
				original, err := store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				prior, _ := original.Find(link.ID)
				fault := &masqueCommitFaultStore{Store: store, publish: publish}
				engine.store = fault
				_, err = engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: action})
				ev := stlerr.EvidenceOf(err)
				if err == nil || ev == nil || ev.Stage != "state_commit" {
					t.Fatalf("missing commit failure: %v", err)
				}
				current, err := store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				rec, _ := current.Find(link.ID)
				op, pending := current.FindMASQUEOperation(link.ID)
				if publish {
					if pending || rec.Paused != (action == "pause") || rec.MASQUELastEffectNonce == prior.MASQUELastEffectNonce || host.value.RuntimeReady == rec.Paused || ev.Rollback != "not_attempted" {
						t.Fatalf("published activation compensated: %+v %+v", rec, ev)
					}
				} else {
					if !pending || op.PriorPaused != prior.Paused || op.PriorEffectNonce != prior.MASQUELastEffectNonce ||
						!reflect.DeepEqual(rec, prior) || host.value.RuntimeReady == prior.Paused || ev.DesiredState != "prior_verified" {
						t.Fatalf("definitive failure lost prior activation: %+v %+v", rec, ev)
					}
					engine.store = store
					if _, err := engine.RestoreAll(ctx); err == nil {
						t.Fatal("Restore hid unresolved local lifecycle journal")
					}
					if !prior.Paused {
						if _, err := engine.ReconcileMASQUE(ctx, link.ID); err == nil {
							t.Fatal("reconciled live original")
						}
					}
					host.value = masqueb.HostObservation{} // independently verified absence
					r, err := engine.ReconcileMASQUE(ctx, link.ID)
					if err != nil || r.OriginalRetired || r.CommittedRemoved {
						t.Fatalf("activation recovery: %+v %v", r, err)
					}
					current, err = store.Load(ctx)
					if err != nil {
						t.Fatal(err)
					}
					rec, _ = current.Find(link.ID)
					wantPaused := prior.Paused || action == "pause"
					if len(current.MASQUEOperations) != 0 || rec.Paused != wantPaused || rec.Desired != prior.Desired {
						t.Fatalf("wrong recovery intent: %+v", current)
					}
				}
				if retirer.calls != 0 {
					t.Fatal("local activation retired material")
				}
			})
		}
	}
}

// The host returns the definition observed under its manager reference.
// Simulate the exact Apply-to-Verify boundary: the runtime subsequently
// reincarnates within that definition, or is replaced by another owner.
type generationMASQUEFakeHost struct {
	managedMASQUEFakeHost
	replace     bool
	reincarnate bool
	undos       int
}

func (h *generationMASQUEFakeHost) Start(ctx context.Context, link domain.Link, before masqueb.HostObservation) (masqueb.HostObservation, core.Rollback, error) {
	o, undo, err := h.managedMASQUEFakeHost.Start(ctx, link, before)
	if err != nil {
		return o, undo, err
	}
	o.UnitGeneration = fmt.Sprintf("%032x", h.starts)
	o.InvocationID = fmt.Sprintf("%032x", 10+h.starts)
	o.ProcessID = 100 + h.starts
	h.value = o
	if h.replace {
		h.value.UnitGeneration = strings.Repeat("f", 32)
		h.value.InvocationID = strings.Repeat("e", 32)
		h.value.ProcessID += 100
	} else if h.reincarnate {
		h.value.InvocationID = strings.Repeat("d", 32)
		h.value.ProcessID += 100
		h.value.InterfaceIndex += 100
	}
	return o, func(c context.Context) error { h.undos++; return undo(c) }, nil
}

func TestMASQUEAppliedDefinitionMustSurviveVerification(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"create", "restart", "same-unit-reincarnation"} {
		t.Run(action, func(t *testing.T) {
			host := &generationMASQUEFakeHost{}
			retirer := &managedMASQUERetirer{}
			engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
			link := testMASQUEDesired()
			var prior state.LinkRecord
			if action == "restart" {
				if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
					t.Fatal(err)
				}
				s, err := store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				prior, _ = s.Find(link.ID)
			}
			host.replace = action != "same-unit-reincarnation"
			host.reincarnate = !host.replace
			var err error
			if action == "restart" {
				_, err = engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "restart"})
			} else {
				_, err = engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil)
			}
			doc, loadErr := store.Load(ctx)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			rec, present := doc.Find(link.ID)
			pending, reserved := doc.FindMASQUEOperation(link.ID)
			if host.reincarnate {
				if err != nil || !present || reserved || rec.Paused || !host.value.RuntimeReady {
					t.Fatalf("same referenced unit owner auto-reincarnation rejected: %v", err)
				}
			} else {
				ev := stlerr.EvidenceOf(err)
				if err == nil || ev == nil || ev.Stage != "verify" || !reserved || pending.Intent != link ||
					present != (action == "restart") || present && !reflect.DeepEqual(prior, rec) ||
					host.value.UnitGeneration != strings.Repeat("f", 32) || host.undos != 0 ||
					!host.value.RuntimeReady || retirer.calls != 0 {
					t.Fatalf("replacement definition admitted or compensated: %+v %+v %v", doc, ev, err)
				}
			}
		})
	}
}

func TestMASQUEEndpointLocalTXQueuePolicy(t *testing.T) {
	ctx := context.Background()
	host := independentMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
	link := testMASQUEDesired()
	sibling := link
	sibling.ID = domain.LinkID("lnk_" + strings.Repeat("b", 32))
	sibling.Addresses.Local = netip.MustParsePrefix("10.252.98.2/32")
	sibling.Addresses.Peer = netip.MustParsePrefix("10.252.98.1/32")
	sibling.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 37}
	for _, l := range []domain.Link{link, sibling} {
		if _, err := engine.EnsureWithMASQUEProvision(ctx, l, func() error { return nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	read := func(id domain.LinkID) state.LinkRecord {
		t.Helper()
		s, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := s.Find(id)
		if !ok {
			t.Fatal("missing original record")
		}
		return r
	}
	selected := host.forLink(link)
	siblingBefore, siblingRuntime := read(sibling.ID), *host.forLink(sibling)
	old := read(link.ID)
	edit := func(policy domain.TXQueuePolicy, desiredChanged, hostChanged bool) {
		t.Helper()
		before := read(link.ID)
		result, err := engine.SetTXQueue(ctx, link.ID, policy, ActivationRequest{Expected: &before.Desired})
		if err != nil || result.DesiredChanged != desiredChanged || result.Changed != hostChanged {
			t.Fatalf("queue edit: %+v %v", result, err)
		}
		current := read(link.ID)
		if current.Desired.TXQueue != policy || !current.Desired.SameExceptTXQueue(old.Desired) ||
			!slices.Equal(current.OwnedResources, old.OwnedResources) || current.Paused != before.Paused {
			t.Fatal("queue edit changed unrelated committed intent")
		}
		if !current.Paused && !selected.value.MatchesTXQueue(policy) {
			t.Fatal("effective queue not verified")
		}
	}
	explicitZero := domain.TXQueuePolicy{Managed: true}
	edit(explicitZero, true, true)
	if !selected.value.TXQueueKnown || selected.value.TXQueuePackets != 0 {
		t.Fatal("explicit zero was treated as unknown")
	}
	if _, err := engine.SetTXQueue(ctx, link.ID, domain.TXQueuePolicy{}, ActivationRequest{Expected: &old.Desired}); err == nil {
		t.Fatal("stale policy preview accepted")
	}
	starts, stops := selected.starts, selected.stops
	edit(explicitZero, false, false)
	if selected.starts != starts || selected.stops != stops {
		t.Fatal("same policy restarted a healthy Link")
	}
	// A pairing/legacy Ensure without the local field cannot override it.
	if _, err := engine.Ensure(ctx, link); err != nil || read(link.ID).Desired.TXQueue != explicitZero {
		t.Fatalf("ordinary Ensure overrode queue: %v", err)
	}
	selected.value.TXQueuePackets = 123 // modeled external drift, not a new owner
	if _, err := engine.Repair(ctx, link.ID, nil); err == nil || selected.starts != starts {
		t.Fatal("ordinary Repair silently restarted for queue drift")
	}
	edit(explicitZero, false, true) // explicit selected edit authorizes recreation
	if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	starts, stops = selected.starts, selected.stops
	policy := domain.TXQueuePolicy{Managed: true, Packets: 4000000000}
	edit(policy, true, false) // full uint32 policy; driver acceptance remains runtime evidence
	if _, err := engine.RestoreAll(ctx); err != nil || selected.starts != starts || selected.stops != stops {
		t.Fatal("paused edit or restore activated Link")
	}
	// Use a modest fixture value for resumed kernel model.
	policy.Packets = 79
	edit(policy, true, false)
	if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "resume"}); err != nil || selected.configuredQueue != policy {
		t.Fatalf("resume lost queue policy: %v", err)
	}
	selected.value = masqueb.HostObservation{} // modeled post-reboot vacancy
	if _, err := engine.RestoreAll(ctx); err != nil || !selected.value.MatchesTXQueue(policy) {
		t.Fatalf("restore lost queue policy: %v", err)
	}
	edit(domain.TXQueuePolicy{}, true, true)
	if selected.configuredQueue.Managed {
		t.Fatal("unmanaged retained a managed helper write")
	}
	if !reflect.DeepEqual(read(sibling.ID), siblingBefore) || !reflect.DeepEqual(*host.forLink(sibling), siblingRuntime) || retirer.calls != 0 {
		t.Fatal("queue edit disturbed sibling or material")
	}
}

func TestMASQUEQueueEditInterruptedJournalKeepsPriorIntent(t *testing.T) {
	ctx := context.Background()
	for _, failure := range []string{"start", "indeterminate_stop"} {
		t.Run(failure, func(t *testing.T) {
			host := &managedMASQUEFakeHost{}
			engine, store := testMASQUEEngine(t, t.TempDir(), host, &managedMASQUERetirer{})
			link := testMASQUEDesired()
			link.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 23}
			if _, err := engine.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
				t.Fatal(err)
			}
			before, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			original, _ := before.Find(link.ID)
			host.failStart = failure == "start"
			host.failStop = failure == "indeterminate_stop"
			policy := domain.TXQueuePolicy{Managed: true, Packets: 47}
			if _, err := engine.SetTXQueue(ctx, link.ID, policy, ActivationRequest{Expected: &link}); err == nil {
				t.Fatal("unverified queue transition succeeded")
			}
			after, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			saved, _ := after.Find(link.ID)
			op, exists := after.FindMASQUEOperation(link.ID)
			if !reflect.DeepEqual(original, saved) || !exists || !op.QueueEdit || op.Intent.TXQueue != policy || op.PriorTXQueue != link.TXQueue || !op.MatchesPrior(saved, true) {
				t.Fatalf("prior owner or queue journal not preserved: %+v", op)
			}
			if failure == "start" && (!host.value.RuntimeReady || host.configuredQueue != link.TXQueue) {
				t.Fatal("definite start failure did not compensate to prior policy")
			}
			if _, err := engine.RestoreAll(ctx); err == nil {
				t.Fatal("unresolved queue edit replayed")
			}
			if host.value.UnitExists {
				if _, err := engine.ReconcileMASQUE(ctx, link.ID); err == nil {
					t.Fatal("reconciled over live prior definition")
				}
			}
			host.value = masqueb.HostObservation{} // independent verified vacancy model
			host.failStart, host.failStop = false, false
			if _, err := engine.ReconcileMASQUE(ctx, link.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.RestoreAll(ctx); err != nil || host.configuredQueue != link.TXQueue {
				t.Fatalf("prior queue policy not restored: %v", err)
			}
		})
	}
}

func TestMASQUELocalMTUGenerationLifecycle(t *testing.T) {
	ctx := context.Background()
	for _, transport := range []string{domain.MASQUETransportH2, domain.MASQUETransportH3} {
		for _, role := range []string{"dial", "listen"} {
			t.Run(transport+"/"+role, func(t *testing.T) {
				host := independentMASQUEFakeHost{}
				retirer := &managedMASQUERetirer{}
				engine, store := testMASQUEEngine(t, t.TempDir(), host, retirer)
				link := testMASQUEDesired()
				link.MASQUE.Transport = transport
				link.MASQUE.Role = role
				if transport == domain.MASQUETransportH3 {
					link.MASQUE.UDPPort, link.MASQUE.TCPPort = link.MASQUE.TCPPort, 0
				}
				sibling := link
				sibling.ID = domain.LinkID("lnk_" + strings.Repeat("b", 32))
				sibling.Addresses.Local = netip.MustParsePrefix("10.252.98.2/32")
				sibling.Addresses.Peer = netip.MustParsePrefix("10.252.98.1/32")
				if transport == domain.MASQUETransportH3 {
					sibling.MASQUE.UDPPort++
				} else {
					sibling.MASQUE.TCPPort++
				}
				link.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: 17}
				for _, l := range []domain.Link{link, sibling} {
					if _, err := engine.EnsureWithMASQUEProvision(ctx, l, func() error { return nil }, nil); err != nil {
						t.Fatal(err)
					}
				}
				read := func(id domain.LinkID) state.LinkRecord {
					t.Helper()
					s, err := store.Load(ctx)
					if err != nil {
						t.Fatal(err)
					}
					r, ok := s.Find(id)
					if !ok {
						t.Fatal("missing record")
					}
					return r
				}
				selected := host.forLink(link)
				original, siblingBefore, siblingRuntime := read(link.ID), read(sibling.ID), *host.forLink(sibling)
				edit := func(policy domain.MTUPolicy, wantChanged, wantHost bool, effective int) {
					t.Helper()
					before := read(link.ID)
					r, err := engine.SetMTU(ctx, link.ID, &before.Desired, policy)
					if err != nil || r.DesiredChanged != wantChanged || r.Changed != wantHost {
						t.Fatalf("MTU edit: %+v %v", r, err)
					}
					got := read(link.ID)
					if got.Desired.MTU != policy || !got.Desired.SameMASQUEOriginal(link) ||
						got.Desired.TXQueue != link.TXQueue || !slices.Equal(got.OwnedResources, original.OwnedResources) ||
						got.Paused != before.Paused {
						t.Fatal("local MTU changed original intent/claims")
					}
					if !got.Paused && (selected.configuredMTU != effective || selected.value.MTUBytes != effective) {
						t.Fatal("runtime MTU mismatch")
					}
				}
				p := domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1200}
				edit(p, true, true, 1200)
				edit(p, false, false, 1200)
				if _, err := engine.Ensure(ctx, link); err != nil || read(link.ID).Desired.MTU != p {
					t.Fatalf("original Ensure lost local policy: %v", err)
				}
				if _, err := engine.SetMTU(ctx, link.ID, &original.Desired, p); err == nil {
					t.Fatal("stale preview accepted")
				}
				edit(domain.MTUPolicy{Mode: domain.MTUUnmanagedExplicit}, true, false, 1200)
				if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err != nil {
					t.Fatal(err)
				}
				p.Bytes = 1400
				edit(p, true, false, 0)
				starts := selected.starts
				if _, err := engine.RestoreAll(ctx); err != nil || selected.starts != starts {
					t.Fatal("paused edit reactivated")
				}
				if _, err := engine.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "resume"}); err != nil || selected.configuredMTU != 1400 {
					t.Fatalf("resume lost MTU: %v", err)
				}
				selected.value = masqueb.HostObservation{}
				if _, err := engine.RestoreAll(ctx); err != nil || selected.configuredMTU != 1400 {
					t.Fatalf("restore lost MTU: %v", err)
				}
				edit(domain.MTUPolicy{Mode: domain.MTUAuto}, true, true, domain.MASQUEDefaultMTU)
				if !reflect.DeepEqual(siblingBefore, read(sibling.ID)) || !reflect.DeepEqual(siblingRuntime, *host.forLink(sibling)) || retirer.calls != 0 {
					t.Fatal("MTU edit disturbed sibling or credentials")
				}
			})
		}
	}
}

func TestMASQUEMTUEditInterruptedJournalPreservesOriginal(t *testing.T) {
	ctx := context.Background()
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprint(uncertain), func(t *testing.T) {
			host := &managedMASQUEFakeHost{}
			e, s := testMASQUEEngine(t, t.TempDir(), host, &managedMASQUERetirer{})
			l := testMASQUEDesired()
			if _, err := e.EnsureWithMASQUEProvision(ctx, l, func() error { return nil }, nil); err != nil {
				t.Fatal(err)
			}
			host.failStart, host.failStop = !uncertain, uncertain
			p := domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1400}
			if _, err := e.SetMTU(ctx, l.ID, &l, p); err == nil {
				t.Fatal("failed MTU transition succeeded")
			}
			snap, err := s.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r, _ := snap.Find(l.ID)
			op, ok := snap.FindMASQUEOperation(l.ID)
			if r.Desired != l || !ok || !op.MTUEdit || op.Intent.MTU != p || !op.MatchesPrior(r, true) {
				t.Fatal("original intent/journal lost")
			}
			if !uncertain && (!host.value.RuntimeReady || host.configuredMTU != l.MASQUERuntimeMTU()) {
				t.Fatal("exact old helper was not restored")
			}
			if _, err := e.RestoreAll(ctx); err == nil {
				t.Fatal("ambiguous journal replayed")
			}
			host.value = masqueb.HostObservation{}
			host.failStart, host.failStop = false, false
			if _, err := e.ReconcileMASQUE(ctx, l.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := e.RestoreAll(ctx); err != nil || host.configuredMTU != l.MASQUERuntimeMTU() {
				t.Fatalf("prior MTU not restored: %v", err)
			}
		})
	}
}

// Fake host and material verifier isolate the canonical Engine's transaction
// ordering. Real protected material and host lifecycle are separate checks.
func TestMASQUESenderPublicationInterruptionAndCommittedResume(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	host := &managedMASQUEFakeHost{}
	retirer := &managedMASQUERetirer{}
	engine, store := testMASQUEEngine(t, root, host, retirer)
	link := testMASQUEDesired()
	digest := strings.Repeat("a", 64)
	provisions, publications := 0, 0
	publish := func() error {
		publications++
		s, err := store.Load(ctx)
		if err != nil {
			return err
		}
		pending, found := s.FindPendingSender(link.ID)
		if !found || pending.Link != link || pending.HandoffSHA256 != digest || len(s.Links) != 0 || provisions != 1 || host.starts != 0 {
			t.Fatal("original sender evidence not durable before private publication")
		}
		return errors.New("simulated creator result interruption")
	}
	if _, err := engine.EnsureWithMASQUEProvision(WithCarrierSenderHandoff(ctx, digest, publish), link, func() error { provisions++; return nil }, nil); err == nil {
		t.Fatal("interrupted publication claimed success")
	}
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.PendingSenders) != 1 || len(before.MASQUEOperations) != 0 || len(before.Links) != 0 || host.starts != 0 || publications != 1 {
		t.Fatal("interrupted publication lost original intent or applied host effects")
	}
	restarted, _ := testMASQUEEngine(t, root, host, retirer)
	receiver := link
	receiver.Underlay.Local, receiver.Underlay.Peer = link.Underlay.Peer, link.Underlay.Local
	receiver.Addresses.Local, receiver.Addresses.Peer = link.Addresses.Peer, link.Addresses.Local
	receiver.MASQUE.Role = "listen"
	receiver.MASQUE.MaterialSHA256 = strings.Repeat("b", 64)
	verifyCalls := 0
	offer := CarrierSenderHandoff{Sender: link, Receiver: receiver, Digest: digest, VerifyLocalPair: func(_ string, own, peer domain.Link, _ state.LinkRecord, _ map[string][]byte) error {
		verifyCalls++
		if !own.SameMASQUEOriginal(link) || peer != receiver {
			return fmt.Errorf("original identity changed")
		}
		return nil
	}}
	proof, err := restarted.VerifyCarrierSenderHandoff(ctx, offer)
	if err != nil || proof.Phase != "pending" || proof.Proof != "original_digest" || proof.ReconciliationRequired || host.starts != 0 {
		t.Fatalf("wrong pending proof: %+v %v", proof, err)
	}
	changed := offer
	changed.Digest = strings.Repeat("c", 64)
	if _, err := restarted.ResumeCarrierSenderHandoff(ctx, changed); err == nil || host.starts != 0 {
		t.Fatal("different handoff reached host")
	}
	after, err := store.Load(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("verification modified durable intent")
	}
	res, err := restarted.ResumeCarrierSenderHandoff(ctx, offer)
	if err != nil || !res.Changed || host.starts != 1 || provisions != 1 || publications != 1 {
		t.Fatalf("original resume failed: %+v %v", res, err)
	}
	committed, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, found := committed.Find(link.ID)
	if !found || record.PairingReceipt != (state.PairingReceipt{Origin: "sender", HandoffSHA256: digest}) || len(committed.PendingSenders) != 0 || len(committed.MASQUEOperations) != 0 {
		t.Fatal("commit lost original issuance evidence")
	}
	queue := domain.TXQueuePolicy{Managed: true, Packets: 37}
	if _, err := restarted.SetTXQueue(ctx, link.ID, queue, ActivationRequest{Expected: &record.Desired}); err != nil {
		t.Fatal(err)
	}
	tuned, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	starts, stops := host.starts, host.stops
	again, _ := testMASQUEEngine(t, root, host, retirer)
	proof, err = again.VerifyCarrierSenderHandoff(ctx, offer)
	if err != nil || proof.Phase != "committed" || proof.Proof != "original_digest" || proof.ReconciliationRequired {
		t.Fatalf("committed proof: %+v %v", proof, err)
	}
	res, err = again.ResumeCarrierSenderHandoff(ctx, offer)
	if err != nil || res.Changed || host.starts != starts || host.stops != stops || verifyCalls < 4 {
		t.Fatalf("committed resume repeated host effects: %+v %v", res, err)
	}
	final, err := store.Load(ctx)
	if err != nil || !reflect.DeepEqual(tuned, final) {
		t.Fatal("committed resume modified saved tuning or provenance")
	}
}
