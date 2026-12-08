package app

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// This adapter opts into the same existing dispatch protocol as production.
// Only the selected Link fails; its incomplete rollback retains host effects.
type restoreIsolationBackend struct {
	*localJournalBackend
	failID     domain.LinkID
	compensate bool
}

func (b *restoreIsolationBackend) Apply(ctx context.Context, req backend.Request, obs backend.Observation, p backend.Plan) (backend.Rollback, error) {
	finish, err := state.BeginLocalEffect(ctx, "interface_create")
	if err != nil {
		return nil, err
	}
	undo, err := b.localJournalBackend.Apply(ctx, req, obs, p)
	if err := state.CompleteLocalEffect(finish, err, err == nil); err != nil {
		return undo, err
	}
	if req.Link.ID != b.failID {
		return undo, nil
	}
	if b.compensate {
		return undo, errors.New("injected Link-local apply failure")
	}
	return func(context.Context) error { return backend.ErrIndeterminateHostEffect },
		errors.New("injected Link-local apply failure")
}

// Inject an actual failure of the shared atomic writer when settlement tries
// to confirm or clear the exact reservation. A successful Load alone must
// not authorize the batch to continue.
type restoreIsolationStore struct {
	state.Store
	failID domain.LinkID
	fail   bool
}

func (s *restoreIsolationStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		old, present := snapshot.FindLocalHostOperation(s.failID)
		if err := mutate(snapshot); err != nil {
			return err
		}
		if next, exists := snapshot.FindLocalHostOperation(s.failID); s.fail && present && !old.EffectActive &&
			old.EffectSequence > 0 && (!exists || reflect.DeepEqual(old, next)) {
			return errors.New("injected durable reservation confirmation failure")
		}
		return nil
	})
}

func TestRestoreIsolationRequiresDurableReservationAndProtectsDependent(t *testing.T) {
	for _, mode := range []string{"incomplete", "compensated", "shared_confirmation_failed", "shared_clear_failed"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			b := &restoreIsolationBackend{localJournalBackend: &localJournalBackend{fakeBackend: newFakeBackend()}}
			reg, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			store := state.NewFileStore(root)
			e, err := New(reg, store, state.NewLockManager(root))
			if err != nil {
				t.Fatal(err)
			}
			e.EnableLocalEffectTracking()
			e.localHostBootID = func() (string, error) { return localBootA, nil }
			parent := linkFor(t, "parent", "10.99.1.0/31", "10.99.1.1/31")
			parent.ID = domain.LinkID("lnk_" + strings.Repeat("1", 32))
			sibling := linkFor(t, "sibling", "10.99.2.0/31", "10.99.2.1/31")
			sibling.ID = domain.LinkID("lnk_" + strings.Repeat("3", 32))
			child := linkFor(t, "child", "10.99.3.0/31", "10.99.3.1/31")
			child.ID = domain.LinkID("lnk_" + strings.Repeat("2", 32))
			child.Underlay.Local = parent.Addresses.Local.Addr()
			child.Underlay.Peer = parent.Addresses.Peer.Addr()
			for _, link := range []domain.Link{parent, sibling, child} {
				if _, err := e.Ensure(ctx, link); err != nil {
					t.Fatal(err)
				}
			}
			before := mustState(t, store)
			b.present = make(map[domain.LinkID][]domain.ResourceClaim)
			b.applyCount = 0
			b.failID = parent.ID
			b.compensate = mode == "compensated" || mode == "shared_clear_failed"
			shared := strings.HasPrefix(mode, "shared")
			if shared {
				e.store = &restoreIsolationStore{Store: store, failID: parent.ID, fail: true}
			}
			results, err := e.RestoreAll(ctx)
			if err == nil {
				t.Fatal("failed Link hidden")
			}
			if shared {
				if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || b.applyCount != 1 {
					t.Fatalf("shared publication failure did not halt: results=%v err=%v applies=%d", results, err, b.applyCount)
				}
			} else {
				if stlerr.CodeOf(err) != stlerr.CodeApply {
					t.Fatal(err)
				}
				if _, ok := b.present[sibling.ID]; !ok {
					t.Fatal("independent sibling skipped")
				}
				if !b.compensate {
					if len(results) != 1 || results[0].LinkID != sibling.ID {
						t.Fatalf("wrong partial results: %+v", results)
					}
					if _, ok := b.present[child.ID]; ok {
						t.Fatal("dependent used unresolved source")
					}
					// A repeat must keep the unresolved original and never
					// retry it blindly, but must still recover the sibling.
					results, err = e.RestoreAll(ctx)
					if err == nil || len(results) != 1 || results[0].LinkID != sibling.ID || b.applyCount != 2 {
						t.Fatalf("repeat changed quarantined Link: results=%v err=%v applies=%d", results, err, b.applyCount)
					}
				}
			}
			after := mustState(t, store)
			old, _ := before.Find(parent.ID)
			saved, _ := after.Find(parent.ID)
			if !reflect.DeepEqual(old, saved) {
				t.Fatal("failed restore altered committed parent")
			}
			pending, reserved := after.FindLocalHostOperation(parent.ID)
			if mode == "compensated" {
				if reserved {
					t.Fatal("verified compensation left journal")
				}
			} else if !reserved || !pending.MatchesPrior(old, true) {
				t.Fatal("unresolved reservation lost")
			}
		})
	}
}

func TestRestoreSpoofUnresolvedProducerOnlyBlocksActualReceivers(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	producer := &restoreIsolationBackend{localJournalBackend: &localJournalBackend{fakeBackend: newFakeBackend()}}
	receiver := &provisioningSpoofFake{fakeBackend: newFakeBackend()}
	reg, err := backend.NewRegistry(producer, receiver)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	e, err := New(reg, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	e.EnableLocalEffectTracking()
	e.localHostBootID = func() (string, error) { return localBootA, nil }
	parent := linkFor(t, "parent", "10.99.11.0/31", "10.99.11.1/31")
	parent.ID = domain.LinkID("lnk_" + strings.Repeat("1", 32))
	primary := provisioningSpoofLink(t, "primary", "10.99.12.1/32", "10.99.12.2/32")
	primary.ID = domain.LinkID("lnk_" + strings.Repeat("2", 32))
	primary.Spoof.BindIPv4 = parent.Addresses.Local.Addr()
	alternate := provisioningSpoofLink(t, "alternate", "10.99.13.1/32", "10.99.13.2/32")
	alternate.ID = domain.LinkID("lnk_" + strings.Repeat("3", 32))
	alternate.Spoof.BindAlternates = netip.AddrPortFrom(parent.Addresses.Local.Addr(), 48003).String()
	nat := provisioningSpoofLink(t, "nat", "10.99.14.1/32", "10.99.14.2/32")
	nat.ID = domain.LinkID("lnk_" + strings.Repeat("4", 32))
	nat.Underlay.Local = parent.Addresses.Local.Addr()
	nat.Spoof.BindIPv4 = netip.MustParseAddr("192.0.2.44")
	if _, err := e.Ensure(ctx, parent); err != nil {
		t.Fatal(err)
	}
	for _, link := range []domain.Link{primary, alternate, nat} {
		if _, err := e.EnsureWithSpoofProvision(ctx, link, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	before := mustState(t, store)
	producer.present = make(map[domain.LinkID][]domain.ResourceClaim)
	receiver.present = make(map[domain.LinkID][]domain.ResourceClaim)
	producer.applyCount, receiver.applyCount = 0, 0
	producer.failID = parent.ID
	for i := 0; i < 2; i++ {
		results, err := e.RestoreAll(ctx)
		if stlerr.CodeOf(err) != stlerr.CodeApply || len(results) != 1 || results[0].LinkID != nat.ID {
			t.Fatalf("actual receiver dependency or independent NAT admission incorrect: %+v %v", results, err)
		}
		if _, ok := producer.present[parent.ID]; !ok {
			t.Fatal("fixture did not retain a partially applied producer")
		}
		for _, link := range []domain.Link{primary, alternate} {
			if _, ok := receiver.present[link.ID]; ok {
				t.Fatal("dependent receiver applied against unresolved producer")
			}
		}
		if _, ok := receiver.present[nat.ID]; !ok {
			t.Fatal("independent NAT receiver was blocked")
		}
		after := mustState(t, store)
		if _, ok := after.FindLocalHostOperation(parent.ID); !ok || !reflect.DeepEqual(before.Links, after.Links) {
			t.Fatal("failed original or committed intents changed")
		}
	}
	if producer.applyCount != 1 || receiver.applyCount != 1 {
		t.Fatalf("unexpected replay: producer=%d receiver=%d", producer.applyCount, receiver.applyCount)
	}
}
