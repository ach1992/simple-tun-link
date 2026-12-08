package app

import (
	"context"
	"errors"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type receiptSpoofRetirer struct {
	store state.Store
	calls int
	fail  bool
}

func (r *receiptSpoofRetirer) RetireAfterRemove(ctx context.Context, link domain.Link) error {
	r.calls++
	s, err := r.store.Load(ctx)
	if err != nil {
		return err
	}
	v, ok := s.FindSpoofRemovalReceipt(link.ID)
	if !ok || v.Link != link {
		return errors.New("refuse foreign or inexact original")
	}
	if r.fail {
		return errors.New("injected interrupted quarantine")
	}
	return r.store.Update(ctx, func(current *state.Snapshot) error {
		for i := range current.SpoofRemovalReceipts {
			if current.SpoofRemovalReceipts[i].Link == link {
				current.SpoofRemovalReceipts[i].Retired = true
				return nil
			}
		}
		return errors.New("receipt disappeared")
	})
}

func TestSpoofCommittedRemovalReceiptRetryAndIdempotence(t *testing.T) {
	engine, store := newEngine(t, newFakeBackend())
	ctx := context.Background()
	link := provisioningSpoofLink(t, "original", "10.57.1.1/32", "10.57.1.2/32")
	if err := store.Update(ctx, func(s *state.Snapshot) error {
		s.SpoofRemovalReceipts = append(s.SpoofRemovalReceipts, state.SpoofRemovalReceipt{Link: link})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	retirer := &receiptSpoofRetirer{store: store, fail: true}
	engine.SetSpoofRetirementStore(retirer)
	if err := engine.RetireSpoofCredential(ctx, link.ID); err == nil || !strings.Contains(err.Error(), "retirement is incomplete") {
		t.Fatalf("expected original in-progress error: %v", err)
	}
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, ok := snapshot.FindSpoofRemovalReceipt(link.ID); !ok || receipt.Retired {
		t.Fatal("incomplete cleanup falsely marked Retired")
	}
	retirer.fail = false
	if err := engine.RetireSpoofCredential(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
	if err := engine.RetireSpoofCredential(ctx, link.ID); err != nil || retirer.calls != 2 {
		t.Fatalf("repeat retire should be a no-op after durable proof; calls=%d err=%v", retirer.calls, err)
	}
	snapshot, _ = store.Load(ctx)
	receipt, _ := snapshot.FindSpoofRemovalReceipt(link.ID)
	if !receipt.Retired {
		t.Fatal("successful retirement receipt not persisted")
	}
}

func TestSpoofRetirementRejectsAbsentActiveAndInexactReceipt(t *testing.T) {
	engine, store := newEngine(t, newFakeBackend())
	ctx := context.Background()
	link := provisioningSpoofLink(t, "owned", "10.57.1.1/32", "10.57.1.2/32")
	retirer := &receiptSpoofRetirer{store: store}
	engine.SetSpoofRetirementStore(retirer)
	if err := engine.RetireSpoofCredential(ctx, link.ID); err == nil {
		t.Fatal("unreceipted retirement accepted")
	}
	if err := store.Update(ctx, func(s *state.Snapshot) error {
		s.SpoofRemovalReceipts = append(s.SpoofRemovalReceipts, state.SpoofRemovalReceipt{Link: link})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RetireSpoofCredential(ctx, "lnk_1234567890abcdef1234567890abcdef"); err == nil {
		t.Fatal("foreign ID must not select an unrelated receipt")
	}
	if retirer.calls != 0 {
		t.Fatal("unproven original was ever sent to material store")
	}
}

type scopedRetirementFunc func(context.Context, domain.Link) error

func (f scopedRetirementFunc) RetireAfterRemove(ctx context.Context, link domain.Link) error {
	return f(ctx, link)
}

type retirementFaultLocker struct {
	Locker
	id               domain.LinkID
	acquire, release error
}

func (l retirementFaultLocker) Acquire(ctx context.Context, claims []domain.ResourceClaim) (func() error, error) {
	if !slices.Contains(claims, linkLock(l.id)) {
		return l.Locker.Acquire(ctx, claims)
	}
	if l.acquire != nil {
		return nil, l.acquire
	}
	unlock, err := l.Locker.Acquire(ctx, claims)
	if err != nil {
		return nil, err
	}
	return func() error { return errors.Join(unlock(), l.release) }, nil
}

func TestRestoreRetirementPreliminaryScopeAndSharedFailures(t *testing.T) {
	for _, mode := range []string{"scoped", "publication", "lock", "unlock", "conflict_and_unlock"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			b := newFakeBackend()
			e, store := newEngine(t, b)
			first := provisioningSpoofLink(t, "removed-a", "10.57.2.1/32", "10.57.2.2/32")
			first.ID = domain.LinkID("lnk_" + strings.Repeat("1", 32))
			second := provisioningSpoofLink(t, "removed-b", "10.57.3.1/32", "10.57.3.2/32")
			second.ID = domain.LinkID("lnk_" + strings.Repeat("2", 32))
			sibling := linkFor(t, "healthy-sibling", "10.57.4.0/31", "10.57.4.1/31")
			if err := store.Update(ctx, func(s *state.Snapshot) error {
				s.Upsert(state.LinkRecord{Desired: sibling})
				s.SpoofRemovalReceipts = append(s.SpoofRemovalReceipts, state.SpoofRemovalReceipt{Link: first}, state.SpoofRemovalReceipt{Link: second})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var calls []domain.LinkID
			conflict := stlerr.New(stlerr.CodeConflict, "spoof_retire", string(first.ID), "spoof", "original TUN is still present")
			lockErr := errors.New("injected shared lock failure")
			publication := &state.PublicationError{Cause: errors.New("injected visible but not durable receipt")}
			e.SetSpoofRetirementStore(scopedRetirementFunc(func(c context.Context, l domain.Link) error {
				calls = append(calls, l.ID)
				if l.ID == first.ID && (mode == "scoped" || mode == "conflict_and_unlock") {
					return conflict
				}
				err := store.Update(c, func(s *state.Snapshot) error {
					for i := range s.SpoofRemovalReceipts {
						if s.SpoofRemovalReceipts[i].Link == l {
							s.SpoofRemovalReceipts[i].Retired = true
							return nil
						}
					}
					return errors.New("missing fixture receipt")
				})
				if err == nil && l.ID == first.ID && mode == "publication" {
					return publication
				}
				return err
			}))
			locker := retirementFaultLocker{Locker: e.locks, id: first.ID}
			if mode == "lock" {
				locker.acquire = lockErr
			}
			if mode == "unlock" || mode == "conflict_and_unlock" {
				locker.release = lockErr
			}
			e.locks = locker
			results, err := e.RestoreAll(ctx)
			if mode == "scoped" {
				if err == nil || len(results) != 1 || results[0].LinkID != sibling.ID || !reflect.DeepEqual(calls, []domain.LinkID{first.ID, second.ID}) {
					t.Fatalf("scoped original blocked unrelated recovery: %v %v %v", results, err, calls)
				}
			} else {
				if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || b.applyCount != 0 || slices.Contains(calls, second.ID) {
					t.Fatalf("shared failure allowed additional effects: %v %v %v", results, err, calls)
				}
				if mode == "conflict_and_unlock" && (!errors.Is(err, conflict) || !errors.Is(err, lockErr)) {
					t.Fatal("one joined failure was lost")
				}
				if mode == "publication" && !errors.Is(err, publication) {
					t.Fatal("publication evidence lost")
				}
			}
		})
	}
}
