package app

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linktuning"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Local runtime fixture; exercises the production Spoof adapter and the
// real Engine/FileStore/locks without starting external network traffic.
type spoofLifecycleHost struct {
	root                                      string
	current                                   map[domain.LinkID]spoofbackend.HostObservation
	queues                                    map[int]uint32
	next, starts, stops, writes               int
	queueObservations, failQueueObservationAt int
}

func (h *spoofLifecycleHost) Inspect(_ context.Context, l domain.Link) (spoofbackend.HostObservation, error) {
	return h.current[l.ID], nil
}
func (*spoofLifecycleHost) Preflight(context.Context, domain.Link, bool) error { return nil }
func (h *spoofLifecycleHost) VerifyLocalAttachment(_ context.Context, l domain.Link, before spoofbackend.HostObservation) (backend.LocalActivation, error) {
	if before != h.current[l.ID] {
		return backend.LocalActivation{}, errors.New("changed runtime")
	}
	if before.RuntimeReady {
		return backend.LocalActivation{State: "up", IfIndex: before.InterfaceIndex}, nil
	}
	if before == (spoofbackend.HostObservation{}) {
		return backend.LocalActivation{State: "absent"}, nil
	}
	return backend.LocalActivation{State: "unknown"}, nil
}
func (h *spoofLifecycleHost) ObserveQueueTarget(ctx context.Context, l domain.Link) (backend.LocalActivation, error) {
	h.queueObservations++
	if h.queueObservations == h.failQueueObservationAt {
		return backend.LocalActivation{}, stlerr.WithInitiatingFailure(errors.New("private raw diagnostic output"), "helper_pidfd_poll", "errno_9")
	}
	a, err := h.VerifyLocalAttachment(ctx, l, h.current[l.ID])
	if a.State != "up" {
		return a, errors.New("queue needs live interface")
	}
	return a, err
}
func (h *spoofLifecycleHost) ObserveLocalRecovery(_ context.Context, l domain.Link) (backend.LocalRecoverySnapshot, error) {
	o := h.current[l.ID]
	return backend.MakeLocalRecoverySnapshot(!o.UnitExists, o.InterfaceIndex, o.UnitExists)
}
func (h *spoofLifecycleHost) StartObserved(ctx context.Context, l domain.Link, before spoofbackend.HostObservation) (spoofbackend.HostObservation, backend.Rollback, error) {
	if h.current[l.ID] != before {
		return before, nil, errors.New("stale start")
	}
	// Model the real helper's creation-time gate, including on rollback.
	wait, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	release, err := state.NewLockManager(h.root).Acquire(wait, []domain.ResourceClaim{state.SpoofQueueStartupClaim(l.ID)})
	if err != nil {
		return before, nil, err
	}
	defer release()
	h.starts++
	h.next++
	o := spoofbackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true, InterfaceExists: true, InterfaceOwned: true, AddressReady: true, PeerRoute: true, RuntimeReady: true, InterfaceIndex: h.next, HelperPID: 100 + h.next, HelperInvocationID: strconv.Itoa(h.next)}
	h.current[l.ID] = o
	h.queues[o.InterfaceIndex] = 1000
	return o, func(context.Context) error {
		if h.current[l.ID] != o {
			return backend.ErrIndeterminateHostEffect
		}
		h.current[l.ID] = before
		delete(h.queues, o.InterfaceIndex)
		return nil
	}, nil
}
func (h *spoofLifecycleHost) StopObserved(ctx context.Context, l domain.Link, before spoofbackend.HostObservation) (backend.Rollback, error) {
	if h.current[l.ID] != before {
		return nil, errors.New("stale stop")
	}
	h.stops++
	h.current[l.ID] = spoofbackend.HostObservation{}
	delete(h.queues, before.InterfaceIndex)
	return func(c context.Context) error {
		if h.current[l.ID] != (spoofbackend.HostObservation{}) {
			return backend.ErrIndeterminateHostEffect
		}
		// A recreated original uses the committed startup policy, not a
		// fabricated retained kernel interface index.
		o, _, err := h.StartObserved(c, l, spoofbackend.HostObservation{})
		if err == nil && l.TXQueue.Managed {
			h.queues[o.InterfaceIndex] = l.TXQueue.Packets
		}
		return err
	}, nil
}

// Reject only the final journal-consuming publication, not preparation,
// effect receipts or recovery cleanup.
type failSpoofLifecycleCommit struct {
	state.Store
	id   domain.LinkID
	fail bool
}

func (s *failSpoofLifecycleCommit) Update(ctx context.Context, fn func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snap *state.Snapshot) error {
		_, before := snap.FindLocalHostOperation(s.id)
		if err := fn(snap); err != nil {
			return err
		}
		_, after := snap.FindLocalHostOperation(s.id)
		if s.fail && before && !after {
			s.fail = false
			return errors.New("injected final publication failure")
		}
		return nil
	})
}

func TestSpoofSavedLifecycleAndManagedQueueRollback(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	h := &spoofLifecycleHost{root: root, current: map[domain.LinkID]spoofbackend.HostObservation{}, queues: map[int]uint32{}, next: 10}
	b, err := spoofbackend.New(h)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	persist := &fakeRestorePersistence{}
	e, err := NewWithRestorePersistence(reg, store, state.NewLockManager(root), persist, "/usr/local/bin/stl")
	if err != nil {
		t.Fatal(err)
	}
	e.localHostBootID = func() (string, error) { return localBootA, nil }
	e.EnableLocalEffectTracking()
	e.SetQueueIO(linktuning.QueueIO{
		Read: func(_ context.Context, i int) (uint32, error) {
			v, ok := h.queues[i]
			if !ok {
				return 0, errors.New("no live queue")
			}
			return v, nil
		},
		Write: func(_ context.Context, i int, n uint32) error {
			if _, ok := h.queues[i]; !ok {
				return errors.New("no live queue")
			}
			h.writes++
			h.queues[i] = n
			return nil
		},
	})
	l := provisioningSpoofLink(t, "selected", "10.88.60.1/32", "10.88.60.2/32")
	sibling := provisioningSpoofLink(t, "sibling", "10.88.61.1/32", "10.88.61.2/32")
	sibling.Spoof.ListenPort++
	for _, link := range []domain.Link{l, sibling} {
		if _, err = e.EnsureWithSpoofProvision(ctx, link, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	get := func(id domain.LinkID) state.LinkRecord {
		t.Helper()
		s := mustState(t, store)
		r, ok := s.Find(id)
		if !ok {
			t.Fatal("missing saved Link")
		}
		if len(s.LocalHostOperations) != 0 {
			t.Fatal("unexpected retained journal")
		}
		return r
	}
	prior := get(l.ID)
	other := get(sibling.ID)
	siblingRuntime := h.current[sibling.ID]
	verifySibling := func() {
		t.Helper()
		if !reflect.DeepEqual(get(sibling.ID), other) || h.current[sibling.ID] != siblingRuntime {
			t.Fatal("sibling changed")
		}
	}
	act := func(action string, changed, desired bool) Result {
		t.Helper()
		r, err := e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: action})
		if err != nil || r.Changed != changed || r.DesiredChanged != desired {
			t.Fatalf("%s: %+v %v", action, r, err)
		}
		verifySibling()
		return r
	}
	act("pause", true, true)
	paused := get(l.ID)
	if !paused.Paused || paused.ProviderIdentity.Incarnation != prior.ProviderIdentity.Incarnation || paused.ProviderIdentity.Revision == prior.ProviderIdentity.Revision || !reflect.DeepEqual(paused.OwnedResources, prior.OwnedResources) || paused.Desired != prior.Desired {
		t.Fatal("pause lost committed identity")
	}
	act("pause", false, false)
	if _, err = e.Repair(ctx, l.ID, nil); stlerr.Public(err).ReasonCode != "link_paused" {
		t.Fatalf("repair bypassed pause: %v", err)
	}
	writes, starts := h.writes, h.starts
	policy := domain.TXQueuePolicy{Managed: true, Packets: 123}
	if r, err := e.SetTXQueue(ctx, l.ID, policy, ActivationRequest{}); err != nil || r.Changed || !r.DesiredChanged {
		t.Fatalf("paused tuning: %+v %v", r, err)
	}
	if h.writes != writes || h.starts != starts || !get(l.ID).Paused {
		t.Fatal("paused tuning started runtime")
	}
	if _, err = e.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	if h.current[l.ID].UnitExists || h.starts != starts {
		t.Fatal("boot restore activated paused Link")
	}
	act("resume", true, true)
	active := get(l.ID)
	if active.Paused || active.Desired.TXQueue != policy || h.queues[h.current[l.ID].InterfaceIndex] != 123 {
		t.Fatal("resume lost saved queue")
	}
	act("resume", false, false)
	beforeRestart := h.current[l.ID]
	act("restart", true, false)
	if h.current[l.ID].InterfaceIndex == beforeRestart.InterfaceIndex || !reflect.DeepEqual(get(l.ID), active) {
		t.Fatal("restart changed saved intent or did not recreate runtime")
	}
	// The failure must restore the prior active intent and queue without
	// deadlocking on the startup lock still owned by Engine publication.
	e.store = &failSpoofLifecycleCommit{Store: store, id: l.ID, fail: true}
	if _, err = e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: "restart"}); err == nil || stlerr.CodeOf(err) == stlerr.CodeRollback {
		t.Fatalf("restart publication compensation: %v", err)
	}
	e.store = store
	if !reflect.DeepEqual(get(l.ID), active) || !h.current[l.ID].RuntimeReady || h.queues[h.current[l.ID].InterfaceIndex] != 123 {
		t.Fatal("failed restart lost prior active policy")
	}
	verifySibling()

	// If a genuine owner observation fails after a successful local
	// startup, Resume must not clear paused intent or discard its journal.
	// The safe predicate must survive the Engine's generic queue error.
	act("pause", true, true)
	paused = get(l.ID)
	h.failQueueObservationAt = h.queueObservations + 2
	if _, err = e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: "resume"}); err == nil || !errors.Is(err, backend.ErrIndeterminateHostEffect) {
		t.Fatalf("unverified queue observation accepted: %v", err)
	}
	evidence := stlerr.EvidenceOf(err)
	if evidence == nil || evidence.Stage != "tx_queue_apply" || evidence.InitiatingStage != "helper_pidfd_poll" ||
		evidence.InitiatingReason != "errno_9" || evidence.Rollback != "unavailable" {
		t.Fatalf("lost precise initiating cause: %+v", evidence)
	}
	snap := mustState(t, store)
	savedPaused, ok := snap.Find(l.ID)
	if !ok || !reflect.DeepEqual(savedPaused, paused) {
		t.Fatal("unverified Resume changed paused intent")
	}
	if _, ok := snap.FindLocalHostOperation(l.ID); !ok {
		t.Fatal("unverified Resume discarded recovery journal")
	}
	savedSibling, ok := snap.Find(sibling.ID)
	if !ok || !reflect.DeepEqual(savedSibling, other) || h.current[sibling.ID] != siblingRuntime {
		t.Fatal("unverified Resume changed sibling")
	}
}
