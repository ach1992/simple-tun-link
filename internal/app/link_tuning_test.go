package app

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linktuning"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type queueTestObservation struct {
	fakeObservation
	local backend.LocalActivation
}

func (o queueTestObservation) LocalActivation() backend.LocalActivation { return o.local }
func (o queueTestObservation) NativeRemoveOwnedIndex(domain.Link) int   { return o.local.IfIndex }

type queueTestPlan struct {
	fakePlan
}

type queueTestBackend struct {
	backend.Backend
	interfaces                             map[domain.LinkID]backend.LocalActivation
	queues                                 map[int]uint32
	nextIndex, topologyWrites, queueWrites int
	failWrite, replaceOnWrite              bool
}

func (b *queueTestBackend) Kind() domain.Backend { return domain.BackendGRE }
func (b *queueTestBackend) Inspect(_ context.Context, link domain.Link) (backend.Observation, error) {
	a, exists := b.interfaces[link.ID]
	if !exists {
		a.State = "absent"
	}
	var resources []domain.ResourceClaim
	if exists {
		resources = []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: link.DisplayName}}
	}
	return queueTestObservation{fakeObservation{present: exists, resources: resources}, a}, nil
}
func (b *queueTestBackend) ObserveLocalActivation(ctx context.Context, link domain.Link, claims []domain.ResourceClaim) (backend.LocalActivation, error) {
	if !slices.Contains(claims, domain.ResourceClaim{Kind: domain.ResourceInterface, Key: link.DisplayName}) {
		return backend.LocalActivation{}, errors.New("missing ownership")
	}
	raw, err := b.Inspect(ctx, link)
	return raw.(queueTestObservation).local, err
}
func (b *queueTestBackend) Plan(_ context.Context, req backend.Request, observed backend.Observation) (backend.Plan, error) {
	a := observed.(queueTestObservation).local
	p := fakePlan{resources: []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: req.Link.DisplayName}}}
	switch req.Operation {
	case backend.OperationEnsure:
		p.empty = a.State == "up" && !req.RestartLocal
	case backend.OperationPause:
		p.empty = a.State == "down" || a.State == "absent"
	case backend.OperationRemove:
		p.empty = a.State == "absent"
		p.resources = nil
	}
	return queueTestPlan{p}, nil
}
func (b *queueTestBackend) Validate(context.Context, backend.Request, backend.Observation, backend.Plan) error {
	return nil
}
func (b *queueTestBackend) newInterface(id domain.LinkID, status string) {
	b.nextIndex++
	b.interfaces[id] = backend.LocalActivation{State: status, IfIndex: b.nextIndex}
	b.queues[b.nextIndex] = 1000
}
func (b *queueTestBackend) Apply(_ context.Context, req backend.Request, o backend.Observation, _ backend.Plan) (backend.Rollback, error) {
	prior := o.(queueTestObservation).local
	b.topologyWrites++
	switch req.Operation {
	case backend.OperationEnsure:
		if prior.IfIndex == 0 {
			b.newInterface(req.Link.ID, "up")
		} else {
			b.interfaces[req.Link.ID] = backend.LocalActivation{State: "up", IfIndex: prior.IfIndex}
		}
	case backend.OperationPause:
		b.interfaces[req.Link.ID] = backend.LocalActivation{State: "down", IfIndex: prior.IfIndex}
	case backend.OperationRemove:
		delete(b.queues, prior.IfIndex)
		delete(b.interfaces, req.Link.ID)
	}
	return func(context.Context) error {
		switch {
		case prior.IfIndex == 0:
			delete(b.interfaces, req.Link.ID)
		case req.Operation == backend.OperationRemove:
			b.newInterface(req.Link.ID, prior.State)
		default:
			b.interfaces[req.Link.ID] = prior
		}
		return nil
	}, nil
}
func (b *queueTestBackend) Verify(ctx context.Context, req backend.Request) (backend.Observation, error) {
	return b.Inspect(ctx, req.Link)
}

func newQueueTestEngine(t *testing.T) (*Engine, *state.FileStore, *queueTestBackend) {
	t.Helper()
	b := &queueTestBackend{interfaces: make(map[domain.LinkID]backend.LocalActivation), queues: make(map[int]uint32), nextIndex: 10}
	registry, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	e, err := New(registry, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	e.queueIO = linktuning.QueueIO{
		Read: func(_ context.Context, i int) (uint32, error) {
			n, ok := b.queues[i]
			if !ok {
				return 0, errors.New("index absent")
			}
			return n, nil
		},
		Write: func(_ context.Context, i int, n uint32) error {
			if _, ok := b.queues[i]; !ok {
				return errors.New("write to unknown index")
			}
			b.queueWrites++
			b.queues[i] = n
			if b.failWrite {
				b.failWrite = false
				return errors.New("uncertain ACK after effect")
			}
			if b.replaceOnWrite {
				for id, a := range b.interfaces {
					if a.IfIndex == i {
						b.newInterface(id, a.State)
						break
					}
				}
			}
			return nil
		},
	}
	return e, store, b
}

func TestKernelQueueLifecycleAndCompensation(t *testing.T) {
	ctx := context.Background()
	e, store, b := newQueueTestEngine(t)
	link := linkFor(t, "queue", "10.90.80.0/31", "10.90.80.1/31")
	sibling := linkFor(t, "sibling", "10.90.81.0/31", "10.90.81.1/31")
	for _, l := range []domain.Link{link, sibling} {
		if _, err := e.Ensure(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	siblingIndex := b.interfaces[sibling.ID].IfIndex
	initialIndex := b.interfaces[link.ID].IfIndex
	saved := func() state.LinkRecord {
		t.Helper()
		s, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rec, ok := s.Find(link.ID)
		if !ok {
			t.Fatal("missing Link")
		}
		if other, ok := s.Find(sibling.ID); !ok || other.Desired != sibling || b.queues[siblingIndex] != 1000 {
			t.Fatal("sibling changed")
		}
		return rec
	}
	edit := func(p domain.TXQueuePolicy, changed, desiredChanged bool) {
		t.Helper()
		old := saved()
		result, err := e.SetTXQueue(ctx, link.ID, p, ActivationRequest{Expected: &old.Desired, ExpectedPaused: &old.Paused})
		if err != nil || result.Changed != changed || result.DesiredChanged != desiredChanged || saved().Desired.TXQueue != p || saved().Paused != old.Paused {
			t.Fatalf("queue edit: %+v %v", result, err)
		}
	}
	zero := domain.TXQueuePolicy{Managed: true}
	edit(zero, true, true)
	if b.queues[initialIndex] != 0 || b.topologyWrites != 2 {
		t.Fatal("live zero edit recreated topology or did not write")
	}
	edit(zero, false, false)
	if b.queueWrites != 1 {
		t.Fatal("no-op wrote queue")
	}
	if _, err := e.SetTXQueue(ctx, link.ID, domain.TXQueuePolicy{}, ActivationRequest{Expected: &link}); err == nil {
		t.Fatal("stale preview accepted")
	}
	// Failed ACK can have applied the new value; the guarded compensation
	// restores the exact original, not a guessed kernel default.
	b.failWrite = true
	if _, err := e.SetTXQueue(ctx, link.ID, domain.TXQueuePolicy{Managed: true, Packets: 50}, ActivationRequest{}); err == nil {
		t.Fatal("failed write reported success")
	}
	if saved().Desired.TXQueue != zero || b.queues[initialIndex] != 0 {
		t.Fatal("failed write changed saved/effective policy")
	}
	e.store = &rejectCommitStore{Store: store}
	if _, err := e.SetTXQueue(ctx, link.ID, domain.TXQueuePolicy{Managed: true, Packets: 70}, ActivationRequest{}); stlerr.CodeOf(err) != stlerr.CodeState {
		t.Fatalf("commit error: %v", err)
	}
	if saved().Desired.TXQueue != zero || b.queues[initialIndex] != 0 {
		t.Fatal("commit failure lost original queue")
	}
	e.store = store
	if _, err := e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	edit(domain.TXQueuePolicy{Managed: true, Packets: 75}, true, true)
	if b.interfaces[link.ID].State != "down" {
		t.Fatal("paused edit activated Link")
	}
	// A drifted effective value is captured, not replaced by the desired
	// queue on failed destructive Remove.
	b.queues[initialIndex] = 82
	e.store = &rejectCommitStore{Store: store}
	if _, err := e.Remove(ctx, link.ID); stlerr.CodeOf(err) != stlerr.CodeState {
		t.Fatalf("Remove failure: %v", err)
	}
	recreated := b.interfaces[link.ID]
	if recreated.IfIndex == initialIndex || recreated.State != "down" || b.queues[recreated.IfIndex] != 82 || !saved().Paused {
		t.Fatal("Remove rollback lost actual tuning or paused intent")
	}
	e.store = store
	if _, err := e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "resume"}); err != nil {
		t.Fatal(err)
	}
	if b.queues[recreated.IfIndex] != 75 {
		t.Fatal("Resume did not repair managed queue")
	}
	delete(b.interfaces, link.ID)
	delete(b.queues, recreated.IfIndex)
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	if b.queues[b.interfaces[link.ID].IfIndex] != 75 {
		t.Fatal("Restore lost saved queue")
	}
	// Opt-out retains the effective value and does not impose future writes.
	edit(domain.TXQueuePolicy{}, false, true)
	if _, err := e.Repair(ctx, link.ID, nil); err != nil {
		t.Fatal(err)
	}
	if b.queues[b.interfaces[link.ID].IfIndex] != 75 {
		t.Fatal("unmanaged rewrote queue")
	}
}

func TestSavedActiveMTUEditUsesVerifiedNativeIndex(t *testing.T) {
	ctx := context.Background()
	e, _, b := newQueueTestEngine(t)
	mtu := &engineMTUStub{current: 1500}
	e.SetMTUManager(mtu)
	l := linkFor(t, "mtu-active", "10.90.86.0/31", "10.90.86.1/31")
	if _, err := e.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
	index, before := b.interfaces[l.ID].IfIndex, b.topologyWrites
	if _, err := e.SetMTU(ctx, l.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1350}); err != nil {
		t.Fatal(err)
	}
	if mtu.lastIndex != index || mtu.current != 1350 || b.topologyWrites != before {
		t.Fatalf("MTU edit did not bind to retained original: index %d, expected %d", mtu.lastIndex, index)
	}
}

func TestSavedMTUPausedLifecycleAndIndependentQueue(t *testing.T) {
	ctx := context.Background()
	e, store, b := newQueueTestEngine(t)
	mtu := &engineMTUStub{current: 1500}
	e.SetMTUManager(mtu)
	l := linkFor(t, "mtu-paused", "10.90.82.0/31", "10.90.82.1/31")
	if _, err := e.Ensure(ctx, l); err != nil {
		t.Fatal(err)
	}
	q := domain.TXQueuePolicy{Managed: true, Packets: 123}
	if _, err := e.SetTXQueue(ctx, l.ID, q, ActivationRequest{}); err != nil {
		t.Fatal(err)
	}
	index := b.interfaces[l.ID].IfIndex
	if _, err := e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	before := b.topologyWrites
	p := domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1350}
	if r, err := e.SetMTU(ctx, l.ID, nil, p); err != nil || !r.Changed || !r.DesiredChanged || mtu.current != 1350 {
		t.Fatalf("retained pause edit: %+v %v", r, err)
	}
	if b.interfaces[l.ID] != (backend.LocalActivation{State: "down", IfIndex: index}) || b.topologyWrites != before || b.queues[index] != 123 {
		t.Fatal("MTU edit changed topology or queue")
	}
	s, _ := store.Load(ctx)
	rec, _ := s.Find(l.ID)
	if !rec.Paused || rec.Desired.MTU != p || rec.Desired.TXQueue != q {
		t.Fatal("wrong saved local intent")
	}
	e.store = &rejectCommitStore{Store: store}
	if _, err := e.SetMTU(ctx, l.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300}); err == nil || mtu.current != 1350 {
		t.Fatalf("failed edit not compensated: %v", err)
	}
	e.store = store
	delete(b.interfaces, l.ID)
	delete(b.queues, index)
	calls := mtu.calls
	p.Bytes = 1300
	if r, err := e.SetMTU(ctx, l.ID, nil, p); err != nil || r.Changed || !r.DesiredChanged || mtu.calls != calls || b.topologyWrites != before {
		t.Fatalf("absent pause save-only: %+v %v", r, err)
	}
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, exists := b.interfaces[l.ID]; exists {
		t.Fatal("restore activated paused Link")
	}
	if _, err := e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: "resume"}); err != nil || mtu.current != 1300 || b.queues[b.interfaces[l.ID].IfIndex] != 123 {
		t.Fatalf("resume lost policy: %v", err)
	}
}

// Spoof uses the common indexed transaction, with a distinct startup lock
// shared by its own helper. Model only the local TUN and no carrier traffic.
type spoofQueueFixture struct {
	*queueTestBackend
}

func (*spoofQueueFixture) Kind() domain.Backend { return domain.BackendSpoof }
func (b *spoofQueueFixture) ObserveLocalQueue(ctx context.Context, l domain.Link, claims []domain.ResourceClaim) (backend.LocalActivation, error) {
	return b.ObserveLocalActivation(ctx, l, claims)
}

func TestSpoofQueueSelectedLocalTransaction(t *testing.T) {
	ctx := context.Background()
	b := &queueTestBackend{interfaces: make(map[domain.LinkID]backend.LocalActivation), queues: make(map[int]uint32), nextIndex: 10}
	reg, err := backend.NewRegistry(&spoofQueueFixture{b})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	e, err := New(reg, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	l := provisioningSpoofLink(t, "spoof-queue", "10.88.10.1/32", "10.88.10.2/32")
	l.Spoof.PrivateMTU = domain.MTUPolicy{Mode: domain.MTUAuto}
	sibling := provisioningSpoofLink(t, "spoof-queue-sibling", "10.88.11.1/32", "10.88.11.2/32")
	sibling.Spoof.ListenPort++
	sibling.Spoof.PeerPort++
	for _, link := range []domain.Link{l, sibling} {
		if _, err := e.EnsureWithSpoofProvision(ctx, link, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	ix := b.interfaces[l.ID].IfIndex
	siblingIndex := b.interfaces[sibling.ID].IfIndex
	e.SetQueueIO(linktuning.QueueIO{
		Read: func(_ context.Context, i int) (uint32, error) { return b.queues[i], nil },
		Write: func(_ context.Context, i int, n uint32) error {
			// A different lock manager must be unable to acquire the startup
			// gate while the live edit is being applied or compensated.
			wait, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
			defer cancel()
			if release, err := state.NewLockManager(root).Acquire(wait, []domain.ResourceClaim{state.SpoofQueueStartupClaim(l.ID)}); err == nil {
				_ = release()
				return errors.New("startup lock not held through live edit")
			}
			b.queueWrites++
			b.queues[i] = n
			return nil
		},
	})
	zero := domain.TXQueuePolicy{Managed: true}
	if r, err := e.SetTXQueue(ctx, l.ID, zero, ActivationRequest{}); err != nil || !r.Changed || !r.DesiredChanged || b.queues[ix] != 0 {
		t.Fatalf("zero queue transaction: %+v %v", r, err)
	}
	if r, err := e.SetTXQueue(ctx, l.ID, zero, ActivationRequest{}); err != nil || r.Changed || r.DesiredChanged || b.queueWrites != 1 {
		t.Fatalf("no-op queue transaction: %+v %v", r, err)
	}
	e.store = &rejectCommitStore{Store: store}
	if _, err := e.SetTXQueue(ctx, l.ID, domain.TXQueuePolicy{Managed: true, Packets: 77}, ActivationRequest{}); err == nil || b.queues[ix] != 0 {
		t.Fatalf("failed publication did not compensate: %v", err)
	}
	e.store = store
	writes := b.queueWrites
	if r, err := e.SetTXQueue(ctx, l.ID, domain.TXQueuePolicy{}, ActivationRequest{}); err != nil || r.Changed || !r.DesiredChanged || b.queueWrites != writes || b.queues[ix] != 0 {
		t.Fatalf("unmanaged queue performed a write: %+v %v", r, err)
	}
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := s.Find(l.ID)
	other, _ := s.Find(sibling.ID)
	if got.Desired != l || other.Desired != sibling || b.queues[siblingIndex] != 1000 || b.topologyWrites != 2 || b.interfaces[l.ID].IfIndex != ix {
		t.Fatal("queue edit disturbed original adaptive policy, sibling or helper generation")
	}
}
