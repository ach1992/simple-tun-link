//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/managedmtu"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Called only inside the existing explicitly admitted synthetic native
// namespace fixtures. Observe actual native indexed writes, never host-wide
// services or a production network.
type nativeCompensationEffects struct {
	upWrites, deletes int
}

func (f *nativeCompensationEffects) setUp(ctx context.Context, index int) error {
	f.upWrites++
	return linux.SetLinkUpByIndex(ctx, index)
}
func (f *nativeCompensationEffects) setAdmin(ctx context.Context, index int, up bool) error {
	if up {
		f.upWrites++
	}
	return linux.SetLinkAdminByIndex(ctx, index, up)
}
func (f *nativeCompensationEffects) deleteLink(ctx context.Context, index int) error {
	if err := linux.DeleteLinkByIndex(ctx, index); err != nil {
		return err
	}
	f.deletes++
	return nil
}

// qualifyNativeTXQueue drives the public selected-Link CLI against an
// existing, isolated interface in both active and paused fixtures. A zero
// setting is readback evidence, not a claim of packet delivery at zero.
func qualifyNativeTXQueue(t *testing.T, root string, id domain.LinkID, impl backend.Backend) {
	t.Helper()
	ctx := t.Context()
	store := state.NewFileStore(root)
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prior, ok := before.Find(id)
	if !ok {
		t.Fatal("missing committed native fixture")
	}
	observer := impl.(backend.LocalActivationObserver)
	target, err := observer.ObserveLocalActivation(ctx, prior.Desired, prior.OwnedResources)
	if err != nil || target.IfIndex <= 0 || (target.State != "up" && target.State != "down") {
		t.Fatalf("unverified fixture target: %+v %v", target, err)
	}
	initial, err := linux.ReadLinkTXQueueByIndex(ctx, target.IfIndex)
	if err != nil {
		t.Fatal(err)
	}
	opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{impl}, probeRunner: linux.ExecRunner{},
		mtuManager: managedmtu.HostMTUManager{Runner: linux.ExecRunner{}, SetByIndex: linux.SetLinkMTUByIndex}}
	call := func(args ...string) []byte {
		t.Helper()
		var out, errOut bytes.Buffer
		args = append([]string{"link"}, args...)
		if exit := runWithRuntimeInput(args, bytes.NewReader(nil), &out, &errOut, opts); exit != 0 {
			t.Fatalf("native queue CLI %v: exit=%d %s %s", args, exit, out.String(), errOut.String())
		}
		return out.Bytes()
	}
	expected := prior
	// Use an independent snapshot so the original comparison is not aliased.
	expectedState, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(raw string, want uint32, managed bool) lifecycleResultResponse {
		t.Helper()
		var r lifecycleResultResponse
		if err := json.Unmarshal(call("set-tx-queue", string(id), raw, "--confirm", string(id), "--json"), &r); err != nil ||
			r.TXQueuePolicy == nil || *r.TXQueuePolicy != (domain.TXQueuePolicy{Managed: managed, Packets: want}) ||
			r.LocalActivation == nil || *r.LocalActivation != target {
			t.Fatalf("wrong queue edit result: %+v %v", r, err)
		}
		next := expected
		next.Desired.TXQueue = domain.TXQueuePolicy{Managed: managed, Packets: want}
		expected = expectProviderPublication(t, expected, next, r.ProviderIdentity)
		expectedState.Upsert(expected)
		got, err := store.Load(ctx)
		if err != nil || !reflect.DeepEqual(expectedState, got) {
			t.Fatalf("queue edit changed other saved state or journal: %v", err)
		}
		return r
	}
	check := func(want uint32, policy domain.TXQueuePolicy) {
		t.Helper()
		var status linkStatusResponse
		if err := json.Unmarshal(call("status", string(id), "--json"), &status); err != nil || status.TXQueue == nil ||
			status.TXQueue.Saved != policy || status.TXQueue.EffectivePackets == nil || *status.TXQueue.EffectivePackets != want ||
			status.LocalActivation == nil || *status.LocalActivation != target {
			t.Fatalf("unverified queue status: %+v %v", status, err)
		}
		actual, err := linux.ReadLinkTXQueueByIndex(ctx, target.IfIndex)
		if err != nil || actual != want {
			t.Fatalf("kernel queue want=%d got=%d %v", want, actual, err)
		}
	}
	for _, n := range []uint32{0, 257} {
		p := domain.TXQueuePolicy{Managed: true, Packets: n}
		raw := strconv.FormatUint(uint64(n), 10)
		edit(raw, n, true)
		check(n, p)
		if repeat := edit(raw, n, true); repeat.Changed || repeat.DesiredChanged == nil || *repeat.DesiredChanged {
			t.Fatal("no-op queue edit changed host or intent")
		}
	}
	edit(strconv.FormatUint(uint64(initial), 10), initial, true)
	if !prior.Desired.TXQueue.Managed {
		r := edit("unmanaged", 0, false)
		if r.Changed {
			t.Fatal("unmanaged opt-out wrote or reset queue")
		}
		check(initial, domain.TXQueuePolicy{})
	} else {
		p := prior.Desired.TXQueue
		edit(strconv.FormatUint(uint64(p.Packets), 10), p.Packets, true)
		check(p.Packets, p)
	}
	after, err := store.Load(ctx)
	if err != nil || expected.ProviderIdentity.Revision == prior.ProviderIdentity.Revision {
		t.Fatalf("queue qualification did not retain a new revision after A-B-A: %v", err)
	}
	// The selected record may change only its revision across this full
	// restored-policy cycle. All siblings and recovery metadata remain exact.
	prior.ProviderIdentity = expected.ProviderIdentity
	before.Upsert(prior)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("queue qualification changed original/sibling saved intent beyond the expected selected revision")
	}
	t.Logf("NATIVE_LOCAL_TX_QUEUE_REAL_CLI=PASS backend=%s encap=%s lifecycle=%s", impl.Kind(), prior.Desired.Encapsulation, target.State)
	// On the active invocation, also qualify a retained but externally
	// down device: SetMTU must repair activation and keep the original
	// ifindex. A deliberately rejected publication leaves the original
	// actual MTU, down state and saved intent intact.
	if target.State == "up" {
		qualifyNativeMTURetainedRepair(t, root, prior, impl, target)
	}
}

func qualifyNativeMTURetainedRepair(t *testing.T, root string, prior state.LinkRecord, impl backend.Backend, target backend.LocalActivation) {
	t.Helper()
	ctx := t.Context()
	store := state.NewFileStore(root)
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nic, err := net.InterfaceByIndex(target.IfIndex)
	if err != nil {
		t.Fatal(err)
	}
	initial := nic.MTU
	want := 1300
	if initial == want {
		want = 1296
	}
	if err := linux.SetLinkAdminByIndex(ctx, target.IfIndex, false); err != nil {
		t.Fatal(err)
	}
	registry, err := backend.NewRegistry(impl)
	if err != nil {
		t.Fatal(err)
	}
	locks := state.NewLockManager(root)
	failed, err := app.New(registry, &backendtest.PrePublicationFailureStore{Store: store, Reject: true}, locks)
	if err != nil {
		t.Fatal(err)
	}
	var writes []int
	failed.SetMTUManager(managedmtu.HostMTUManager{Runner: linux.ExecRunner{}, SetByIndex: func(c context.Context, index, value int) error {
		if index != target.IfIndex {
			return fmt.Errorf("retained repair attempted different ifindex %d", index)
		}
		writes = append(writes, value)
		return linux.SetLinkMTUByIndex(c, index, value)
	}})
	failed.SetQueueIO(kernelQueueIO())
	_, err = failed.SetMTU(ctx, prior.Desired.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: want})
	ev := stlerr.EvidenceOf(err)
	if err == nil || ev == nil || ev.Stage != "state_commit" || !slices.Equal(writes, []int{want, initial}) {
		t.Fatalf("native retained MTU repair did not reach guarded publication rollback: %v evidence=%+v writes=%v", err, ev, writes)
	}
	observer := impl.(backend.LocalActivationObserver)
	got, err := observer.ObserveLocalActivation(ctx, prior.Desired, prior.OwnedResources)
	if err != nil || got != (backend.LocalActivation{State: "down", IfIndex: target.IfIndex}) {
		t.Fatalf("retained MTU repair did not restore original down interface: %+v %v", got, err)
	}
	nic, err = net.InterfaceByIndex(target.IfIndex)
	if err != nil || nic.MTU != initial {
		t.Fatalf("rollback lost actual MTU: %v", err)
	}
	after, err := store.Load(ctx)
	if err != nil || !reflect.DeepEqual(before.Links, after.Links) {
		t.Fatal("failed repair changed durable intent or sibling")
	}
	e, err := app.New(registry, store, locks)
	if err != nil {
		t.Fatal(err)
	}
	e.SetMTUManager(managedmtu.HostMTUManager{Runner: linux.ExecRunner{}, SetByIndex: linux.SetLinkMTUByIndex})
	e.SetQueueIO(kernelQueueIO())
	if _, err := e.Repair(ctx, prior.Desired.ID, nil); err != nil {
		t.Fatal(err)
	}
	got, err = observer.ObserveLocalActivation(ctx, prior.Desired, prior.OwnedResources)
	if err != nil || got != target {
		t.Fatalf("canonical repair lost retained generation: %+v %v", got, err)
	}
	t.Logf("NATIVE_RETAINED_MTU_REPAIR_INDEX_AND_ROLLBACK=PASS backend=%s encap=%s", impl.Kind(), prior.Desired.Encapsulation)
}

func verifyNativePausedRemoveCompensation(t *testing.T, root string, id domain.LinkID, impl backend.Backend, locks *state.LockManager, effects *nativeCompensationEffects) {
	t.Helper()
	ctx := t.Context()
	committed := state.NewFileStore(root)
	before, err := committed.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original, found := before.Find(id)
	if !found || !original.Paused || original.Desired.Backend != impl.Kind() {
		t.Fatal("fault injection requires the selected committed paused fixture")
	}
	observer := impl.(backend.LocalActivationObserver)
	seen, err := observer.ObserveLocalActivation(ctx, original.Desired, original.OwnedResources)
	if err != nil || seen.State != "down" || seen.IfIndex <= 0 {
		t.Fatalf("initial paused kernel witness: %+v %v", seen, err)
	}
	// Read the actual value, not the desired policy; reconstruction must
	// preserve it even if the configured policy is automatic or has drifted.
	mtu := func(index int) int {
		t.Helper()
		r, err := (linux.ExecRunner{}).Run(ctx, "ip", "-json", "link", "show")
		var rows []struct {
			IfIndex int `json:"ifindex"`
			MTU     int `json:"mtu"`
		}
		if err != nil || json.Unmarshal(r.Stdout, &rows) != nil {
			t.Fatal("cannot inspect actual native MTU")
		}
		for _, row := range rows {
			if row.IfIndex == index && row.MTU > 0 {
				return row.MTU
			}
		}
		t.Fatal("native interface MTU missing")
		return 0
	}
	priorMTU := mtu(seen.IfIndex)
	initialQueue, err := linux.ReadLinkTXQueueByIndex(ctx, seen.IfIndex)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := backend.NewRegistry(impl)
	if err != nil {
		t.Fatal(err)
	}
	setup, err := app.New(registry, committed, locks)
	if err != nil {
		t.Fatal(err)
	}
	setup.SetQueueIO(kernelQueueIO())
	originalQueue := original.Desired.TXQueue
	if _, err := setup.SetTXQueue(ctx, id, domain.TXQueuePolicy{Managed: true, Packets: 301}, app.ActivationRequest{}); err != nil {
		t.Fatal(err)
	}
	// Simulate actual host drift on the verified paused original, not another
	// Link. Remove compensation must restore this observed value, not 301.
	const actualQueue uint32 = 389
	if err := linux.SetLinkTXQueueByIndex(ctx, seen.IfIndex, actualQueue); err != nil {
		t.Fatal(err)
	}
	before, err = committed.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original, _ = before.Find(id)
	engine, err := app.New(registry, &backendtest.PrePublicationFailureStore{Store: committed, Reject: true}, locks)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetMTUManager(managedmtu.HostMTUManager{Runner: linux.ExecRunner{}, SetByIndex: linux.SetLinkMTUByIndex})
	engine.SetQueueIO(kernelQueueIO())
	result, err := engine.Remove(ctx, id)
	ev := stlerr.EvidenceOf(err)
	if result.Removed || stlerr.CodeOf(err) != stlerr.CodeState || ev == nil || ev.Stage != "state_commit" ||
		ev.HostMutation != "attempted" || ev.DesiredState != "prior_verified" || ev.Rollback != "completed_unverified" ||
		effects.deletes != 1 || effects.upWrites != 0 {
		t.Fatalf("paused Remove fault evidence: %+v %v %+v effects=%+v", result, err, ev, effects)
	}
	after, err := committed.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	saved, found := after.Find(id)
	if !found || !saved.Paused || saved.Desired != original.Desired ||
		!slices.Equal(saved.OwnedResources, original.OwnedResources) || len(before.Links) != len(after.Links) {
		t.Fatal("paused Remove fault lost committed intent or claims")
	}
	for _, prior := range before.Links {
		current, ok := after.Find(prior.Desired.ID)
		if !ok || current.Desired != prior.Desired || current.Paused != prior.Paused || !slices.Equal(current.OwnedResources, prior.OwnedResources) {
			t.Fatal("paused Remove fault changed a sibling record")
		}
	}
	now, err := observer.ObserveLocalActivation(ctx, saved.Desired, saved.OwnedResources)
	if err != nil || now.State != "down" || now.IfIndex <= 0 {
		t.Fatalf("reconstructed kernel interface is not verified down: %+v %v", now, err)
	}
	if saved.Desired.MTU.Mode == domain.MTUManual || saved.Desired.MTU.Mode == domain.MTUAuto {
		if actual := mtu(now.IfIndex); actual != priorMTU {
			t.Fatalf("native managed MTU compensation: want=%d got=%d", priorMTU, actual)
		}
		t.Logf("NATIVE_PAUSED_REMOVE_MTU_COMPENSATION=PASS backend=%s mtu=%d", impl.Kind(), priorMTU)
	}
	gotQueue, err := linux.ReadLinkTXQueueByIndex(ctx, now.IfIndex)
	if err != nil || gotQueue != actualQueue {
		t.Fatalf("compensating queue want=%d got=%d %v", actualQueue, gotQueue, err)
	}
	// Restore fixture policy. Unmanaged makes no write; use a selected managed
	// edit to restore the exact initial kernel value before opting out.
	if !originalQueue.Managed {
		if _, err := setup.SetTXQueue(ctx, id, domain.TXQueuePolicy{Managed: true, Packets: initialQueue}, app.ActivationRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := setup.SetTXQueue(ctx, id, originalQueue, app.ActivationRequest{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("NATIVE_PAUSED_REMOVE_TX_QUEUE_COMPENSATION=PASS backend=%s packets=%d", impl.Kind(), actualQueue)
	t.Logf("NATIVE_PAUSED_REMOVE_COMMIT_COMPENSATION=PASS backend=%s encap=%s deletes=%d admin_up_writes=%d", impl.Kind(), saved.Desired.Encapsulation, effects.deletes, effects.upWrites)
}

func verifyNativeActiveDriftStatus(t *testing.T, root string, id domain.LinkID, action string, exit int, out, errText string) {
	t.Helper()
	want := "down"
	if action == "active-absent-status" {
		want = "absent"
	}
	var status linkStatusResponse
	if exit != 1 || errText != "" || json.Unmarshal([]byte(out), &status) != nil || status.SchemaVersion != jsonSchemaVersion ||
		status.Error == nil || status.Error.Code != stlerr.CodeInspect || status.Error.ReasonCode != "local_activation_drift" ||
		status.Link.ID != id || status.Link.DesiredLifecycle != "active" || status.InterfaceVerified ||
		status.Connectivity != "not_measured" || status.LocalActivation == nil || status.LocalActivation.State != want ||
		(want == "down" && status.LocalActivation.IfIndex <= 0) || (want == "absent" && status.LocalActivation.IfIndex != 0) {
		t.Fatalf("native active-intent drift status: exit=%d out=%s stderr=%s", exit, out, errText)
	}
	snapshot, err := state.NewFileStore(root).Load(t.Context())
	record, found := snapshot.Find(id)
	if err != nil || !found || record.Paused {
		t.Fatalf("drift observation modified active intent: %v", err)
	}
	t.Logf("NATIVE_ACTIVE_DRIFT_STATUS=PASS backend=%s encap=%s state=%s", record.Desired.Backend, record.Desired.Encapsulation, want)
}
