//go:build linux

package main

import (
	"context"
	"encoding/json"
	"slices"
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
	registry, err := backend.NewRegistry(impl)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := app.New(registry, &backendtest.PrePublicationFailureStore{Store: committed, Reject: true}, locks)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetMTUManager(managedmtu.HostMTUManager{Runner: linux.ExecRunner{}, SetByIndex: linux.SetLinkMTUByIndex})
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
