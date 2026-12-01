// Package backendtest contains shared contract tests for native adapters.
// Only test binaries import this package.
package backendtest

import (
	"context"
	"slices"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type ActivationFixture struct {
	Backend       core.Backend
	Link          domain.Link
	IfIndex       int
	Writes        *[]bool
	FailUp        *bool
	IsUp, Exists  func() bool
	LoseInterface func()
}

// CheckNativeActivation runs one Engine contract against each native adapter.
func CheckNativeActivation(t *testing.T, f ActivationFixture) {
	t.Helper()
	ctx := context.Background()
	link := f.Link
	root := t.TempDir()
	store := state.NewFileStore(root)
	registry, err := core.NewRegistry(f.Backend)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := app.New(registry, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Ensure(ctx, link); err != nil {
		t.Fatal(err)
	}
	read := func() state.LinkRecord {
		snapshot, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		record, ok := snapshot.Find(link.ID)
		if !ok {
			t.Fatal("missing saved record")
		}
		return record
	}
	original := read()
	change := func(action string) app.Result {
		t.Helper()
		result, err := engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: action})
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if result.LocalActivation == nil {
			t.Fatalf("%s has no verified witness", action)
		}
		return result
	}
	paused := change("pause")
	if !paused.DesiredChanged || !paused.Changed || paused.LocalActivation.State != "down" || f.IsUp() || !f.Exists() {
		t.Fatalf("pause: %+v", paused)
	}
	current := read()
	if !current.Paused || current.Desired != original.Desired || !slices.Equal(current.OwnedResources, original.OwnedResources) {
		t.Fatal("pause discarded saved identity/claims")
	}
	repeated := change("pause")
	if repeated.Changed || repeated.DesiredChanged || !slices.Equal(*f.Writes, []bool{false}) {
		t.Fatalf("pause not idempotent: %+v %v", repeated, *f.Writes)
	}
	for name, run := range map[string]func() (app.Result, error){
		"ensure": func() (app.Result, error) { return engine.Ensure(ctx, link) },
		"import": func() (app.Result, error) { return engine.EnsureImported(ctx, link) },
		"repair": func() (app.Result, error) { return engine.Repair(ctx, link.ID, nil) },
		"restart": func() (app.Result, error) {
			return engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "restart"})
		},
	} {
		if _, err := run(); stlerr.Public(err).ReasonCode != "link_paused" {
			t.Fatalf("%s bypass or wrong reason: %v", name, err)
		}
	}
	// The explicit unmanaged opt-out is a local saved policy edit; it
	// must never activate the original paused interface.
	p := domain.MTUPolicy{Mode: domain.MTUUnmanagedExplicit}
	edited, err := engine.SetMTU(ctx, link.ID, nil, p)
	if err != nil || edited.Changed || !edited.DesiredChanged || !read().Paused || read().Desired.MTU != p ||
		f.IsUp() || !slices.Equal(*f.Writes, []bool{false}) {
		t.Fatalf("paused policy opt-out: %+v %v", edited, err)
	}
	link.MTU = p
	if restored, err := engine.RestoreAll(ctx); err != nil || len(restored) != 0 || f.IsUp() {
		t.Fatalf("restore reactivated pause: %v %v", restored, err)
	}
	// A stale interactive lifecycle confirmation must not target new intent.
	expectedPaused := false
	if _, err := engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "resume", Expected: &link, ExpectedPaused: &expectedPaused}); stlerr.Public(err).ReasonCode != "saved_link_preview_changed" {
		t.Fatalf("stale preview: %v", err)
	}
	*f.FailUp = true
	if _, err := engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "resume"}); err == nil || f.IsUp() || !read().Paused {
		t.Fatalf("resume failure did not restore paused state: %v", err)
	}
	resumed := change("resume")
	if !resumed.DesiredChanged || !resumed.Changed || resumed.LocalActivation.IfIndex != f.IfIndex || read().Paused || !f.IsUp() {
		t.Fatalf("resume: %+v", resumed)
	}
	*f.Writes = nil
	restarted := change("restart")
	if !restarted.Changed || restarted.DesiredChanged || !slices.Equal(*f.Writes, []bool{false, true}) || restarted.LocalActivation.IfIndex != f.IfIndex {
		t.Fatalf("restart: %+v %v", restarted, *f.Writes)
	}
	// Keep known dependent intent committed while pausing the parent.
	child := link
	child.ID = "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	child.DisplayName = "dependent"
	child.Underlay.Local = link.Addresses.Local.Addr()
	if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(state.LinkRecord{Desired: child}); return nil }); err != nil {
		t.Fatal(err)
	}
	result, err := engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "pause"})
	if err == nil || stlerr.Public(err).ReasonCode != "local_activation_dependents" || !slices.Equal(result.DependentLinks, []domain.LinkID{child.ID}) || !f.IsUp() {
		t.Fatalf("dependent transition: %+v %v", result, err)
	}
	if _, err := engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "pause", AllowDependent: true}); err != nil {
		t.Fatal(err)
	}
	// Paused intent survives loss of the local interface and restoration.
	f.LoseInterface()
	if err := store.Update(ctx, func(s *state.Snapshot) error { s.Delete(child.ID); return nil }); err != nil {
		t.Fatal(err)
	}
	if restored, err := engine.RestoreAll(ctx); err != nil || len(restored) != 0 || f.Exists() {
		t.Fatalf("cold restore: %v %v", restored, err)
	}
	absent := change("pause")
	if absent.LocalActivation.State != "absent" || absent.Changed || absent.DesiredChanged {
		t.Fatalf("absent pause: %+v", absent)
	}
	recreated := change("resume")
	if recreated.LocalActivation.State != "up" || !f.Exists() || read().Paused {
		t.Fatalf("cold resume: %+v", recreated)
	}
	change("pause")
	if removed, err := engine.Remove(ctx, link.ID); err != nil || !removed.Removed || f.Exists() {
		t.Fatalf("remove paused: %+v %v", removed, err)
	}
}
