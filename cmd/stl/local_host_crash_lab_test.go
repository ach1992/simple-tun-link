//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	l2tp "github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// The fixture is admitted only on a dedicated disposable VM. It never
// installs a production executable, enables restore persistence, writes
// another State root, or originates carrier traffic. Its local underlay is
// assigned by the fixture owner before this test starts.
type localCrashFixture struct {
	Root     string
	Link     domain.Link
	Boundary string
}

type localCrashStore struct {
	state.Store
	fixture localCrashFixture
}

func crashExactProcess() {
	// A real process death: no Go defer, rollback callback or lock release
	// is executed in userspace. The parent checks the actual SIGKILL status.
	if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
		panic(err)
	}
	panic("SIGKILL did not terminate fixture process")
}

func (s localCrashStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	id := s.fixture.Link.ID
	err := s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		before, had := snapshot.FindLocalHostOperation(id)
		if err := mutate(snapshot); err != nil {
			return err
		}
		if had && before.Phase == state.LocalHostIssuing {
			if _, still := snapshot.FindLocalHostOperation(id); !still {
				saved, present := snapshot.Find(id)
				remove := s.fixture.Boundary == "before_commit" && before.Operation == "remove" && !present
				pause := s.fixture.Boundary == "before_pause_commit" && before.Operation == "pause" && present && saved.Paused
				resume := s.fixture.Boundary == "before_resume_commit" && before.Operation == "ensure" && present && !saved.Paused
				mtu := s.fixture.Boundary == "before_mtu_commit" && present && saved.Desired.MTU != s.fixture.Link.MTU
				if remove || pause || resume || mtu {
					// Actual host Verify completed; final desired State
					// has not been published.
					crashExactProcess()
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	snapshot, err := s.Store.Load(ctx)
	if err != nil {
		return err
	}
	op, ok := snapshot.FindLocalHostOperation(id)
	if ok && op.Phase == state.LocalHostIssuing {
		switch s.fixture.Boundary {
		case "before_effect":
			if op.EffectSequence == 0 {
				crashExactProcess()
			}
		case "during_first_effect":
			if op.EffectSequence == 1 && op.EffectActive {
				crashExactProcess()
			}
		case "after_first_effect":
			if op.EffectSequence == 1 && op.EffectsSettled() {
				crashExactProcess()
			}
		}
	}
	return nil
}

func localCrashRuntime(t *testing.T, root string, kind domain.Backend, store state.Store) (*app.Engine, backend.Backend) {
	t.Helper()
	// Use the actual native backend assembly (including production
	// tracking) without publishing a systemd restore unit on this fixture.
	opts, err := assembleRuntimeBackendOptions(root, kind)
	if err != nil {
		t.Fatal(err)
	}
	opts.stateStore = store
	engine, err := buildRuntimeEngine(*opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.backends) != 1 {
		t.Fatal("expected one canonical native backend")
	}
	return engine, opts.backends[0]
}

func loadLocalCrashState(t *testing.T, store state.Store) state.Snapshot {
	t.Helper()
	s, err := store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNativeLocalRecoveryProcessCrash(t *testing.T) {
	if os.Getenv("STL_NATIVE_LOCAL_CRASH_LAB") != "approved" {
		t.Skip("requires authorized disposable VM")
	}
	if os.Geteuid() != 0 {
		t.Fatal("fixture requires root")
	}
	boot, err := hostidentity.CurrentKernelBootID()
	if err != nil {
		t.Fatal("real initial host kernel boot witness required", err)
	}
	self, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self != host {
		t.Fatal("fixture must use the disposable VM's initial network namespace")
	}
	if child := os.Getenv("STL_NATIVE_LOCAL_CRASH_CHILD"); child != "" {
		var f localCrashFixture
		raw, err := os.ReadFile(child)
		if err != nil || json.Unmarshal(raw, &f) != nil || !filepath.IsAbs(f.Root) || f.Root == state.DefaultRoot || f.Link.Backend != domain.BackendL2TPv3 {
			t.Fatal("invalid child fixture")
		}
		store := state.NewFileStore(f.Root)
		e, _ := localCrashRuntime(t, f.Root, f.Link.Backend, localCrashStore{Store: store, fixture: f})
		if f.Boundary == "before_commit" {
			_, err = e.Remove(t.Context(), f.Link.ID)
		} else if f.Boundary == "before_pause_commit" {
			_, err = e.ActivateSaved(t.Context(), f.Link.ID, app.ActivationRequest{Action: "pause"})
		} else if f.Boundary == "before_resume_commit" {
			_, err = e.ActivateSaved(t.Context(), f.Link.ID, app.ActivationRequest{Action: "resume"})
		} else if f.Boundary == "before_mtu_commit" {
			_, err = e.SetMTU(t.Context(), f.Link.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1200})
		} else {
			_, err = e.Ensure(t.Context(), f.Link)
		}
		t.Fatalf("fixture did not reach process crash boundary: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	runner := linux.ExecRunner{}
	local, peer := netip.MustParseAddr("198.18.244.1"), netip.MustParseAddr("198.18.244.2")
	route, err := (linux.RouteResolver{Runner: runner}).Resolve(ctx, peer)
	if err != nil || route.Device != "stlcrashlab0" || route.Source != local {
		t.Fatalf("isolated fixture underlay unavailable: %+v %v", route, err)
	}
	makeLink := func(subnet string) domain.Link {
		id, err := domain.NewLinkID()
		if err != nil {
			t.Fatal(err)
		}
		return domain.Link{ID: id, Backend: domain.BackendL2TPv3, Encapsulation: domain.EncapNative,
			Underlay:  domain.Underlay{Local: local, Peer: peer},
			Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.254." + subnet + ".1/30"), Peer: netip.MustParsePrefix("10.254." + subnet + ".2/30")},
			MTU:       domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300}}
	}
	crash := func(root string, link domain.Link, boundary string) {
		t.Helper()
		raw, err := json.Marshal(localCrashFixture{root, link, boundary})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "fixture.json")
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, executable, "-test.run", "^TestNativeLocalRecoveryProcessCrash$", "-test.v")
		cmd.Env = append(os.Environ(), "STL_NATIVE_LOCAL_CRASH_CHILD="+p)
		output, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("child did not die: %v %s", err, output)
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || ctx.Err() != nil {
			t.Fatalf("unexpected child exit: %v %s", err, output)
		}
	}
	// First test a genuinely removed committed original, with another
	// independent Link on the same local underlay. The first death is after
	// real session/tunnel/firewall ACKs and Verify, but before State commit.
	root := t.TempDir()
	store := state.NewFileStore(root)
	e, impl := localCrashRuntime(t, root, domain.BackendL2TPv3, store)
	original, sibling := makeLink("241"), makeLink("242")
	ensure := func(link domain.Link) {
		t.Helper()
		if _, err := e.Ensure(ctx, link); err != nil {
			t.Fatal(err)
		}
	}
	ensure(original)
	ensure(sibling)
	before := loadLocalCrashState(t, store)
	prior, _ := before.Find(original.ID)
	siblingPrior, _ := before.Find(sibling.ID)
	siblingObservation, err := impl.(backend.LocalRecoveryObserver).ObserveLocalRecovery(ctx, sibling)
	if err != nil || siblingObservation.Vacant || siblingObservation.IfIndex <= 0 {
		t.Fatal("sibling original not observed", err)
	}
	crash(root, original, "before_commit")
	interrupted := loadLocalCrashState(t, store)
	op, ok := interrupted.FindLocalHostOperation(original.ID)
	if !ok || op.Operation != "remove" || op.HostBootID != boot || op.EffectProtocol != state.LocalNativeEffectsV1 ||
		op.EffectSequence < 2 || !op.EffectsSettled() || !op.MatchesPrior(prior, true) {
		t.Fatalf("real settled Remove witness missing: %+v", op)
	}
	observer := impl.(backend.LocalRecoveryObserver)
	vacant, err := observer.ObserveLocalRecovery(ctx, original)
	if err != nil || !vacant.Vacant {
		t.Fatal("real original kernel vacancy not proved", err)
	}
	e, impl = localCrashRuntime(t, root, domain.BackendL2TPv3, store)
	for i := 0; i < 2; i++ {
		if _, err := e.RestoreAll(ctx); err != nil {
			t.Fatal("same kernel restore after real SIGKILL", err)
		}
	}
	after := loadLocalCrashState(t, store)
	restored, ok := after.Find(original.ID)
	sameSibling, _ := after.Find(sibling.ID)
	if !ok || restored.Desired != prior.Desired || restored.ProviderIdentity.Incarnation != prior.ProviderIdentity.Incarnation ||
		!reflect.DeepEqual(sameSibling, siblingPrior) || len(after.LocalHostOperations) != 0 {
		t.Fatal("same-kernel restore did not retain original and sibling")
	}
	siblingNow, err := impl.(backend.LocalRecoveryObserver).ObserveLocalRecovery(ctx, sibling)
	if err != nil || siblingNow != siblingObservation {
		t.Fatal("sibling kernel generation changed", err)
	}
	t.Log("NATIVE_LOCAL_SIGKILL_COMMITTED_REMOVE_SAME_BOOT_RESTORE=PASS")

	// A verified completed Pause can leave the original generation
	// present while the saved intent is still active. No reboot or manual
	// deletion is needed; the ordinary Restore must restore that original.
	activation := impl.(backend.LocalActivationObserver)
	originalUp, err := activation.ObserveLocalActivation(ctx, original, restored.OwnedResources)
	if err != nil || originalUp.State != "up" || originalUp.IfIndex <= 0 {
		t.Fatal("original activation unavailable", err)
	}
	crash(root, original, "before_pause_commit")
	snapPause := loadLocalCrashState(t, store)
	pauseOp, ok := snapPause.FindLocalHostOperation(original.ID)
	if !ok || !pauseOp.RetainedOnly || !pauseOp.EffectsSettled() || pauseOp.PriorIfIndex != originalUp.IfIndex ||
		pauseOp.EffectStage != "local_admin" || !pauseOp.MatchesPrior(restored, true) {
		t.Fatalf("retained Pause receipt missing: %+v", pauseOp)
	}
	down, err := activation.ObserveLocalActivation(ctx, original, restored.OwnedResources)
	if err != nil || down.State != "down" || down.IfIndex != originalUp.IfIndex {
		t.Fatal("original Pause effect not observed", err)
	}
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal("retained original recovery", err)
	}
	current, err := activation.ObserveLocalActivation(ctx, original, restored.OwnedResources)
	if err != nil || current != originalUp {
		t.Fatal("original generation not restored", err)
	}
	postPause := loadLocalCrashState(t, store)
	previous, ok := postPause.Find(original.ID)
	siblingAfterPause, _ := postPause.Find(sibling.ID)
	if !ok || previous.Paused || previous.Desired != restored.Desired || previous.ProviderIdentity.Incarnation != restored.ProviderIdentity.Incarnation ||
		!reflect.DeepEqual(siblingAfterPause, siblingPrior) || len(postPause.LocalHostOperations) != 0 {
		t.Fatal("interrupted Pause altered committed intent")
	}
	siblingNow, err = impl.(backend.LocalRecoveryObserver).ObserveLocalRecovery(ctx, sibling)
	if err != nil || siblingNow != siblingObservation {
		t.Fatal("interrupted Pause changed independent sibling", err)
	}
	t.Log("NATIVE_LOCAL_SIGKILL_RETAINED_PAUSE_RECOVERY=PASS")

	// Persist an intentional Pause, then kill an uncommitted Resume.
	// Restore must not skip the still-running prior paused Link.
	if _, err := e.ActivateSaved(ctx, original.ID, app.ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	pausedSnap := loadLocalCrashState(t, store)
	paused, ok := pausedSnap.Find(original.ID)
	if !ok || !paused.Paused {
		t.Fatal("prior paused intent missing")
	}
	crash(root, original, "before_resume_commit")
	resumeSnap := loadLocalCrashState(t, store)
	resumeOp, ok := resumeSnap.FindLocalHostOperation(original.ID)
	if !ok || !resumeOp.RetainedOnly || !resumeOp.EffectsSettled() || !resumeOp.MatchesPrior(paused, true) {
		t.Fatalf("retained Resume receipt missing: %+v", resumeOp)
	}
	running, err := activation.ObserveLocalActivation(ctx, original, paused.OwnedResources)
	if err != nil || running != originalUp {
		t.Fatal("interrupted Resume did not activate original", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := e.RestoreAll(ctx); err != nil {
			t.Fatal("paused original recovery", err)
		}
	}
	down, err = activation.ObserveLocalActivation(ctx, original, paused.OwnedResources)
	recoveredPaused := loadLocalCrashState(t, store)
	actualPaused, ok := recoveredPaused.Find(original.ID)
	if err != nil || !ok || down.State != "down" || down.IfIndex != originalUp.IfIndex ||
		!reflect.DeepEqual(actualPaused, paused) || len(recoveredPaused.LocalHostOperations) != 0 {
		t.Fatal("uncommitted Resume was not reverted", err)
	}
	t.Log("NATIVE_LOCAL_SIGKILL_RETAINED_RESUME_REVERTS_TO_PAUSE=PASS")

	// Managed tuning can change on a retained paused interface without
	// a topology transition. The canonical old policy must be restored.
	crash(root, original, "before_mtu_commit")
	tuneSnap := loadLocalCrashState(t, store)
	tuneOp, ok := tuneSnap.FindLocalHostOperation(original.ID)
	if !ok || !tuneOp.RetainedOnly || !tuneOp.EffectsSettled() || tuneOp.EffectStage != "local_mtu" ||
		tuneOp.Intent.MTU.Bytes != 1200 || !tuneOp.MatchesPrior(paused, true) {
		t.Fatalf("paused tuning receipt missing: %+v", tuneOp)
	}
	name, err := l2tp.InterfaceName(original.ID)
	if err != nil {
		t.Fatal(err)
	}
	actualIndex, actualMTU, err := realL2TPInterfaceMTU(ctx, runner, name)
	if err != nil || actualIndex != originalUp.IfIndex || actualMTU != 1200 {
		t.Fatal("interrupted MTU effect not observed", err)
	}
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal("paused managed MTU recovery", err)
	}
	actualIndex, actualMTU, err = realL2TPInterfaceMTU(ctx, runner, name)
	finalPaused := loadLocalCrashState(t, store)
	actualPaused, ok = finalPaused.Find(original.ID)
	down, activationErr := activation.ObserveLocalActivation(ctx, original, paused.OwnedResources)
	if err != nil || activationErr != nil || !ok || !reflect.DeepEqual(actualPaused, paused) || len(finalPaused.LocalHostOperations) != 0 ||
		actualMTU != paused.Desired.MTU.Bytes || actualIndex != originalUp.IfIndex || down.State != "down" || down.IfIndex != originalUp.IfIndex {
		t.Fatalf("paused tuning did not recover: mtu=%d index=%d activation=%+v errors=%v/%v", actualMTU, actualIndex, down, err, activationErr)
	}
	siblingNow, err = impl.(backend.LocalRecoveryObserver).ObserveLocalRecovery(ctx, sibling)
	if err != nil || siblingNow != siblingObservation {
		t.Fatal("paused recovery changed independent sibling", err)
	}
	t.Log("NATIVE_LOCAL_SIGKILL_RETAINED_PAUSED_MTU_RECOVERY=PASS")
	if _, err := e.ActivateSaved(ctx, original.ID, app.ActivationRequest{Action: "resume"}); err != nil {
		t.Fatal(err)
	}

	// Before any native dispatch the durable issuing record is
	// undispatched. Recovery must not publish a new uncommitted Link.
	uncommitted := makeLink("243")
	crash(root, uncommitted, "before_effect")
	pending, ok := loadLocalCrashState(t, store).FindLocalHostOperation(uncommitted.ID)
	if !ok || !pending.EffectsSettled() || pending.EffectSequence != 0 {
		t.Fatal("undispatched record missing")
	}
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	snap := loadLocalCrashState(t, store)
	if _, ok := snap.Find(uncommitted.ID); ok || len(snap.LocalHostOperations) != 0 {
		t.Fatal("undispatched creation replayed")
	}
	t.Log("NATIVE_LOCAL_SIGKILL_BEFORE_DISPATCH_NO_REPLAY=PASS")

	// Clean the two committed fixture Links through the canonical Engine.
	for _, link := range []domain.Link{original, sibling} {
		if _, err := e.Remove(ctx, link.ID); err != nil {
			t.Fatal("fixture owned cleanup", err)
		}
	}
	// The first L2TP effect creates only the tunnel. Its durable ACK is
	// not an independent generation claim on a live tunnel. Preserve it;
	// fixture owner cleanup below is allowed only for this generated test
	// tunnel on the dedicated VM, never a product recovery bypass.
	partial := makeLink("244")
	crash(root, partial, "after_first_effect")
	snap = loadLocalCrashState(t, store)
	op, ok = snap.FindLocalHostOperation(partial.ID)
	if !ok || op.EffectStage != "l2tp_kernel" || op.EffectSequence != 1 || !op.EffectsSettled() {
		t.Fatal("first native effect ACK missing")
	}
	if _, err := e.RestoreAll(ctx); err == nil {
		t.Fatal("live partial tunnel was silently adopted or deleted")
	}
	// The fixture is isolated; establish that the exact single newly
	// created tunnel has no session and no interface. No foreign resources
	// are eligible for deletion. This cleanup is test-only.
	tunnels, err := runner.Run(ctx, "ip", "-json", "l2tp", "show", "tunnel")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		TunnelID uint32 `json:"tunnel_id"`
		Local    string `json:"local"`
		Peer     string `json:"peer"`
	}
	if json.Unmarshal(tunnels.Stdout, &rows) != nil || len(rows) != 1 || rows[0].TunnelID == 0 || rows[0].Local != local.String() || rows[0].Peer != peer.String() {
		t.Fatalf("unverified fixture tunnel: %s", tunnels.Stdout)
	}
	// Verify the exact deterministic resource claim is in the original
	// test journal, not inferred just from this live inventory.
	claimFound := false
	for _, claim := range op.Resources {
		if claim.Kind == domain.ResourceBackendID && claim.Key == fmt.Sprintf("l2tpv3/tunnel/%d", rows[0].TunnelID) {
			claimFound = true
		}
	}
	if !claimFound {
		t.Fatalf("fixture tunnel not in original claims: %+v", op.Resources)
	}
	sessions, err := runner.Run(ctx, "ip", "-json", "l2tp", "show", "session")
	if err != nil || strings.TrimSpace(string(sessions.Stdout)) != "[]" {
		t.Fatal("unexpected fixture session")
	}
	if _, err := runner.Run(ctx, "ip", "l2tp", "del", "tunnel", "tunnel_id", fmt.Sprint(rows[0].TunnelID)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal("settled partial effect with independently established vacancy", err)
	}
	if len(loadLocalCrashState(t, store).LocalHostOperations) != 0 {
		t.Fatal("vacant partial journal retained")
	}
	t.Log("NATIVE_LOCAL_SIGKILL_AFTER_ACK_LIVE_PRESERVED_THEN_VACANCY_RECOVERED=PASS")

	// Last, an interrupted issuing call lacks ACK evidence even though
	// this exact fixture knows it died before dispatch. The product must
	// retain that ambiguity and never infer a free resource from it.
	ambiguous := makeLink("245")
	crash(root, ambiguous, "during_first_effect")
	snap = loadLocalCrashState(t, store)
	op, ok = snap.FindLocalHostOperation(ambiguous.ID)
	if !ok || !op.EffectActive || op.EffectsSettled() {
		t.Fatal("in-flight witness missing")
	}
	if _, err := e.RestoreAll(ctx); err == nil {
		t.Fatal("ambiguous dispatch silently settled")
	}
	vacant, err = impl.(backend.LocalRecoveryObserver).ObserveLocalRecovery(ctx, ambiguous)
	if err != nil || !vacant.Vacant {
		t.Fatal("fixture must be actually vacant", err)
	}
	if len(loadLocalCrashState(t, store).LocalHostOperations) != 1 {
		t.Fatal("unresolved evidence lost")
	}
	t.Log("NATIVE_LOCAL_SIGKILL_UNACKNOWLEDGED_VACANCY_PRESERVED=PASS")
}
