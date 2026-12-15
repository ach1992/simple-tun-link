//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	l2tp "github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/managedmtu"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"golang.org/x/sys/unix"
)

// Inject a failure only after an actual successful kernel operation.
// This runner cannot manufacture successful kernel calls.
type l2tpPostEffectRunner struct {
	linux.Runner
	command          string
	readAfterSession string
	sessionAdded     bool
	injected         bool
	effects          *nativeCompensationEffects
}

func (r *l2tpPostEffectRunner) Run(ctx context.Context, binary string, args ...string) (linux.CommandResult, error) {
	out, err := r.Runner.Run(ctx, binary, args...)
	if err == nil && strings.HasPrefix(strings.Join(args, " "), "l2tp add session ") {
		r.sessionAdded = true
	}
	if err == nil && r.sessionAdded && !r.injected && r.readAfterSession != "" &&
		strings.HasPrefix(strings.Join(args, " "), r.readAfterSession) {
		r.injected = true
		return out, errors.New("injected L2TPv3 post-session inspection error")
	}
	if err == nil && r.effects != nil && strings.HasPrefix(strings.Join(args, " "), "l2tp del session") {
		r.effects.deletes++
	}
	if err == nil && r.command != "" && !r.injected &&
		strings.HasPrefix(strings.Join(args, " "), r.command) {
		r.injected = true
		return out, errors.New("injected post-effect L2TPv3 kernel delete error")
	}
	return out, err
}

// This real-kernel fault-injection wrapper must preserve capture-time
// limits on read-only address inventory. Faults are scoped to Run above.
func (r *l2tpPostEffectRunner) RunBounded(ctx context.Context, limits linux.CaptureLimits, binary string, args ...string) (linux.CommandResult, error) {
	bounded, ok := r.Runner.(linux.BoundedRunner)
	if !ok {
		return linux.CommandResult{}, errors.New("L2TPv3 test runner has no bounded capture")
	}
	return bounded.RunBounded(ctx, limits, binary, args...)
}

func realL2TPInterfaceMTU(ctx context.Context, runner linux.Runner, name string) (index, mtu int, err error) {
	result, err := runner.Run(ctx, "ip", "-json", "link", "show", "dev", name)
	if err != nil {
		return 0, 0, err
	}
	var rows []struct {
		IfIndex int
		MTU     int
	}
	if err = json.Unmarshal(result.Stdout, &rows); err != nil || len(rows) != 1 {
		return 0, 0, errors.New("cannot verify exact Linux L2TPv3 interface MTU")
	}
	return rows[0].IfIndex, rows[0].MTU, nil
}

// TestL2TPv3NetnsE2E is an explicit privileged, two-netns real-Linux
// acceptance entrypoint; ordinary go test never applies host resources.
func TestL2TPv3NetnsE2E(t *testing.T) {
	if os.Getenv("STL_L2TPV3_NETNS_E2E") != "approved" {
		t.Skip("requires isolated disposable root network namespaces")
	}
	role := os.Getenv("STL_L2TPV3_E2E_ROLE")
	action := os.Getenv("STL_L2TPV3_E2E_ACTION")
	root := os.Getenv("STL_L2TPV3_E2E_STATE_ROOT")
	if (role != "a" && role != "b") || root == "" {
		t.Fatal("role or isolated state directory unavailable")
	}
	link := domain.Link{
		ID: "lnk_1234567890abcdef1234567890abcdef", Backend: domain.BackendL2TPv3, Encapsulation: domain.EncapNative,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("198.18.115.1"), Peer: netip.MustParseAddr("198.18.115.2")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.253.115.1/30"), Peer: netip.MustParsePrefix("10.253.115.2/30")},
		MTU:       domain.MTUPolicy{Mode: domain.MTUAuto},
	}
	// The secondary Link shares the SAME public underlay with the primary.
	// It must remain usable after the primary Link is removed.
	switch os.Getenv("STL_L2TPV3_E2E_SLOT") {
	case "", "primary":
	case "secondary":
		link.ID = "lnk_abcdefabcdefabcdefabcdefabcdefab"
		link.Addresses = domain.LinkAddresses{
			Local: netip.MustParsePrefix("10.253.116.1/30"),
			Peer:  netip.MustParsePrefix("10.253.116.2/30"),
		}
	default:
		t.Fatal("unrecognized L2TPv3 test Link slot")
	}
	if role == "b" {
		link = pairing.Invert(link)
	}
	if action == "compensate-session" || action == "compensate-tunnel" {
		link.MTU = domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300}
	}
	var effects nativeCompensationEffects
	faultRunner := &l2tpPostEffectRunner{Runner: linux.ExecRunner{}, effects: &effects}
	upFault := action == "absent-resume-ack-before" || action == "absent-resume-ack-after"
	setUp := func(ctx context.Context, ix int) error {
		if upFault && action == "absent-resume-ack-before" {
			return errors.New("injected pre-effect up ACK")
		}
		if err := effects.setUp(ctx, ix); err != nil {
			return err
		}
		if upFault {
			return errors.New("injected post-effect up ACK")
		}
		return nil
	}
	var runner linux.Runner = faultRunner
	if action == "cold-remove" {
		// Exercise actual local kernel evidence, not the fault-injection runner.
		runner = linux.ExecRunner{}
	}
	locks := state.NewLockManager(root)
	b, err := l2tp.New(l2tp.Options{Runner: runner, Routes: linux.RouteResolver{Runner: runner},
		Firewall:   linux.IPTablesFirewall{Runner: runner, Locks: locks},
		Collisions: linux.CollisionInspector{Snapshotter: linux.HostSnapshotter{Runner: runner}},
		SetUp:      setUp, SetAdmin: effects.setAdmin})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := app.New(reg, state.NewFileStore(root), locks)
	if err != nil {
		t.Fatal(err)
	}
	manager := managedmtu.HostMTUManager{Runner: runner, SetByIndex: linux.SetLinkMTUByIndex}
	engine.SetMTUManager(manager)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	switch action {
	case "ensure":
		res, err := engine.Ensure(ctx, link)
		if err != nil {
			t.Fatalf("real Linux L2TPv3 Ensure: %v", err)
		}
		t.Logf("L2TPV3_NETNS_ENSURE_OK role=%s changed=%t", role, res.Changed)
	case "create-address-inspect-fail", "create-neighbor-inspect-fail":
		store := state.NewFileStore(root)
		before, err := store.Load(ctx)
		if err != nil || len(before.Links) != 1 {
			t.Fatalf("expected one healthy committed sibling: %v", err)
		}
		if _, found := before.Find(link.ID); found {
			t.Fatal("fault target is already committed")
		}
		primary := before.Links[0]
		name, err := l2tp.InterfaceName(link.ID)
		if err != nil {
			t.Fatal(err)
		}
		inventory := func(kind string) []byte {
			t.Helper()
			res, err := runner.Run(ctx, "ip", "-json", "l2tp", "show", kind)
			if err != nil {
				t.Fatal(err)
			}
			var rows []map[string]any
			if err := json.Unmarshal(res.Stdout, &rows); err != nil || len(rows) != 1 {
				t.Fatalf("expected only the sibling %s: %s (%v)", kind, res.Stdout, err)
			}
			raw, err := json.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		tunnels, sessions := inventory("tunnel"), inventory("session")
		if action == "create-address-inspect-fail" {
			faultRunner.readAfterSession = "-json address show dev " + name
		} else {
			faultRunner.readAfterSession = "-json neigh show dev " + name
		}
		_, err = engine.Ensure(ctx, link)
		proof := stlerr.EvidenceOf(err)
		if err == nil || !faultRunner.injected || proof == nil || proof.Stage != "apply" ||
			proof.Rollback != "completed_unverified" || effects.deletes != 1 {
			t.Fatalf("post-session fault not compensated: %v %+v injected=%t deletes=%d", err, proof, faultRunner.injected, effects.deletes)
		}
		after, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		oldState, err := json.Marshal(before)
		if err != nil {
			t.Fatal(err)
		}
		newState, err := json.Marshal(after)
		if err != nil || !bytes.Equal(oldState, newState) {
			t.Fatal("failed secondary creation changed committed State")
		}
		if err := linux.VerifyLocalInterfaceVacancy(ctx, runner, "ip", name, link.ID, 0); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(tunnels, inventory("tunnel")) || !bytes.Equal(sessions, inventory("session")) {
			t.Fatal("failed secondary creation changed sibling kernel identity")
		}
		if _, err := b.Verify(ctx, backend.Request{Operation: backend.OperationEnsure, Link: primary.Desired}); err != nil {
			t.Fatalf("sibling backend/firewall ownership changed: %v", err)
		}
		t.Logf("L2TPV3_FAILED_SECONDARY_CREATE_CLEAN_PASS action=%s", action)
	case "exclusive-neighbor":
		observed, err := b.DiagnosticState(ctx, link)
		if err != nil || observed.IfIndex <= 0 {
			t.Fatalf("cannot identify original interface: %+v %v", observed, err)
		}
		// A competing exclusive Add must not replace the already owned peer
		// neighbor. The same kernel netlink primitive is used in production.
		err = linux.AddPermanentIPv4NeighborByIndex(ctx, observed.IfIndex,
			link.Addresses.Peer.Addr(), "02:ae:01:02:03:04")
		if !errors.Is(err, unix.EEXIST) {
			t.Fatalf("kernel neighbor did not refuse an occupied peer: %v", err)
		}
		result, err := engine.Ensure(ctx, link)
		if err != nil || result.Changed {
			t.Fatalf("exclusive add changed existing L2TPv3 neighbor/Link: %+v %v", result, err)
		}
		t.Logf("L2TPV3_KERNEL_NEIGHBOR_EXCLUSIVE_PASS role=%s", role)
	case "restore":
		res, err := engine.RestoreAll(ctx)
		if err != nil || len(res) != 1 || !res[0].Changed {
			t.Fatalf("real kernel Link cold restore: %+v %v", res, err)
		}
		t.Logf("L2TPV3_NETNS_RESTORE_OK role=%s", role)
	case "check":
		observed, err := b.DiagnosticState(ctx, link)
		if err != nil || observed.IfIndex <= 0 {
			t.Fatalf("real kernel L2TPv3 status: %+v %v", observed, err)
		}
		t.Logf("L2TPV3_NETNS_STATUS_OK role=%s %+v", role, observed)
	case "cold-remove":
		store := state.NewFileStore(root)
		before, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := before.Find(link.ID); !ok {
			t.Fatal("cold-remove requires a committed Link")
		}
		if _, err := runner.Run(ctx, "ip", "-json", "l2tp", "show", "tunnel"); err == nil {
			t.Fatal("cold-remove requires actual unavailable L2TP inventory")
		}
		if !linux.LocalKernelFamilyInactive(ctx, runner, "l2tp_core") {
			t.Fatal("actual kernel-family vacancy cannot be proven")
		}
		res, err := engine.Remove(ctx, link.ID)
		if err != nil || !res.Removed {
			t.Fatalf("real Linux L2TPv3 cold Remove: %+v %v", res, err)
		}
		after, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := after.Find(link.ID); ok {
			t.Fatal("cold-remove left a committed Link")
		}
		if len(after.Links) != len(before.Links)-1 {
			t.Fatal("cold-remove changed unrelated State")
		}
		t.Logf("L2TPV3_NETNS_COLD_REMOVE_OK role=%s", role)
	case "remove":
		res, err := engine.Remove(ctx, link.ID)
		if err != nil || !res.Changed {
			t.Fatalf("real kernel L2TPv3 Remove: %+v %v", res, err)
		}
		t.Logf("L2TPV3_NETNS_REMOVE_OK role=%s", role)
	case "pause", "pause-again", "resume", "restart", "resume-absent":
		store := state.NewFileStore(root)
		before, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		original, found := before.Find(link.ID)
		if !found {
			t.Fatal("missing committed lifecycle fixture")
		}
		seen, err := b.ObserveLocalActivation(ctx, original.Desired, original.OwnedResources)
		if err != nil {
			t.Fatal(err)
		}
		op := action
		if action == "pause-again" {
			op = "pause"
		}
		if action == "resume-absent" {
			op = "resume"
		}
		wantState, wantDesired := "up", "active"
		if op == "pause" {
			wantState, wantDesired = "down", "paused"
		}
		opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}, mtuManager: manager}
		var out, errOut bytes.Buffer
		code := runWithRuntimeInput([]string{"link", op, string(link.ID), "--confirm", string(link.ID), "--json"}, bytes.NewReader(nil), &out, &errOut, opts)
		var response map[string]any
		if code != 0 || json.Unmarshal(out.Bytes(), &response) != nil {
			t.Fatalf("lifecycle failed: %d %s %s", code, out.String(), errOut.String())
		}
		a, ok := response["local_activation"].(map[string]any)
		if !ok || a["state"] != wantState || response["desired_lifecycle"] != wantDesired || response["changed"] != (action != "pause-again") || response["desired_changed"] != (original.Paused != (op == "pause")) {
			t.Fatalf("wrong lifecycle result: %s", out.String())
		}
		after, err := store.Load(ctx)
		saved, found := after.Find(link.ID)
		if err != nil || !found || saved.Paused != (op == "pause") || saved.Desired != original.Desired || !slices.Equal(saved.OwnedResources, original.OwnedResources) {
			t.Fatal("durable intent/claims changed unexpectedly")
		}
		now, err := b.ObserveLocalActivation(ctx, saved.Desired, saved.OwnedResources)
		if err != nil || now.State != wantState || now.IfIndex <= 0 || (action != "resume-absent" && now.IfIndex != seen.IfIndex) || (action == "resume-absent" && seen.State != "absent") {
			t.Fatalf("generation/state: prior=%+v after=%+v err=%v", seen, now, err)
		}
		t.Logf("L2TPV3_LIFECYCLE_PASS action=%s prior=%s/%d after=%s/%d", action, seen.State, seen.IfIndex, now.State, now.IfIndex)
	case "paused-status", "paused-absent-status":
		want := "down"
		if action == "paused-absent-status" {
			want = "absent"
		}
		code, out, errText := readCLI(t, root, []backend.Backend{b}, "link", "status", string(link.ID), "--json")
		var status linkStatusResponse
		if code != 0 || errText != "" || json.Unmarshal([]byte(out), &status) != nil || status.Link.DesiredLifecycle != "paused" || status.InterfaceVerified || status.Connectivity != "not_measured" || status.LocalActivation == nil || status.LocalActivation.State != want {
			t.Fatalf("paused status: %d %s %s", code, out, errText)
		}
	case "active-down-status", "active-absent-status":
		code, out, errText := readCLI(t, root, []backend.Backend{b}, "link", "status", string(link.ID), "--json")
		verifyNativeActiveDriftStatus(t, root, link.ID, action, code, out, errText)
	case "restore-skip":
		store := state.NewFileStore(root)
		before, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rec, found := before.Find(link.ID)
		if !found || !rec.Paused {
			t.Fatal("missing paused intent")
		}
		prior, err := b.ObserveLocalActivation(ctx, rec.Desired, rec.OwnedResources)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = engine.RestoreAll(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err = engine.Ensure(ctx, rec.Desired); err == nil {
			t.Fatal("ordinary Ensure activated paused link")
		}
		if _, err = engine.Repair(ctx, link.ID, nil); err == nil {
			t.Fatal("ordinary Repair activated paused link")
		}
		if _, err = engine.SetMTU(ctx, link.ID, nil, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300}); err != nil {
			t.Fatal(err)
		}
		saved, err := store.Load(ctx)
		edited, found := saved.Find(link.ID)
		if err != nil || !found || !edited.Paused || edited.Desired.MTU.Bytes != 1300 {
			t.Fatalf("paused MTU edit lost saved intent: %v", err)
		}
		// Preserve the fixture's original policy for the remaining lifecycle.
		if rec.Desired.MTU != edited.Desired.MTU {
			policy := rec.Desired.MTU
			if policy.Mode == domain.MTUUnmanaged {
				policy.Mode = domain.MTUUnmanagedExplicit
			}
			if _, err := engine.SetMTU(ctx, link.ID, nil, policy); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "restart"}); err == nil {
			t.Fatal("restart activated paused link")
		}
		after, err := b.ObserveLocalActivation(ctx, rec.Desired, rec.OwnedResources)
		if err != nil || after != prior {
			t.Fatalf("paused restore changed generation/state: %+v -> %+v %v", prior, after, err)
		}
	case "queue-tuning":
		qualifyNativeTXQueue(t, root, link.ID, b)
	case "paused-remove-commit-fail":
		name, err := l2tp.InterfaceName(link.ID)
		if err != nil {
			t.Fatal(err)
		}
		ix, _, err := realL2TPInterfaceMTU(ctx, runner, name)
		if err != nil {
			t.Fatal(err)
		}
		if err = linux.SetLinkMTUByIndex(ctx, ix, 1337); err != nil {
			t.Fatal(err)
		}
		verifyNativePausedRemoveCompensation(t, root, link.ID, b, locks, &effects)
	case "absent-resume-ack-before", "absent-resume-ack-after", "pause-commit-fail", "resume-commit-fail":
		store := state.NewFileStore(root)
		before, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		original, found := before.Find(link.ID)
		if !found {
			t.Fatal("missing committed fixture")
		}
		prior, err := b.ObserveLocalActivation(ctx, original.Desired, original.OwnedResources)
		if err != nil {
			t.Fatal(err)
		}
		op := "resume"
		if action == "pause-commit-fail" {
			op = "pause"
		}
		if upFault {
			if prior.State != "absent" || !original.Paused {
				t.Fatal("missing absent paused fixture")
			}
		} else {
			engine, err = app.New(reg, &backendtest.PrePublicationFailureStore{Store: store, Reject: true}, locks)
			if err != nil {
				t.Fatal(err)
			}
			engine.SetMTUManager(manager)
		}
		_, err = engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: op})
		proof := stlerr.EvidenceOf(err)
		stage, desired := "state_commit", "prior_verified"
		if upFault {
			stage, desired = "apply", "no_commit_attempted"
		}
		if err == nil || proof == nil || proof.Stage != stage || proof.Rollback != "completed_unverified" || proof.DesiredState != desired {
			t.Fatalf("unexpected fault outcome: %v %+v", err, proof)
		}
		after, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		saved, found := after.Find(link.ID)
		if !found || saved.Paused != original.Paused || saved.Desired != original.Desired || !slices.Equal(saved.OwnedResources, original.OwnedResources) {
			t.Fatal("fault changed committed intent")
		}
		seen, err := b.ObserveLocalActivation(ctx, saved.Desired, saved.OwnedResources)
		if err != nil || seen != prior {
			t.Fatalf("fault compensation changed generation/state: %+v -> %+v %v", prior, seen, err)
		}
		if upFault {
			wantWrites := 0
			if action == "absent-resume-ack-after" {
				wantWrites = 1
			}
			if effects.deletes != 1 || effects.upWrites != wantWrites {
				t.Fatalf("unexpected actual kernel mutations: %+v", effects)
			}
		}
		t.Logf("L2TPV3_LIFECYCLE_COMPENSATION_PASS action=%s state=%s", action, seen.State)
	case "compensate-session", "compensate-tunnel":
		// A fresh committed manual-MTU Link in this isolated namespace.
		// The injected error happens AFTER the actual destructive kernel
		// operation, so the replacement l2tpeth cannot inherit the old MTU.
		if _, err := engine.Ensure(ctx, link); err != nil {
			t.Fatalf("manual MTU Ensure before injection: %v", err)
		}
		name, err := l2tp.InterfaceName(link.ID)
		if err != nil {
			t.Fatal(err)
		}
		firstIndex, firstMTU, err := realL2TPInterfaceMTU(ctx, runner, name)
		if err != nil || firstMTU != 1300 {
			t.Fatalf("original kernel managed MTU missing: index=%d mtu=%d err=%v", firstIndex, firstMTU, err)
		}
		if action == "compensate-session" {
			faultRunner.command = "l2tp del session"
		} else {
			faultRunner.command = "l2tp del tunnel"
		}
		_, err = engine.Remove(ctx, link.ID)
		proof := stlerr.EvidenceOf(err)
		if err == nil || !faultRunner.injected || proof == nil ||
			proof.Stage != "apply" || proof.Rollback != "completed_unverified" {
			t.Fatalf("real kernel post-delete compensation failed: %v %+v injected=%t", err, proof, faultRunner.injected)
		}
		secondIndex, secondMTU, err := realL2TPInterfaceMTU(ctx, runner, name)
		if err != nil || secondIndex == firstIndex || secondMTU != firstMTU {
			t.Fatalf("real recreated L2TPv3 did not restore exact manual MTU: old=%d/%d new=%d/%d err=%v", firstIndex, firstMTU, secondIndex, secondMTU, err)
		}
		if _, err := b.Verify(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link}); err != nil {
			t.Fatalf("real restored backend/firewall ownership unavailable: %v", err)
		}
		snap, err := state.NewFileStore(root).Load(ctx)
		rec, found := snap.Find(link.ID)
		if err != nil || !found || rec.Desired.MTU != link.MTU {
			t.Fatalf("real committed State lost on compensated Remove: %v %+v", err, rec)
		}
		if _, err := engine.Remove(ctx, link.ID); err != nil {
			t.Fatalf("normal real kernel cleanup after injected error: %v", err)
		}
		snap, err = state.NewFileStore(root).Load(ctx)
		if err != nil || len(snap.Links) != 0 {
			t.Fatalf("real cleanup retained committed State: %v %+v", err, snap.Links)
		}
		t.Logf("L2TPV3_REAL_KERNEL_MANUAL_MTU_REMOVE_COMPENSATION_PASS action=%s", action)
	default:
		t.Fatalf("invalid gated action %q", action)
	}
}
