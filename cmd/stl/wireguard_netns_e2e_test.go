//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/managedmtu"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Explicit opt-in REAL kernel acceptance using two disposable veth-backed
// netns only. No mutation may run in the init namespace; every allowed path,
// address and ID belongs to the purpose-built runner fixture. No real keys or
// Setup Links are printed. Normal Go CI compiles but skips this test.
func TestWireGuardNetnsE2E(t *testing.T) {
	if os.Getenv("STL_WG_NETNS_E2E") != "1" {
		t.Skip("privileged WG two-peer acceptance: scripts/e2e/wireguard-netns.sh")
	}
	if os.Geteuid() != 0 {
		t.Fatal("refusing non-root WireGuard E2E")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self == init {
		t.Fatal("refusing WireGuard mutation outside disposable netns")
	}
	root := os.Getenv("STL_WG_E2E_STATE_ROOT")
	crossMode := os.Getenv("STL_WG_CROSS_E2E") == "1"
	fixtureDir := filepath.Base(filepath.Dir(root))
	allowedFixture := strings.HasPrefix(fixtureDir, "stl-wg-e2e.")
	if crossMode {
		allowedFixture = strings.HasPrefix(fixtureDir, "stl-gre-e2e.")
	}
	if root != filepath.Clean(root) || filepath.Dir(filepath.Dir(root)) != "/tmp" ||
		!allowedFixture || (filepath.Base(root) != "a" && filepath.Base(root) != "b") {
		t.Fatal("refusing non-disposable credential root")
	}
	testID := domain.LinkID("lnk_88888888888888888888888888888888")
	routed := os.Getenv("STL_WG_ROUTED_E2E") == "1"
	if routed {
		if crossMode {
			t.Fatal("routed fixture belongs to independent WG namespaces")
		}
		testID = domain.LinkID("lnk_99999999999999999999999999999999")
	}
	runner := linux.ExecRunner{}
	locks := state.NewLockManager(root)
	keys, err := wgbackend.NewKeyStore(root)
	if err != nil {
		t.Fatal(err)
	}
	action := os.Getenv("STL_WG_E2E_ACTION")
	var effects nativeCompensationEffects
	setUp := effects.setUp
	injected := false
	upObserved := false
	if action == "paused-absent-resume-ack-after" || action == "paused-absent-resume-ack-before" {
		if !crossMode || filepath.Base(root) != "a" {
			t.Fatal("activation ACK injection requires the existing cross-backend sender fixture")
		}
		setUp = func(ctx context.Context, index int) error {
			if action == "paused-absent-resume-ack-after" {
				if err := effects.setUp(ctx, index); err != nil {
					return err
				}
				// Attest the actual indexed kernel effect before simulating
				// acknowledgement loss. Do not synthesize an UP observation.
				name, _ := wgbackend.InterfaceName(testID)
				raw, err := runner.Run(ctx, "ip", "-json", "link", "show", "dev", name)
				var rows []struct {
					IfIndex int      `json:"ifindex"`
					Flags   []string `json:"flags"`
				}
				if err != nil || json.Unmarshal(raw.Stdout, &rows) != nil || len(rows) != 1 || rows[0].IfIndex != index || !slices.Contains(rows[0].Flags, "UP") {
					return errors.New("actual native activation effect not witnessed")
				}
				upObserved = true
			}
			injected = true
			return errors.New("synthetic native creation activation ACK failure")
		}
	}
	backendWG, err := wgbackend.New(wgbackend.Options{Runner: runner, Routes: linux.RouteResolver{Runner: runner},
		Firewall:   linux.IPTablesFirewall{Runner: runner, Locks: locks},
		Collisions: linux.CollisionInspector{Snapshotter: linux.HostSnapshotter{Runner: runner}}, Keys: keys, SetUp: setUp, SetAdmin: effects.setAdmin, DeleteLink: effects.deleteLink})
	if err != nil {
		t.Fatal(err)
	}
	gre, err := grebackend.New(grebackend.Options{
		Runner: runner, Routes: linux.RouteResolver{Runner: runner},
		Firewall:   linux.IPTablesFirewall{Runner: runner, Locks: locks},
		Collisions: linux.CollisionInspector{Snapshotter: linux.HostSnapshotter{Runner: runner}},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{backendWG, gre}, probeRunner: runner, mtuManager: managedmtu.HostMTUManager{Runner: runner, SetByIndex: linux.SetLinkMTUByIndex}}
	handoff := filepath.Join(filepath.Dir(root), "a", "receiver.stl")
	if routed {
		handoff = filepath.Join(filepath.Dir(root), "a", "routed-receiver.stl")
	}
	call := func(args []string, input []byte) map[string]any {
		t.Helper()
		var out, errOut bytes.Buffer
		result := runWithRuntimeInput(args, bytes.NewReader(input), &out, &errOut, opts)
		if result != 0 || errOut.Len() > 0 {
			// Never print input, private key, Setup Link or source-sensitive stdout.
			t.Fatalf("WG E2E action %q returned exit=%d stderr-present=%t", args[1], result, errOut.Len() > 0)
		}
		var obj map[string]any
		if err := json.Unmarshal(out.Bytes(), &obj); err != nil {
			t.Fatalf("WG E2E invalid redacted JSON action=%s", args[1])
		}
		if obj["schema_version"] != float64(1) {
			t.Fatalf("WG E2E wrong machine schema action=%s", args[1])
		}
		return obj
	}
	readHandoff := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(handoff)
		if err != nil {
			t.Fatal("protected sender handoff unavailable", err)
		}
		return raw
	}
	switch action {
	case "create":
		if filepath.Base(root) != "a" {
			t.Fatal("sender Create requires a namespace")
		}
		request := wireGuardSenderRequestV1{SchemaVersion: 1, LinkID: testID,
			Underlay:   desiredUnderlayV1{Local: mustWGAddr(t, "192.0.2.10"), Peer: mustWGAddr(t, "192.0.2.11")},
			Addresses:  desiredLinkAddressesV1{Local: mustWGPrefix(t, "10.83.10.0/31"), Peer: mustWGPrefix(t, "10.83.10.1/31")},
			ListenPort: 51871, PeerPort: 51872, LocalKeepalive: 25, PeerKeepalive: 25}
		var publicRequest []byte
		var err error
		if routed {
			request.SchemaVersion = 3
			request.Addresses = desiredLinkAddressesV1{Local: mustWGPrefix(t, "10.83.11.0/31"), Peer: mustWGPrefix(t, "10.83.11.1/31")}
			request.ListenPort, request.PeerPort = 51873, 51874
			local, err := domain.NewIPv4PrefixSet([]string{"198.18.31.1/32", "198.18.32.1/32"})
			if err != nil {
				t.Fatal(err)
			}
			peer, err := domain.NewIPv4PrefixSet([]string{"198.18.31.2/32", "198.18.32.2/32"})
			if err != nil {
				t.Fatal(err)
			}
			publicRequest, err = json.Marshal(wireGuardSenderRequestV3{wireGuardSenderRequestV2: wireGuardSenderRequestV2{wireGuardSenderRequestV1: request}, Routing: domain.WireGuardRouting{Local: local, Peer: peer}})
			if err != nil {
				t.Fatal(err)
			}
		} else {
			publicRequest, err = json.Marshal(request)
		}
		if err != nil {
			t.Fatal(err)
		}
		createArgs := []string{"link", "create-wireguard", "--stdin", "--output", handoff, "--json"}
		if routed {
			createArgs = append(createArgs, "--expected-absent")
		}
		response := call(createArgs, publicRequest)
		if response["link_id"] != string(testID) || response["sensitive"] != true || response["changed"] != true || response["handoff_file"] != handoff {
			t.Fatal("real sender did not create a protected identity-bound Quick Link")
		}
		file, err := os.Stat(handoff)
		if err != nil || file.Mode().Perm() != 0o600 {
			t.Fatal("real handoff file not mode 0600")
		}
	case "import":
		if filepath.Base(root) != "b" {
			t.Fatal("receiver Import requires b namespace")
		}
		raw := readHandoff()
		pre := call([]string{"link", "preview", "--stdin", "--json"}, raw)
		digest, ok := pre["import_confirmation"].(string)
		wantSchema := float64(3)
		if routed {
			wantSchema = 5
		}
		if !ok || len(digest) != 64 || pre["sensitive"] != true || pre["pairing_schema_version"] != wantSchema {
			t.Fatal("receiver cannot review bound v3 Quick Link")
		}
		resp := call([]string{"link", "import", "--stdin", "--confirm", digest, "--json"}, raw)
		if resp["link_id"] != string(testID) || resp["changed"] != true {
			t.Fatal("receiver did not activate Link")
		}
	case "resume":
		if filepath.Base(root) != "a" {
			t.Fatal("sender resume requires a namespace")
		}
		raw := readHandoff()
		token := setupLinkConfirmation(strings.TrimSpace(string(raw)))
		resp := call([]string{"link", "resume-wireguard", "--stdin", "--confirm", token, "--json"}, raw)
		if resp["changed"] != false {
			t.Fatal("verified sender retry should be idempotent")
		}
	case "routed-gre-create", "routed-gre-remove":
		if !routed {
			t.Fatal("requires routed fixture")
		}
		id := domain.LinkID("lnk_77777777777777777777777777777777")
		if action == "routed-gre-remove" {
			call([]string{"link", "remove", string(id), "--confirm", string(id), "--json"}, nil)
			break
		}
		local, peer := "192.0.2.10", "192.0.2.11"
		localIP, peerIP := "10.83.12.0/31", "10.83.12.1/31"
		if filepath.Base(root) == "b" {
			local, peer = peer, local
			localIP, peerIP = peerIP, localIP
		}
		req := desiredLinkRequestV1{SchemaVersion: 1, Link: desiredLinkV1{ID: id,
			Underlay:  desiredUnderlayV1{Local: mustWGAddr(t, local), Peer: mustWGAddr(t, peer)},
			Addresses: desiredLinkAddressesV1{Local: mustWGPrefix(t, localIP), Peer: mustWGPrefix(t, peerIP)},
			Backend:   domain.BackendGRE, Encapsulation: domain.EncapNative, GRE: desiredGREOptionsV1{KeyEnabled: true, Key: 7171}}}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		call([]string{"link", "ensure", "--stdin", "--expected-absent", "--json"}, raw)
	case "routed-guard":
		if !routed {
			t.Fatal("requires routed fixture")
		}
		before := call([]string{"link", "intent", string(testID), "--json"}, nil)
		saved := before["link"].(map[string]any)
		identity := saved["provider_identity"].(map[string]any)
		revision, incarnation := identity["revision"].(string), identity["incarnation"].(string)
		call([]string{"link", "pause", string(testID), "--confirm", string(testID), "--expected-revision", revision, "--expected-incarnation", incarnation, "--json"}, nil)
		store := state.NewFileStore(root)
		paused, err := store.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		original, exists := paused.Find(testID)
		if !exists || !original.Paused || original.ProviderIdentity.Incarnation != incarnation ||
			original.ProviderIdentity.Revision == revision {
			t.Fatal("pause failed saved identity transition")
		}
		prior, err := backendWG.ObserveLocalActivation(t.Context(), original.Desired, original.OwnedResources)
		if err != nil || prior.State != "down" || prior.IfIndex <= 0 {
			t.Fatal("native paused target was not verified")
		}
		publicKey, err := keys.LocalPublicIdentity(testID)
		if err != nil || publicKey != original.Desired.WireGuard.LocalPublicKey {
			t.Fatal("original key not verified")
		}
		var out, errs bytes.Buffer
		rc := runWithRuntimeInput([]string{"link", "remove", string(testID), "--confirm", string(testID), "--expected-revision", revision, "--expected-incarnation", incarnation, "--json"}, bytes.NewReader(nil), &out, &errs, opts)
		var failure lifecycleFailureResponse
		if rc != 1 || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &failure) != nil || failure.Error == nil ||
			failure.Error.Code != stlerr.CodeConflict || failure.Error.ReasonCode != "saved_link_precondition_failed" ||
			failure.Error.Evidence == nil || *failure.Error.Evidence != *preflightEvidence() || failure.PartialResult != nil {
			reason := "missing"
			if failure.Error != nil {
				reason = failure.Error.ReasonCode
			}
			t.Fatalf("stale guarded native Remove failed contract: rc=%d reason=%s", rc, reason)
		}
		unchanged, err := store.Load(t.Context())
		if err != nil || !reflect.DeepEqual(paused, unchanged) {
			t.Fatal("stale Remove changed saved state")
		}
		observed, err := backendWG.ObserveLocalActivation(t.Context(), original.Desired, original.OwnedResources)
		if err != nil || observed != prior {
			t.Fatal("stale Remove changed selected kernel attachment")
		}
		if key, err := keys.LocalPublicIdentity(testID); err != nil || key != publicKey {
			t.Fatal("stale Remove changed protected key")
		}
		call([]string{"link", "resume", string(testID), "--confirm", string(testID), "--expected-incarnation", incarnation, "--json"}, nil)
		after := call([]string{"link", "intent", string(testID), "--json"}, nil)
		got := after["link"].(map[string]any)["provider_identity"].(map[string]any)
		if got["incarnation"] != incarnation || got["revision"] == revision || got["revision"] == original.ProviderIdentity.Revision {
			t.Fatal("native pause/resume lost incarnation or reused revision")
		}
	case "routed-repair":
		if !routed {
			t.Fatal("requires routed fixture")
		}
		store := state.NewFileStore(root)
		prior, err := store.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		original, exists := prior.Find(testID)
		if !exists || original.Paused {
			t.Fatal("expected committed active routed Link")
		}
		absent, err := backendWG.ObserveLocalActivation(t.Context(), original.Desired, original.OwnedResources)
		if err != nil || absent.State != "absent" {
			t.Fatal("fixture did not remove selected interface")
		}
		call([]string{"link", "repair", string(testID), "--confirm", string(testID),
			"--expected-incarnation", original.ProviderIdentity.Incarnation,
			"--expected-revision", original.ProviderIdentity.Revision, "--json"}, nil)
		after, err := store.Load(t.Context())
		if err != nil || !reflect.DeepEqual(prior, after) {
			t.Fatal("native drift repair changed saved intent, identity or sibling")
		}
		repaired, err := backendWG.ObserveLocalActivation(t.Context(), original.Desired, original.OwnedResources)
		if err != nil || repaired.State != "up" || repaired.IfIndex <= 0 {
			t.Fatal("selected repair did not restore verified local interface")
		}
		if key, err := keys.LocalPublicIdentity(testID); err != nil || key != original.Desired.WireGuard.LocalPublicKey {
			t.Fatal("native repair changed protected key")
		}
	case "pause", "pause-again", "activate-resume", "restart":
		op := action
		if action == "pause-again" {
			op = "pause"
		}
		if action == "activate-resume" {
			op = "resume"
		}
		before, err := state.NewFileStore(root).Load(t.Context())
		original, found := before.Find(testID)
		if err != nil || !found {
			t.Fatal("missing original WG identity")
		}
		resp := call([]string{"link", op, string(testID), "--confirm", string(testID), "--json"}, nil)
		wantState, wantDesired := "up", "active"
		if op == "pause" {
			wantState, wantDesired = "down", "paused"
		}
		a, ok := resp["local_activation"].(map[string]any)
		if !ok || a["state"] != wantState || resp["link_id"] != string(testID) || resp["desired_lifecycle"] != wantDesired ||
			resp["changed"] != (action != "pause-again") || resp["desired_changed"] != (action == "pause" || (op == "resume" && original.Paused)) {
			t.Fatal("wrong native WG lifecycle result")
		}
		after, err := state.NewFileStore(root).Load(t.Context())
		saved, found := after.Find(testID)
		if err != nil || !found || saved.Paused != (wantDesired == "paused") || saved.Desired != original.Desired {
			t.Fatal("WG durable intent changed unexpectedly")
		}
		if pub, err := keys.LocalPublicIdentity(testID); err != nil || pub != saved.Desired.WireGuard.LocalPublicKey {
			t.Fatal("WG protected key lost")
		}
	case "paused-status":
		resp := call([]string{"link", "status", string(testID), "--json"}, nil)
		a, ok := resp["local_activation"].(map[string]any)
		link, linkOK := resp["link"].(map[string]any)
		if !ok || !linkOK || a["state"] != "down" || link["desired_lifecycle"] != "paused" ||
			resp["interface_verified"] != false || resp["connectivity"] != "not_measured" {
			t.Fatal("wrong paused WG status")
		}
	case "active-down-status", "active-absent-status":
		var out, errOut bytes.Buffer
		code := runWithRuntimeInput([]string{"link", "status", string(testID), "--json"}, bytes.NewReader(nil), &out, &errOut, opts)
		verifyNativeActiveDriftStatus(t, root, testID, action, code, out.String(), errOut.String())
	case "paused-handoff-retry":
		raw := readHandoff()
		token := setupLinkConfirmation(strings.TrimSpace(string(raw)))
		var out, errOut bytes.Buffer
		code := runWithRuntimeInput([]string{"link", "resume-wireguard", "--stdin", "--confirm", token, "--json"}, bytes.NewReader(raw), &out, &errOut, opts)
		var response map[string]any
		if code == 0 || json.Unmarshal(out.Bytes(), &response) != nil {
			t.Fatal("paused sender retry did not fail")
		}
		e, ok := response["error"].(map[string]any)
		if !ok || e["reason_code"] != "link_paused" {
			t.Fatal("paused sender retry returned wrong reason")
		}
	case "set-mtu":
		call([]string{"link", "set-mtu", string(testID), "1300", "--confirm", string(testID), "--json"}, nil)
	case "queue-tuning":
		qualifyNativeTXQueue(t, root, testID, backendWG)
	case "paused-remove-commit-fail":
		verifyNativePausedRemoveCompensation(t, root, testID, backendWG, locks, &effects)
	case "paused-absent-resume-ack-after", "paused-absent-resume-ack-before":
		ctx := t.Context()
		store := state.NewFileStore(root)
		before, err := store.Load(ctx)
		original, found := before.Find(testID)
		if err != nil || !found || !original.Paused {
			t.Fatal("missing committed paused fixture")
		}
		seen, err := backendWG.ObserveLocalActivation(ctx, original.Desired, original.OwnedResources)
		if err != nil || seen.State != "absent" || seen.IfIndex != 0 {
			t.Fatal("fault injection requires verified absent selected native interface")
		}
		pub, err := keys.LocalPublicIdentity(testID)
		if err != nil || pub != original.Desired.WireGuard.LocalPublicKey {
			t.Fatal("missing protected local identity")
		}
		var out, errOut bytes.Buffer
		exit := runWithRuntimeInput([]string{"link", "resume", string(testID), "--confirm", string(testID), "--json"}, bytes.NewReader(nil), &out, &errOut, opts)
		var failed lifecycleFailureResponse
		wantUp := action == "paused-absent-resume-ack-after"
		wantWrites := 0
		if wantUp {
			wantWrites = 1
		}
		if exit != 1 || errOut.Len() != 0 || json.Unmarshal(out.Bytes(), &failed) != nil || failed.SchemaVersion != jsonSchemaVersion ||
			failed.Error == nil || failed.Error.Code != stlerr.CodeApply || failed.Error.Operation != "link_resume" ||
			failed.Error.Evidence == nil || failed.Error.Evidence.Stage != "apply" || failed.Error.Evidence.HostMutation != "attempted" ||
			failed.Error.Evidence.DesiredState != "no_commit_attempted" || failed.Error.Evidence.Rollback != "completed_unverified" ||
			failed.Outcome != "unconfirmed" || !injected || effects.deletes != 1 || effects.upWrites != wantWrites || upObserved != wantUp {
			t.Fatalf("native absent Resume fault evidence: exit=%d injected=%t upObserved=%t deletes=%d upWrites=%d error=%+v", exit, injected, upObserved, effects.deletes, effects.upWrites, failed.Error)
		}
		after, err := store.Load(ctx)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("failed Resume modified durable intent or sibling records")
		}
		if current, err := keys.LocalPublicIdentity(testID); err != nil || current != pub {
			t.Fatal("failed Resume changed protected key")
		}
		seen, err = backendWG.ObserveLocalActivation(ctx, original.Desired, original.OwnedResources)
		if err != nil || seen.State != "absent" || seen.IfIndex != 0 {
			t.Fatal("failed Resume did not restore verified local absence")
		}
		status := call([]string{"link", "status", string(testID), "--json"}, nil)
		a, ok := status["local_activation"].(map[string]any)
		link, linkOK := status["link"].(map[string]any)
		if !ok || !linkOK || a["state"] != "absent" || link["desired_lifecycle"] != "paused" ||
			status["interface_verified"] != false || status["connectivity"] != "not_measured" {
			t.Fatal("failed Resume status lost paused/absent distinction")
		}
		t.Logf("WG_ABSENT_PAUSED_RESUME_ACK_COMPENSATION=PASS action=%s actual_up=%t deletes=%d", action, upObserved, effects.deletes)
	case "status":
		resp := call([]string{"link", "status", string(testID), "--json"}, nil)
		wg, ok := resp["wireguard_state"].(map[string]any)
		if !ok || resp["connectivity"] != "not_measured" || resp["interface_verified"] != true ||
			wg["rx_bytes"].(float64) < 1 || wg["tx_bytes"].(float64) < 1 || wg["latest_handshake_unix"].(float64) < 1 {
			t.Fatal("real WireGuard status lacks handshake or bidirectional transfer evidence")
		}
		t.Logf("WG_REAL_E2E public_counters_verified handshake=%v rx=%v tx=%v", wg["latest_handshake_unix"], wg["rx_bytes"], wg["tx_bytes"])
	case "diagnose":
		resp := call([]string{"link", "diagnose", string(testID), "--json"}, nil)
		quality, ok := resp["quality"].(map[string]any)
		if !ok || quality["reachable"] != true || resp["backend"] != string(domain.BackendWireGuard) {
			t.Fatal("real WireGuard active diagnostic did not prove Link Address reachability")
		}
		mtu, ok := resp["mtu"].(map[string]any)
		if !ok {
			t.Fatal("real WireGuard active diagnostic lacks MTU result")
		}
		selected, selectedOK := mtu["selected_mtu"].(float64)
		ceiling, ceilingOK := mtu["ceiling_mtu"].(float64)
		if !selectedOK || !ceilingOK || selected < 68 || selected > ceiling ||
			mtu["verified"] != true || mtu["choice"] != "probe_confirmed" {
			t.Fatal("real WireGuard MTU probe did not establish a bounded, verified inner MTU")
		}
		state, ok := resp["state"].(map[string]any)
		if !ok {
			t.Fatal("real WireGuard diagnostic lacks identity-verified interface state")
		}
		interfaceName, ok := state["interface"].(string)
		if !ok || interfaceName == "" {
			t.Fatal("real WireGuard diagnostic interface identity is missing")
		}
		rx, rxOK := state["rx_bytes"].(float64)
		tx, txOK := state["tx_bytes"].(float64)
		if !rxOK || !txOK || rx < 1 || tx < 1 {
			t.Fatal("real WireGuard diagnostic lacks bidirectional public transfer counters")
		}
		t.Logf("WG_REAL_DIAGNOSIS reachability=PASS selected_mtu=%v ceiling_mtu=%v verified=true rx_bytes=%v tx_bytes=%v",
			selected, ceiling, rx, tx)
	case "remove":
		resp := call([]string{"link", "remove", string(testID), "--confirm", string(testID), "--json"}, nil)
		if resp["removed"] != true || resp["link_id"] != string(testID) {
			t.Fatal("real owned WireGuard removal unconfirmed")
		}
	case "retire":
		local, err := keys.Load(testID)
		if err != nil {
			t.Fatal("retirement key unavailable", err)
		}
		pub, err := local.PublicKey()
		local.Zeroize()
		if err != nil {
			t.Fatal(err)
		}
		resp := call([]string{"link", "credential", "retire", string(testID), "--confirm", string(testID), "--public-key", pub, "--json"}, nil)
		if resp["retired"] != true {
			t.Fatal("real private credential retirement unconfirmed")
		}
	case "list", "cross-list":
		if action == "cross-list" && !crossMode {
			t.Fatal("four-Link list requires an explicitly opted-in cross-backend fixture")
		}
		resp := call([]string{"link", "list", "--json"}, nil)
		links, ok := resp["links"].([]any)
		if !ok {
			t.Fatal("real WireGuard Link listing unavailable")
		}
		if crossMode {
			// The exact 3 GRE siblings are persisted before and after the
			// fourth WireGuard Link, with no lost or extra identities.
			expected := map[string]bool{
				"lnk_11111111111111111111111111111111": true,
				"lnk_22222222222222222222222222222222": true,
				"lnk_33333333333333333333333333333333": true,
			}
			if action == "cross-list" {
				expected[string(testID)] = true
			}
			if len(links) != len(expected) {
				t.Fatal("cross-backend Link collection has incorrect number of identities")
			}
			for _, value := range links {
				item, ok := value.(map[string]any)
				if !ok {
					t.Fatal("cross-backend Link collection contains a malformed entry")
				}
				id, ok := item["id"].(string)
				if !ok || !expected[id] {
					t.Fatal("cross-backend Link collection has an unexpected identity")
				}
				delete(expected, id)
			}
			if len(expected) != 0 {
				t.Fatal("cross-backend Link collection lost a Link identity")
			}
		} else if len(links) != 0 {
			t.Fatal("real removed WireGuard Link still in committed state")
		}
	default:
		t.Fatal(fmt.Sprintf("unsupported WG E2E action %q", action))
	}
	t.Logf("WG_REAL_NETNS action=%s PASS", action)
}

func mustWGAddr(t *testing.T, value string) netip.Addr {
	t.Helper()
	v, err := netip.ParseAddr(value)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func mustWGPrefix(t *testing.T, value string) netip.Prefix {
	t.Helper()
	v, err := netip.ParsePrefix(value)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
