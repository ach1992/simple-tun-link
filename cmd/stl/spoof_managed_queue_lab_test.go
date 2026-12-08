//go:build stl_e2e_lab && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Exercise only the real managed helper's local TUN and queue. No remote
// process, outgoing Source inventory, packet probe or carrier experiment.
// The genuine spoof-helper command uses the installed State root; therefore
// only the disposable same-repository hosted PR runner may own this fixture.
func TestSpoofManagedLocalQueueLab(t *testing.T) {
	root := os.Getenv("STL_SPOOF_MANAGED_QUEUE_LAB")
	if root == "" {
		t.Skip("requires disposable hosted PR runner")
	}
	if os.Geteuid() != 0 || os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("GITHUB_REPOSITORY") != "ach1992/simple-tun-link" ||
		os.Getenv("GITHUB_EVENT_NAME") != "pull_request" ||
		filepath.Dir(root) != "/var/lib" || !strings.HasPrefix(filepath.Base(root), "stl-spoof-local.") ||
		filepath.Clean(root) != root {
		t.Fatal("requires disposable hosted PR fixture")
	}
	var event struct {
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		PullRequest struct {
			Head struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"head"`
			Base struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"base"`
		} `json:"pull_request"`
	}
	raw, err := os.ReadFile(os.Getenv("GITHUB_EVENT_PATH"))
	if err != nil || json.Unmarshal(raw, &event) != nil || event.Repository.FullName != "ach1992/simple-tun-link" ||
		event.PullRequest.Head.Repo.FullName != event.Repository.FullName || event.PullRequest.Base.Repo.FullName != event.Repository.FullName {
		t.Fatal("requires actual same-repository PR event")
	}
	executable := filepath.Join(root, "bin", "stl")
	if err := linux.VerifyTrustedSTLExecutable(executable); err != nil {
		t.Fatal(err)
	}
	pid1, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(pid1) != "systemd\n" {
		t.Fatal("requires real PID1 systemd")
	}
	// The child is admitted by the same disposable hosted-runner and
	// fixture checks above. It uses the parent's committed local fixture,
	// not a new helper or a different source inventory.
	if path := os.Getenv("STL_SPOOF_LOCAL_CRASH_CHILD"); path != "" {
		if path != filepath.Join(root, "remove-crash.json") {
			t.Fatal("unexpected child fixture path")
		}
		raw, err := os.ReadFile(path)
		var f localCrashFixture
		if err != nil || json.Unmarshal(raw, &f) != nil || f.Root != state.DefaultRoot || f.Link.Backend != domain.BackendSpoof || f.Boundary != "before_commit" {
			t.Fatal("invalid Spoof crash fixture")
		}
		host, err := spoofhost.New(state.DefaultRoot, executable)
		if err != nil {
			t.Fatal(err)
		}
		impl, err := spoofbackend.New(host)
		if err != nil {
			t.Fatal(err)
		}
		store := state.NewFileStore(state.DefaultRoot)
		saved, err := store.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		prior, ok := saved.Find(f.Link.ID)
		if !ok || prior.Desired != f.Link {
			t.Fatal("child requires exact original committed intent")
		}
		gate := maintenance.Gate{Directory: filepath.Join(root, "maintenance"), Canonical: executable}
		opts := runtimeOptions{stateRoot: state.DefaultRoot, backends: []backend.Backend{impl}, spoofRetirementHost: host,
			stateStore: localCrashStore{Store: store, fixture: f}, localEffectTracking: true,
			configureEngine: func(e *app.Engine) { e.SetMaintenanceGuard(gate) }}
		engine, err := buildRuntimeEngine(opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = engine.Remove(t.Context(), f.Link.ID)
		t.Fatalf("Spoof child did not reach actual precommit interruption: %v", err)
	}
	// Never adopt an installed product or another fixture's State.
	for _, p := range []string{state.DefaultRoot, "/usr/local/bin/stl", "/usr/local/lib/simple-tun-link"} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("fixture requires vacant %s", p)
		}
	}
	if err := os.Mkdir(state.DefaultRoot, 0700); err != nil {
		t.Fatal(err)
	}
	ownedState, err := os.Lstat(state.DefaultRoot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			return
		} // preserve failure evidence until runner disposal
		got, err := os.Lstat(state.DefaultRoot)
		if err != nil || !os.SameFile(ownedState, got) {
			t.Error("fixture State identity changed")
			return
		}
		if err := os.RemoveAll(state.DefaultRoot); err != nil {
			t.Error(err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 165*time.Second)
	defer cancel()
	id, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	suffix := string(id)[4:12]
	ns, localIF, peerIF := "stl-sq-"+suffix, "stqa"+suffix, "stqb"+suffix
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "/usr/bin/ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("fixture ip operation: %v: %s", err, out)
		}
	}
	ip("netns", "add", ns)
	t.Cleanup(func() {
		if out, err := exec.Command("/usr/bin/ip", "netns", "delete", ns).CombinedOutput(); err != nil {
			t.Errorf("fixture namespace cleanup: %v: %s", err, out)
		}
	})
	ip("link", "add", localIF, "type", "veth", "peer", "name", peerIF)
	t.Cleanup(func() {
		if out, err := exec.Command("/usr/bin/ip", "link", "delete", localIF).CombinedOutput(); err != nil {
			t.Errorf("fixture veth cleanup: %v: %s", err, out)
		}
	})
	ip("link", "set", peerIF, "netns", ns)
	// Isolated documentation address, no remote process or remote route
	// outside this veth. The empty Source file disables outgoing traffic.
	ip("addr", "add", "198.51.100.21/30", "dev", localIF)
	ip("link", "set", localIF, "up")
	source := filepath.Join(root, "no-sources.txt")
	if err := os.WriteFile(source, nil, 0600); err != nil {
		t.Fatal(err)
	}

	host, err := spoofhost.New(state.DefaultRoot, executable)
	if err != nil {
		t.Fatal(err)
	}
	impl, err := spoofbackend.New(host)
	if err != nil {
		t.Fatal(err)
	}
	// The hosted image is not an installed STL host. Use the same real
	// maintenance guard under the fixture-owned, root-protected prefix,
	// rather than depend on the permissions of the runner's /usr/local.
	gate := maintenance.Gate{Directory: filepath.Join(root, "maintenance"), Canonical: executable}
	unlock, err := gate.Acquire(ctx)
	if err != nil {
		t.Fatalf("fixture maintenance gate: %v", err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	opts := &runtimeOptions{stateRoot: state.DefaultRoot, backends: []backend.Backend{impl}, spoofRetirementHost: host, localEffectTracking: true,
		configureEngine: func(e *app.Engine) { e.SetMaintenanceGuard(gate) }}
	engine, err := buildRuntimeEngine(*opts)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(state.DefaultRoot)
	record := func(id domain.LinkID) state.LinkRecord {
		t.Helper()
		s, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := s.Find(id)
		if !ok {
			t.Fatal("missing committed test Link")
		}
		return r
	}
	observe := func(l domain.Link) spoofbackend.HostObservation {
		t.Helper()
		h, err := host.Inspect(ctx, l)
		if err != nil || !h.RuntimeReady || h.InterfaceIndex <= 0 || h.HelperPID <= 1 {
			t.Fatalf("actual helper not ready: %v", err)
		}
		r := record(l.ID)
		a, err := impl.ObserveLocalQueue(ctx, r.Desired, r.OwnedResources)
		if err != nil || a != (backend.LocalActivation{State: "up", IfIndex: h.InterfaceIndex}) {
			t.Fatalf("production queue owner proof failed: %v", err)
		}
		return h
	}
	seedA, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	seedB, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	seed := exec.CommandContext(ctx, filepath.Join(root, "stl-legacy.test"), "-test.run", "^TestSpoofLegacyProviderSeedLab$", "-test.v")
	seed.Env = append(os.Environ(), "STL_SPOOF_LEGACY_SEED=1", "STL_SPOOF_SEED_A="+string(seedA), "STL_SPOOF_SEED_B="+string(seedB))
	if output, err := seed.CombinedOutput(); err != nil {
		t.Fatalf("historical Engine seed failed: %v: %s", err, output)
	} else {
		t.Log(string(output))
	}
	a, b := record(seedA).Desired, record(seedB).Desired
	for _, l := range []domain.Link{a, b} {
		t.Cleanup(func() {
			c, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			if _, err := host.Stop(c, l); err != nil {
				t.Errorf("fixture helper cleanup: %v", err)
			}
		})
	}
	legacyConfigs := map[domain.LinkID][]byte{}
	for _, l := range []domain.Link{a, b} {
		path, err := spoofhost.ConfigPath(state.DefaultRoot, l.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		legacyConfigs[l.ID] = raw
	}
	oldA, oldB := observe(a), observe(b)
	if oldA.HelperExecutableGeneration != "current" || oldB.HelperExecutableGeneration != "current" {
		t.Fatal("legacy helpers did not start the original executable")
	}
	legacyRaw, err := os.ReadFile(filepath.Join(state.DefaultRoot, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Version int `json:"schema_version"`
	}
	if json.Unmarshal(legacyRaw, &header) != nil || header.Version != 11 || record(a.ID).ProviderIdentity != (state.ProviderIdentity{}) {
		t.Fatal("historical Engine did not publish actual v11 State")
	}
	// Exact atomic replacement of this fixture-owned executable, no service
	// restart implied by installation. Both old processes remain local.
	if err := os.Rename(filepath.Join(root, "stl.next"), executable); err != nil {
		t.Fatal(err)
	}
	for _, l := range []domain.Link{a, b} {
		h := observe(l)
		if h.HelperExecutableGeneration != "stale" {
			t.Fatal("old live executable not identified")
		}
	}
	unchanged, err := os.ReadFile(filepath.Join(state.DefaultRoot, "state.json"))
	if err != nil || !bytes.Equal(legacyRaw, unchanged) {
		t.Fatal("binary replacement/read rewrote legacy State")
	}
	// Upgrade/recover one verified original at a time. The sibling is not
	// restarted, removed, re-paired or otherwise changed by this operation.
	refresh := func(l domain.Link, old spoofbackend.HostObservation) spoofbackend.HostObservation {
		t.Helper()
		result, err := engine.Repair(ctx, l.ID, nil)
		if err != nil || result.ProviderIdentity == (state.ProviderIdentity{}) {
			t.Fatalf("legacy committed identity qualification: %v", err)
		}
		h := observe(l)
		if h.HelperPID != old.HelperPID || h.InterfaceIndex != old.InterfaceIndex || h.HelperExecutableGeneration != "stale" {
			t.Fatal("Repair silently restarted legacy helper")
		}
		if output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "--system", "restart", spoofhost.UnitName(l.ID), "--no-pager").CombinedOutput(); err != nil {
			t.Fatalf("scoped helper refresh: %v: %s", err, output)
		}
		for i := 0; i < 100; i++ {
			now, err := host.Inspect(ctx, l)
			if err == nil && now.RuntimeReady && now.HelperExecutableGeneration == "current" && now.HelperPID != old.HelperPID {
				if now.InterfaceIndex == old.InterfaceIndex {
					t.Fatal("expected new selected TUN generation")
				}
				return now
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatal("scoped helper refresh did not become ready")
		return spoofbackend.HostObservation{}
	}
	newA := refresh(a, oldA)
	oldBStill := observe(b)
	if oldBStill.HelperPID != oldB.HelperPID || oldBStill.InterfaceIndex != oldB.InterfaceIndex || oldBStill.HelperExecutableGeneration != "stale" {
		t.Fatal("selected upgrade affected legacy sibling")
	}
	if got, err := linux.ReadLinkTXQueueByIndex(ctx, newA.InterfaceIndex); err != nil || got != 257 {
		t.Fatalf("new helper did not restore legacy managed queue: %d %v", got, err)
	}
	// The v11 binary must reject actual candidate-produced current State.
	currentRaw, err := os.ReadFile(filepath.Join(state.DefaultRoot, "state.json"))
	if err != nil || json.Unmarshal(currentRaw, &header) != nil || header.Version != state.SchemaVersion {
		t.Fatal("verified publication did not cross current State boundary")
	}
	if err := exec.CommandContext(ctx, filepath.Join(root, "stl.v11"), "link", "list", "--json").Run(); err == nil {
		t.Fatal("historical reader accepted actual current State")
	}
	unchanged, err = os.ReadFile(filepath.Join(state.DefaultRoot, "state.json"))
	if err != nil || !bytes.Equal(currentRaw, unchanged) {
		t.Fatal("old reader rewrote new State")
	}
	refresh(b, oldB)
	for _, l := range []domain.Link{a, b} {
		if record(l.ID).Desired != l {
			t.Fatal("legacy desired intent changed during executable refresh")
		}
		path, err := spoofhost.ConfigPath(state.DefaultRoot, l.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(raw, legacyConfigs[l.ID]) {
			t.Fatal("legacy protected config changed during refresh")
		}
	}

	// Return A to the old default unmanaged startup behavior for the
	// original queue fixture; all later policy tests retain their meaning.
	if _, err := engine.SetTXQueue(ctx, a.ID, domain.TXQueuePolicy{}, app.ActivationRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Stop(ctx, record(a.ID).Desired); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Start(ctx, record(a.ID).Desired); err != nil {
		t.Fatal(err)
	}
	a, b = record(a.ID).Desired, record(b.ID).Desired
	t.Log("SPOOF_V11_TO_V12_SCOPED_HELPER_REFRESH_AND_QUEUE=PASS")
	orig, sibling := observe(a), observe(b)
	bSaved := record(b.ID)
	mtu := func(h spoofbackend.HostObservation) int {
		t.Helper()
		i, err := net.InterfaceByIndex(h.InterfaceIndex)
		if err != nil {
			t.Fatal(err)
		}
		return i.MTU
	}
	queue := func(h spoofbackend.HostObservation) uint32 {
		t.Helper()
		n, err := linux.ReadLinkTXQueueByIndex(ctx, h.InterfaceIndex)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	initial, initialMTU, siblingQueue, siblingMTU := queue(orig), mtu(orig), queue(sibling), mtu(sibling)
	if initialMTU != 1280 || siblingMTU != 1320 {
		t.Fatal("unexpected original independent MTUs")
	}
	aOriginal := record(a.ID)
	path, err := spoofhost.ConfigPath(state.DefaultRoot, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check := func(policy domain.TXQueuePolicy, h spoofbackend.HostObservation, want uint32) {
		t.Helper()
		r := record(a.ID)
		wantLink := aOriginal.Desired
		wantLink.TXQueue = policy
		if r.Desired != wantLink || !reflect.DeepEqual(r.OwnedResources, aOriginal.OwnedResources) || r.Paused || observe(r.Desired) != h ||
			queue(h) != want || mtu(h) != initialMTU {
			t.Fatal("selected queue or original generation/MTU mismatch")
		}
		if !reflect.DeepEqual(record(b.ID), bSaved) || observe(b) != sibling || queue(sibling) != siblingQueue || mtu(sibling) != siblingMTU {
			t.Fatal("selected queue edit changed independent sibling")
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, config) {
			t.Fatal("protected original config changed")
		}
	}
	edit := func(raw string, policy domain.TXQueuePolicy, want uint32, h spoofbackend.HostObservation, repeat bool) {
		t.Helper()
		var out, errs bytes.Buffer
		code := runWithRuntimeInput([]string{"link", "set-tx-queue", string(a.ID), raw, "--confirm", string(a.ID), "--json"}, bytes.NewReader(nil), &out, &errs, opts)
		var result lifecycleResultResponse
		if code != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.TXQueuePolicy == nil || *result.TXQueuePolicy != policy ||
			result.LocalActivation == nil || result.LocalActivation.IfIndex != h.InterfaceIndex || result.LocalActivation.State != "up" {
			t.Fatalf("canonical live queue edit failed: code=%d output=%s error=%s", code, out.String(), errs.String())
		}
		if repeat && (result.Changed || result.DesiredChanged == nil || *result.DesiredChanged) {
			t.Fatal("repeated policy was not a no-op")
		}
		if !policy.Managed && result.Changed {
			t.Fatal("unmanaged reset the live queue")
		}
		check(policy, h, want)
	}
	for _, n := range []uint32{0, 257} {
		p := domain.TXQueuePolicy{Managed: true, Packets: n}
		edit(strconv.FormatUint(uint64(n), 10), p, n, orig, false)
		edit(strconv.FormatUint(uint64(n), 10), p, n, orig, true)
	}
	// Negative proof uses a mismatched original claim set, plus the
	// real device's temporarily incorrect owner marker. No foreign process
	// or foreign interface is created or mutated.
	if _, err := impl.ObserveLocalQueue(ctx, record(a.ID).Desired, nil); err == nil {
		t.Fatal("missing claims admitted")
	}
	func() {
		defer func() {
			if err := linux.SetLinkAliasByIndex(ctx, orig.InterfaceIndex, "stl:spoof:"+string(a.ID)); err != nil {
				t.Error(err)
			}
		}()
		if err := linux.SetLinkAliasByIndex(ctx, orig.InterfaceIndex, "fixture-invalid-owner"); err != nil {
			t.Fatal(err)
		}
		if _, err := host.ObserveQueueTarget(ctx, record(a.ID).Desired); err == nil {
			t.Fatal("invalid kernel ownership admitted")
		}
		if _, err := engine.SetTXQueue(ctx, a.ID, domain.TXQueuePolicy{Managed: true, Packets: 999}, app.ActivationRequest{}); err == nil {
			t.Fatal("invalid owner allowed selected edit")
		}
		if queue(orig) != 257 || record(a.ID).Desired.TXQueue.Packets != 257 {
			t.Fatal("failed owner admission changed live or durable queue")
		}
	}()
	check(domain.TXQueuePolicy{Managed: true, Packets: 257}, orig, 257)
	recreate := func(old spoofbackend.HostObservation) spoofbackend.HostObservation {
		t.Helper()
		l := record(a.ID).Desired
		if _, err := host.Stop(ctx, l); err != nil {
			t.Fatal(err)
		}
		if _, err := host.Start(ctx, l); err != nil {
			t.Fatal(err)
		}
		now := observe(l)
		if now.InterfaceIndex == old.InterfaceIndex || now.HelperPID == old.HelperPID {
			t.Fatal("helper/TUN generation not recreated")
		}
		return now
	}
	// Read the new actual queue before any Engine reapply. Only the helper's
	// committed-policy startup code could have applied the selected value.
	now := recreate(orig)
	check(domain.TXQueuePolicy{Managed: true, Packets: 257}, now, 257)
	edit("unmanaged", domain.TXQueuePolicy{}, 257, now, false)
	now = recreate(now)
	check(domain.TXQueuePolicy{}, now, initial)
	// Use the canonical Engine lifecycle, not direct systemctl or a fake
	// supervisor. The original local-only fixtures have no outgoing Source
	// inventory; peer reachability must never be required for these effects.
	activation := func(action, want string, changed, desiredChanged bool) {
		t.Helper()
		r, err := engine.ActivateSaved(ctx, a.ID, app.ActivationRequest{Action: action})
		if err != nil || r.LocalActivation == nil || r.LocalActivation.State != want ||
			r.Changed != changed || r.DesiredChanged != desiredChanged {
			t.Fatalf("selected %s lifecycle failed: %+v %v", action, r, err)
		}
		if !reflect.DeepEqual(record(b.ID), bSaved) || observe(b) != sibling ||
			queue(sibling) != siblingQueue || mtu(sibling) != siblingMTU {
			t.Fatal("selected lifecycle changed independent sibling")
		}
	}
	waitReport := func(l domain.Link, h spoofbackend.HostObservation, newer time.Time) spoofhost.RuntimeStatus {
		t.Helper()
		for {
			r := spoofhost.TrustedRuntimeStatus(state.DefaultRoot, l.ID, h)
			if r.InvocationID == h.HelperInvocationID && r.PID == h.HelperPID &&
				r.UpdatedAt.After(newer) && r.State == "NO_WORKING_PATH" &&
				!r.Authenticated && !r.BilateralConfirmed {
				return r
			}
			select {
			case <-ctx.Done():
				t.Fatal("no fresh original idle helper report", ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	beforePause := record(a.ID)
	originalInvocation := now.HelperInvocationID
	oldReport := waitReport(beforePause.Desired, now, time.Time{})
	// Preserve the exact protected file, not just a public checksum.
	materialPath, err := spoofhost.MaterialFile(state.DefaultRoot, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	originalMaterial, err := os.ReadFile(materialPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(originalMaterial)
	assertPaused := func() {
		t.Helper()
		r := record(a.ID)
		h, err := host.Inspect(ctx, r.Desired)
		if err != nil || !r.Paused || h.UnitExists || h.UnitActive || h.InterfaceExists || h.FirewallExists {
			t.Fatalf("paused runtime was not collected: %v", err)
		}
		observed, err := impl.ObserveLocalActivation(ctx, r.Desired, r.OwnedResources)
		if err != nil || observed.State != "absent" || observed.IfIndex != 0 {
			t.Fatalf("paused ownership vacancy unverified: %+v %v", observed, err)
		}
		if r.ProviderIdentity.Incarnation != beforePause.ProviderIdentity.Incarnation ||
			!reflect.DeepEqual(r.OwnedResources, beforePause.OwnedResources) {
			t.Fatal("pause lost original committed owner")
		}
		got, err := os.ReadFile(materialPath)
		defer clear(got)
		if err != nil || !bytes.Equal(got, originalMaterial) {
			t.Fatal("pause changed original material")
		}
	}
	activation("pause", "absent", true, true)
	assertPaused()
	paused := record(a.ID)
	if paused.ProviderIdentity.Revision == beforePause.ProviderIdentity.Revision || paused.Desired != beforePause.Desired {
		t.Fatal("pause did not publish exact saved intent transition")
	}
	stopped, err := spoofhost.ReadRuntimeStatus(state.DefaultRoot, a.ID)
	if err != nil || stopped.State != "STOPPED" || stopped.InvocationID != originalInvocation ||
		stopped.Authenticated || stopped.BilateralConfirmed || !stopped.UpdatedAt.After(oldReport.UpdatedAt) {
		t.Fatalf("original helper did not publish terminal observation: %v", err)
	}
	activation("pause", "absent", false, false)
	if !reflect.DeepEqual(record(a.ID), paused) {
		t.Fatal("repeat Pause changed committed revision")
	}
	pausedPolicy := domain.TXQueuePolicy{Managed: true, Packets: 257}
	editResult, err := engine.SetTXQueue(ctx, a.ID, pausedPolicy, app.ActivationRequest{})
	if err != nil || editResult.Changed || !editResult.DesiredChanged || editResult.LocalActivation == nil ||
		editResult.LocalActivation.State != "absent" || record(a.ID).Desired.TXQueue != pausedPolicy {
		t.Fatalf("paused queue publication failed: %+v %v", editResult, err)
	}
	if _, err := engine.RestoreAll(ctx); err != nil {
		t.Fatal("RestoreAll on paused selected Link", err)
	}
	// Let the original systemd restart delay and report cycle elapse.
	// The sibling must still publish fresh reports while A remains vacant.
	_ = waitReport(b, sibling, time.Now().Add(3*time.Second))
	assertPaused()
	unchangedReport, err := spoofhost.ReadRuntimeStatus(state.DefaultRoot, a.ID)
	if err != nil || unchangedReport.InvocationID != stopped.InvocationID ||
		!unchangedReport.UpdatedAt.Equal(stopped.UpdatedAt) {
		t.Fatal("paused helper respawned or published after stop")
	}
	activation("resume", "up", true, true)
	resumed := observe(record(a.ID).Desired)
	if resumed.HelperInvocationID == originalInvocation || resumed.InterfaceIndex == now.InterfaceIndex {
		t.Fatal("Resume did not establish a new selected runtime")
	}
	check(pausedPolicy, resumed, 257)
	_ = waitReport(record(a.ID).Desired, resumed, stopped.UpdatedAt)
	resumedRecord := record(a.ID)
	activation("resume", "up", false, false)
	if observe(record(a.ID).Desired) != resumed || !reflect.DeepEqual(record(a.ID), resumedRecord) {
		t.Fatal("repeat Resume restarted original")
	}
	activation("restart", "up", true, false)
	now = observe(record(a.ID).Desired)
	if now.HelperInvocationID == resumed.HelperInvocationID || now.InterfaceIndex == resumed.InterfaceIndex ||
		!reflect.DeepEqual(record(a.ID), resumedRecord) {
		t.Fatal("Restart did not recreate only the selected runtime")
	}
	check(pausedPolicy, now, 257)
	_ = waitReport(record(a.ID).Desired, now, stopped.UpdatedAt)
	t.Log("SPOOF_REAL_HELPER_PAUSE_RESUME_RESTART_IDLE_AND_SIBLING=PASS")
	// Actual process termination after the selected original helper/TUN
	// has stopped, before State commits Remove. Keep the prior credentials
	// and restore only the still-committed intent, no peer/carrier traffic.
	priorCrash := record(a.ID)
	siblingCrash := record(b.ID)
	fixture := localCrashFixture{Root: state.DefaultRoot, Link: priorCrash.Desired, Boundary: "before_commit"}
	data, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	fixturePath := filepath.Join(root, "remove-crash.json")
	if err := os.WriteFile(fixturePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, testExe, "-test.run", "^TestSpoofManagedLocalQueueLab$", "-test.v")
	child.Env = append(os.Environ(), "STL_SPOOF_LOCAL_CRASH_CHILD="+fixturePath)
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("Spoof crash process did not terminate: %v %s", err, out)
	}
	ws, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected Spoof child outcome: %v %s", err, out)
	}
	snap, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, ok := snap.FindLocalHostOperation(a.ID)
	boot, bootErr := hostidentity.CurrentKernelBootID()
	if !ok || bootErr != nil || op.HostBootID != boot || op.Operation != "remove" || op.EffectProtocol != state.LocalSpoofEffectsV1 ||
		op.EffectStage != "spoof_runtime" || !op.EffectsSettled() || !op.MatchesPrior(priorCrash, true) {
		t.Fatalf("Spoof actual stopped helper receipt missing: %+v %v", op, bootErr)
	}
	absent, err := host.ObserveLocalRecovery(ctx, priorCrash.Desired)
	if err != nil || !absent.Vacant {
		t.Fatal("stopped helper and ingress vacancy not verified", err)
	}
	if _, err := engine.RestoreAll(ctx); err != nil {
		t.Fatal("Spoof same-kernel restore after process death", err)
	}
	recovered := observe(a)
	if recovered.HelperInvocationID == now.HelperInvocationID || recovered.InterfaceIndex == now.InterfaceIndex {
		t.Fatal("original desired helper was not reconstructed")
	}
	if current := record(a.ID); current.Desired != priorCrash.Desired || current.ProviderIdentity.Incarnation != priorCrash.ProviderIdentity.Incarnation {
		t.Fatal("original desired identity changed")
	}
	if !reflect.DeepEqual(record(b.ID), siblingCrash) || observe(b) != sibling {
		t.Fatal("independent sibling changed in process-death recovery")
	}
	snap, err = store.Load(ctx)
	if err != nil || len(snap.LocalHostOperations) != 0 {
		t.Fatal("Spoof journal not consumed", err)
	}
	t.Log("SPOOF_REAL_HELPER_SIGKILL_REMOVE_SAME_KERNEL_RESTORE=PASS")
	if queue(recovered) != 257 {
		t.Fatal("recovered helper lost committed queue")
	}
	activation("pause", "absent", true, true)
	assertPaused()
	if _, err := engine.Remove(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if h, err := host.Inspect(ctx, a); err != nil || h.UnitExists || h.InterfaceExists {
		t.Fatal("paused removal recreated a runtime", err)
	}
	if observe(b) != sibling || queue(sibling) != siblingQueue || mtu(sibling) != siblingMTU {
		t.Fatal("selected removal affected sibling")
	}
	// The receiver shutdown fix must reach the real canonical helper
	// lifecycle with multiple local endpoints, not just socket fixtures.
	// Reuse the same isolated veth and empty inventory; no carrier traffic.
	for i, profile := range []string{"gre", "icmp", "auto"} {
		multiID, err := domain.NewLinkID()
		if err != nil {
			t.Fatal(err)
		}
		l := seedSpoofLocalLink(t, ctx, engine, multiID, source, i+3, domain.MTUPolicy{Mode: domain.MTUAuto}, func(l *domain.Link) {
			l.Spoof.OuterProtocol = profile
			if profile != "auto" {
				l.Encapsulation = domain.EncapNative
			}
			l.Spoof.IngressInterface = localIF
			l.Spoof.BindAlternates = net.JoinHostPort(l.Underlay.Local.String(), strconv.Itoa(48403+i))
		})
		t.Cleanup(func() {
			if t.Failed() {
				c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if _, err := host.Stop(c, l); err != nil {
					t.Error(err)
				}
			}
		})
		original := record(l.ID)
		endpoints, err := l.SpoofReceiveBindings()
		if err != nil || len(endpoints) != 2 {
			t.Fatalf("multi-endpoint fixture: %v %v", endpoints, err)
		}
		verifyMulti := func(previous spoofbackend.HostObservation) spoofbackend.HostObservation {
			t.Helper()
			h := observe(l)
			r := waitReport(l, h, time.Time{})
			if previous.HelperPID != 0 && (h.HelperInvocationID == previous.HelperInvocationID || h.InterfaceIndex == previous.InterfaceIndex) {
				t.Fatal("multi-endpoint lifecycle did not recreate the selected runtime")
			}
			for _, ep := range endpoints {
				required := []string{profile}
				if profile == "auto" {
					required = []string{"udp", "gre", "icmp"}
				}
				for _, p := range required {
					if !slices.Contains(r.ActiveReceiveProfiles, ep.String()+"/"+p) {
						t.Fatalf("missing recreated listener %s/%s", ep, p)
					}
				}
			}
			current := record(l.ID)
			if current.Desired != original.Desired || current.ProviderIdentity.Incarnation != original.ProviderIdentity.Incarnation ||
				!reflect.DeepEqual(current.OwnedResources, original.OwnedResources) ||
				!reflect.DeepEqual(record(b.ID), bSaved) || observe(b) != sibling {
				t.Fatal("multi-endpoint lifecycle changed selected identity or independent sibling")
			}
			return h
		}
		previous := verifyMulti(spoofbackend.HostObservation{})
		for _, action := range []string{"pause", "resume", "restart", "pause"} {
			r, err := engine.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: action})
			if err != nil || r.LocalActivation == nil || !r.Changed {
				t.Fatalf("multi-endpoint %s/%s failed: %+v %v", profile, action, r, err)
			}
			if action == "pause" {
				h, err := host.Inspect(ctx, l)
				report, reportErr := spoofhost.ReadRuntimeStatus(state.DefaultRoot, l.ID)
				if err != nil || reportErr != nil || r.LocalActivation.State != "absent" || h.UnitExists || h.InterfaceExists ||
					report.State != "STOPPED" || report.InvocationID != previous.HelperInvocationID ||
					!record(l.ID).Paused {
					t.Fatalf("multi-endpoint %s pause not collected: %v %v", profile, err, reportErr)
				}
			} else {
				previous = verifyMulti(previous)
			}
			if !reflect.DeepEqual(record(b.ID), bSaved) || observe(b) != sibling {
				t.Fatal("multi-endpoint selected transition changed sibling")
			}
		}
		if _, err := engine.Remove(ctx, l.ID); err != nil {
			t.Fatal(err)
		}
		t.Logf("SPOOF_MULTI_ENDPOINT_%s_REAL_HELPER_LIFECYCLE=PASS", profile)
	}
	if _, err := engine.Remove(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	final, err := store.Load(ctx)
	if err != nil || len(final.Links) != 0 {
		t.Fatal("fixture Links not fully removed")
	}
	t.Log("SPOOF_MANAGED_REAL_HELPER_LOCAL_QUEUE_RECREATION_AND_OWNERSHIP=PASS")
}
