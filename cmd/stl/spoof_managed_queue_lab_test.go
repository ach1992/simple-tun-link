//go:build stl_e2e_lab && linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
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
	executable := filepath.Join(root, "stl")
	if err := linux.VerifyTrustedSTLExecutable(executable); err != nil {
		t.Fatal(err)
	}
	pid1, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(pid1) != "systemd\n" {
		t.Fatal("requires real PID1 systemd")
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

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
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
	opts := &runtimeOptions{stateRoot: state.DefaultRoot, backends: []backend.Backend{impl}, spoofRetirementHost: host,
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
	create := func(n int, mtu domain.MTUPolicy) domain.Link {
		t.Helper()
		id, err := domain.NewLinkID()
		if err != nil {
			t.Fatal(err)
		}
		var private, bootstrap [32]byte
		if _, err := rand.Read(private[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(bootstrap[:]); err != nil {
			t.Fatal(err)
		}
		material, err := spoofhost.NewMaterial(id, "creator", private, bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := material.Digest()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := material.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		l := domain.Link{ID: id, Backend: domain.BackendSpoof, Encapsulation: domain.EncapUDP,
			Underlay:  domain.Underlay{Local: netip.MustParseAddr("198.51.100.21"), Peer: netip.MustParseAddr("198.51.100.22")},
			Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix(fmt.Sprintf("10.245.%d.1/32", 220+n)), Peer: netip.MustParsePrefix(fmt.Sprintf("10.245.%d.2/32", 220+n))},
			Spoof: domain.SpoofOptions{Role: "creator", OuterProtocol: "udp", SourceFile: source, ListenPort: uint16(48200 + n), PeerPort: uint16(48300 + n),
				LocalPublicKey: base64.RawURLEncoding.EncodeToString(pub[:]), MaterialSHA256: digest, PrivateMTU: mtu}}
		if err := l.Validate(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			// Stop only this proven original if a later assertion failed.
			c, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			if _, err := host.Stop(c, l); err != nil {
				t.Errorf("fixture helper cleanup: %v", err)
			}
		})
		_, err = engine.EnsureWithSpoofProvision(ctx, l, func() error {
			got, err := spoofhost.StageMaterial(state.DefaultRoot, material)
			if err != nil || got != digest {
				return fmt.Errorf("fixture original material staging failed: %w", err)
			}
			return spoofhost.StageConfig(state.DefaultRoot, l)
		})
		if err != nil {
			t.Fatalf("real original provision: %v", err)
		}
		return l
	}
	a := create(1, domain.MTUPolicy{Mode: domain.MTUAuto})
	b := create(2, domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1320})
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
	if _, err := engine.Remove(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if observe(b) != sibling || queue(sibling) != siblingQueue || mtu(sibling) != siblingMTU {
		t.Fatal("selected removal affected sibling")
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
