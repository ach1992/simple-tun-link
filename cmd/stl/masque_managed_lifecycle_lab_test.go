//go:build stl_e2e_lab

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/managedmtu"
	"github.com/ach1992/simple-tun-link/internal/masquehost"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
	"golang.org/x/sys/unix"
)

// Capture the original safe inspection error at its source: the public CLI
// deliberately redacts raw backend causes. This wrapper is fixture-only.
type masqueLabInspectionHost struct {
	*masquehost.Host
	lastInspectError error
}

func (h *masqueLabInspectionHost) Inspect(ctx context.Context, link domain.Link) (masquebackend.HostObservation, error) {
	observed, err := h.Host.Inspect(ctx, link)
	if err != nil {
		h.lastInspectError = err
	}
	return observed, err
}

// Capture Verify errors before the Engine wraps them in its public,
// deliberately redacted error. Retain the concrete adapter's capabilities.
type masqueLabVerificationBackend struct {
	*masquebackend.Backend
	lastVerifyError error
}

func (b *masqueLabVerificationBackend) Verify(ctx context.Context, req backend.Request) (backend.Observation, error) {
	observed, err := b.Backend.Verify(ctx, req)
	if err != nil {
		b.lastVerifyError = err
	}
	return observed, err
}

// This fixture owns a disposable hosted PR runner's veth pair, peer network
// namespace, synthetic credentials and per-Link systemd transient services.
// No installed STL binary, restore unit, host route policy or real peer is
// modified. The actual Engine owns both local MASQUE Links.
func TestMASQUEManagedLocalLifecycleLab(t *testing.T) {
	root := os.Getenv("STL_MASQUE_MANAGED_LAB")
	if root == "" {
		t.Skip("requires disposable hosted PR runner or explicitly approved native VM")
	}
	faultVM := os.Getenv("STL_MASQUE_NATIVE_FAULT_LAB") == "approved"
	if os.Geteuid() != 0 || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("MASQUE lab requires an absolute private fixture owned by root")
	}
	if faultVM {
		// These additional fault scenarios are opt-in only on a disposable
		// independent VM, never on a container sharing its host kernel.
		if err := exec.Command("/usr/bin/systemd-detect-virt", "--vm", "--quiet").Run(); err != nil {
			t.Fatal("MASQUE fault lab requires an independent disposable VM")
		}
	} else {
		if os.Getenv("GITHUB_ACTIONS") != "true" ||
			os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
			os.Getenv("GITHUB_REPOSITORY") != "ach1992/simple-tun-link" ||
			os.Getenv("GITHUB_EVENT_NAME") != "pull_request" {
			t.Fatal("MASQUE managed lab is restricted to its disposable hosted PR fixture")
		}
		var event struct {
			Repository struct {
				FullName string `json:"full_name"`
			}
			PullRequest struct {
				Head struct {
					Repo struct {
						FullName string `json:"full_name"`
					}
				}
				Base struct {
					Repo struct {
						FullName string `json:"full_name"`
					}
				}
			} `json:"pull_request"`
		}
		raw, err := os.ReadFile(os.Getenv("GITHUB_EVENT_PATH"))
		if err != nil || json.Unmarshal(raw, &event) != nil ||
			event.Repository.FullName != "ach1992/simple-tun-link" ||
			event.PullRequest.Head.Repo.FullName != event.Repository.FullName ||
			event.PullRequest.Base.Repo.FullName != event.Repository.FullName {
			t.Fatal("MASQUE managed lab requires actual same-repository event")
		}
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("MASQUE managed lab root unavailable or not private")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		t.Fatal("MASQUE managed lab root must be root-owned")
	}
	pid1, err := os.ReadFile("/proc/1/comm")
	if err != nil || string(pid1) != "systemd\n" {
		t.Fatal("requires real systemd PID1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 390*time.Second)
	defer cancel()
	cmd := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "/usr/bin/ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("isolated ip %v: %v: %s", args, err, out)
		}
	}
	token, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	suffix := string(token)[4:12]
	ns := "stl-masque-" + suffix
	localIF, peerIF := "stma"+suffix, "stmb"+suffix
	cmd("netns", "add", ns)
	t.Cleanup(func() {
		if out, err := exec.Command("/usr/bin/ip", "netns", "delete", ns).CombinedOutput(); err != nil {
			t.Errorf("owned peer namespace cleanup: %v: %s", err, out)
		}
	})
	cmd("link", "add", localIF, "type", "veth", "peer", "name", peerIF)
	t.Cleanup(func() {
		if out, err := exec.Command("/usr/bin/ip", "link", "delete", localIF).CombinedOutput(); err != nil {
			t.Errorf("owned veth cleanup: %v: %s", err, out)
		}
	})
	cmd("link", "set", peerIF, "netns", ns)
	cmd("addr", "add", "198.51.100.21/30", "dev", localIF)
	cmd("link", "set", localIF, "up")
	cmd("-n", ns, "link", "set", "lo", "up")
	cmd("-n", ns, "addr", "add", "198.51.100.22/30", "dev", peerIF)
	cmd("-n", ns, "link", "set", peerIF, "up")

	executable := filepath.Join(root, "stl")
	localRoot := filepath.Join(root, "local")
	if err := os.Mkdir(localRoot, 0700); err != nil {
		t.Fatal(err)
	}
	host, err := masquehost.New(localRoot, executable)
	if err != nil {
		t.Fatal(err)
	}
	traceHost := &masqueLabInspectionHost{Host: host}
	impl, err := masquebackend.New(traceHost)
	if err != nil {
		t.Fatal(err)
	}
	traceBackend := &masqueLabVerificationBackend{Backend: impl}
	runner := linux.ExecRunner{}
	gre, err := grebackend.New(grebackend.Options{
		Runner: runner, Routes: linux.RouteResolver{Runner: runner},
		Firewall:   linux.IPTablesFirewall{Runner: runner, Locks: state.NewLockManager(localRoot)},
		Collisions: linux.CollisionInspector{Snapshotter: linux.HostSnapshotter{Runner: runner}},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := &runtimeOptions{stateRoot: localRoot, backends: []backend.Backend{traceBackend, gre},
		masqueRetirementHost: host, mtuManager: managedmtu.HostMTUManager{Runner: runner, SetByIndex: linux.SetLinkMTUByIndex}}
	engine, err := buildRuntimeEngine(*opts)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(localRoot)

	type fixture struct {
		link     domain.Link
		peer     domain.Link
		peerRoot string
		proc     *exec.Cmd
	}
	var links []*fixture
	// Retire only successfully committed originals through the actual Engine.
	// If a pending effect is left by failure, preserve its evidence rather
	// than deleting protected material or blindly stopping a name. The
	// disposable runner is discarded by GitHub, never a connected host.
	t.Cleanup(func() {
		for _, f := range links {
			if f.proc != nil && f.proc.Process != nil {
				_ = f.proc.Process.Kill()
				_ = f.proc.Wait()
				f.proc = nil
			}
			c, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			doc, err := store.Load(c)
			if err == nil {
				if _, present := doc.Find(f.link.ID); present {
					_, err = engine.Remove(c, f.link.ID)
				} else if _, pending := doc.FindMASQUEOperation(f.link.ID); pending {
					err = fmt.Errorf("pending fixture original retained for diagnosis")
				}
			}
			cancel()
			if err != nil {
				t.Errorf("fixture cleanup %s: %v", f.link.ID, err)
			}
		}
	})

	startPeer := func(f *fixture) {
		t.Helper()
		config := filepath.Join(f.peerRoot, "masque", string(f.peer.ID), "agent.json")
		f.proc = exec.CommandContext(ctx, "/usr/bin/ip", "netns", "exec", ns, executable, "masque-helper", f.peer.MASQUE.Role, "--config", config, "--tx-queue-length", strconv.FormatUint(uint64(f.peer.TXQueue.Packets), 10))
		f.proc.Stdout, f.proc.Stderr = os.Stdout, os.Stderr
		if err := f.proc.Start(); err != nil {
			t.Fatal(err)
		}
	}
	stopPeer := func(f *fixture) {
		t.Helper()
		if err := f.proc.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = f.proc.Wait()
		f.proc = nil
	}
	pingBoth := func(link domain.Link) bool {
		peer, own := link.Addresses.Peer.Addr().String(), link.Addresses.Local.Addr().String()
		return exec.CommandContext(ctx, "ping", "-q", "-c", "1", "-W", "1", "-I", own, peer).Run() == nil &&
			exec.CommandContext(ctx, "/usr/bin/ip", "netns", "exec", ns, "ping", "-q", "-c", "1", "-W", "1", "-I", peer, own).Run() == nil
	}
	trafficWithin := func(f *fixture, budget time.Duration) {
		t.Helper()
		deadline := time.Now().Add(budget)
		for time.Now().Before(deadline) {
			if pingBoth(f.link) {
				iface, _ := masque.AgentInterfaceName(f.peer.ID)
				output, err := exec.CommandContext(ctx, "/usr/bin/ip", "-n", ns, "-json", "link", "show", "dev", iface).Output()
				var rows []struct {
					TXQueue *uint32 `json:"txqlen"`
				}
				if err != nil || json.Unmarshal(output, &rows) != nil || len(rows) != 1 || rows[0].TXQueue == nil || *rows[0].TXQueue != f.peer.TXQueue.Packets {
					t.Fatalf("peer-local queue not retained: %v %s", err, output)
				}
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatalf("bilateral private traffic not recovered for %s within %s", f.link.MASQUE.TransportName(), budget)
	}
	traffic := func(f *fixture) { t.Helper(); trafficWithin(f, 18*time.Second) }
	observe := func(f *fixture) masquebackend.HostObservation {
		t.Helper()
		o, e := host.Inspect(ctx, f.link)
		if e != nil {
			t.Fatalf("actual runtime observation: %v", e)
		}
		return o
	}
	saved := func(f *fixture) state.LinkRecord {
		t.Helper()
		doc, e := store.Load(ctx)
		if e != nil {
			t.Fatal(e)
		}
		r, found := doc.Find(f.link.ID)
		if !found || len(doc.MASQUEOperations) != 0 {
			t.Fatal("committed fixture lost or pending effect remains")
		}
		return r
	}
	action := func(f *fixture, name, want string, changed bool) {
		t.Helper()
		var out, errOut bytes.Buffer
		id := string(f.link.ID)
		traceHost.lastInspectError = nil
		if code := linkLifecycleCommand([]string{name, id, "--confirm", id, "--json"}, nil, &out, &errOut, opts); code != 0 {
			t.Fatalf("%s failed: %s %s; exact backend Inspect error: %v", name, out.String(), errOut.String(), traceHost.lastInspectError)
		}
		var result lifecycleResultResponse
		if json.Unmarshal(out.Bytes(), &result) != nil || result.Changed != changed || result.LocalActivation == nil || result.LocalActivation.State != want {
			t.Fatalf("%s bad CLI result: %s", name, out.String())
		}
		out.Reset()
		errOut.Reset()
		if code := linkReadCommand([]string{"status", id, "--json"}, &out, &errOut, opts); code != 0 {
			t.Fatalf("status: %s", errOut.String())
		}
		var status linkStatusResponse
		if json.Unmarshal(out.Bytes(), &status) != nil || status.LocalActivation == nil || status.LocalActivation.State != want ||
			!status.Link.LocalActivationSupported || status.Connectivity != "not_measured" {
			t.Fatalf("invalid local status: %s", out.String())
		}
	}
	editQueue := func(f *fixture, policy domain.TXQueuePolicy, wantState string, changed, desiredChanged bool) {
		t.Helper()
		var out, errOut bytes.Buffer
		id := string(f.link.ID)
		raw := "unmanaged"
		if policy.Managed {
			raw = strconv.FormatUint(uint64(policy.Packets), 10)
		}
		if code := linkLifecycleCommand([]string{"set-tx-queue", id, raw, "--preview", "--json"}, nil, &out, &errOut, opts); code != 0 {
			t.Fatalf("queue preview: %s %s", out.String(), errOut.String())
		}
		var preview txQueuePreview
		if json.Unmarshal(out.Bytes(), &preview) != nil || preview.LinkID != f.link.ID || preview.Requested != policy || preview.Current.Saved != f.link.TXQueue {
			t.Fatal("queue preview projection differs from saved/requested intent")
		}
		out.Reset()
		errOut.Reset()
		traceHost.lastInspectError = nil
		if code := linkLifecycleCommand([]string{"set-tx-queue", id, raw, "--confirm", id, "--json"}, nil, &out, &errOut, opts); code != 0 {
			t.Fatalf("queue edit: %s %s; exact backend Inspect error: %v", out.String(), errOut.String(), traceHost.lastInspectError)
		}
		var result lifecycleResultResponse
		if json.Unmarshal(out.Bytes(), &result) != nil || result.Operation != "link_set_tx_queue" || result.Changed != changed || result.DesiredChanged == nil || *result.DesiredChanged != desiredChanged || result.TXQueuePolicy == nil || *result.TXQueuePolicy != policy || result.LocalActivation == nil || result.LocalActivation.State != wantState {
			t.Fatalf("unexpected queue edit result: %s", out.String())
		}
		f.link.TXQueue = policy
		if got := saved(f); got.Desired != f.link || got.Paused != (wantState == "absent") {
			t.Fatal("queue edit changed unrelated saved intent")
		}
		out.Reset()
		errOut.Reset()
		if code := linkReadCommand([]string{"status", id, "--json"}, &out, &errOut, opts); code != 0 {
			t.Fatalf("queue status: %s %s", out.String(), errOut.String())
		}
		var status linkStatusResponse
		if json.Unmarshal(out.Bytes(), &status) != nil || status.TXQueue == nil || status.TXQueue.Saved != policy {
			t.Fatal("saved queue status missing")
		}
		if wantState == "absent" && status.TXQueue.EffectivePackets != nil {
			t.Fatal("absent TUN acquired a measured queue")
		}
		if wantState == "up" && policy.Managed && (status.TXQueue.EffectivePackets == nil || *status.TXQueue.EffectivePackets != policy.Packets || status.TXQueue.State != "matched") {
			t.Fatal("managed queue status not verified")
		}
	}
	editMTU := func(f *fixture, raw, wantState string, changed, desiredChanged bool, mtu int) {
		t.Helper()
		id := string(f.link.ID)
		var out, errOut bytes.Buffer
		policy, err := parseSavedMTUPolicy(raw)
		if err != nil {
			t.Fatal(err)
		}
		want, err := f.link.WithLocalMTU(policy)
		if err != nil {
			t.Fatal(err)
		}
		if code := linkLifecycleCommand([]string{"set-mtu", id, raw, "--confirm", id, "--json"}, nil, &out, &errOut, opts); code != 0 {
			t.Fatalf("MTU edit: %s %s; exact Inspect: %v", out.String(), errOut.String(), traceHost.lastInspectError)
		}
		var result lifecycleResultResponse
		if json.Unmarshal(out.Bytes(), &result) != nil || result.Changed != changed || result.DesiredChanged == nil || *result.DesiredChanged != desiredChanged || result.LocalActivation == nil || result.LocalActivation.State != wantState {
			t.Fatalf("unexpected MTU result: %s", out.String())
		}
		f.link = want
		if got := saved(f); got.Desired != want || got.Paused != (wantState == "absent") {
			t.Fatal("MTU edit changed unrelated saved intent")
		}
		out.Reset()
		errOut.Reset()
		if code := linkReadCommand([]string{"status", id, "--json"}, &out, &errOut, opts); code != 0 {
			t.Fatalf("MTU status: %s %s", out.String(), errOut.String())
		}
		var status linkStatusResponse
		if json.Unmarshal(out.Bytes(), &status) != nil || status.MASQUEMTU == nil || status.MASQUEMTU.Saved != policy || status.MASQUEMTU.StartupBytes != want.MASQUERuntimeMTU() {
			t.Fatalf("invalid MTU status: %s", out.String())
		}
		if wantState == "absent" && status.MASQUEMTU.EffectiveBytes != nil {
			t.Fatal("absent TUN reported live MTU")
		}
		if wantState == "up" && (status.MASQUEMTU.EffectiveBytes == nil || *status.MASQUEMTU.EffectiveBytes != mtu) {
			t.Fatalf("owned TUN MTU not verified: %s", out.String())
		}
	}
	normalSource := netip.MustParseAddr("198.51.100.21")
	newFixture := func(i int, transport, role string, localSource netip.Addr) *fixture {
		t.Helper()
		id, err := domain.NewLinkID()
		if err != nil {
			t.Fatal(err)
		}
		link := domain.Link{ID: id, Backend: domain.BackendMASQUE, Encapsulation: domain.EncapTLS,
			Underlay:  domain.Underlay{Local: localSource, Peer: netip.MustParseAddr("198.51.100.22")},
			Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix(fmt.Sprintf("10.252.%d.1/32", 97+i)), Peer: netip.MustParsePrefix(fmt.Sprintf("10.252.%d.2/32", 97+i))},
			MASQUE:    domain.MASQUEOptions{Role: "listen", TCPPort: 59443, TLSServerName: localSource.String(), PublicTLS: true},
			MTU:       domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1280},
		}
		if transport == "h3" {
			link.MASQUE.Transport = domain.MASQUETransportH3
			link.MASQUE.TCPPort = 0
			link.MASQUE.UDPPort = 59443
		}
		if role == "dial" {
			link.MASQUE.Role = "dial"
			link.MASQUE.TLSServerName = "198.51.100.22"
			if transport == "h3" {
				link.MASQUE.UDPPort++
			} else {
				link.MASQUE.TCPPort++
			}
		}
		peer := link
		peer.MASQUE.Role = "dial"
		if role == "dial" {
			peer.MASQUE.Role = "listen"
		}
		peer.TXQueue = domain.TXQueuePolicy{Managed: true, Packets: uint32(777 + i)}
		peer.Underlay.Local, peer.Underlay.Peer = link.Underlay.Peer, link.Underlay.Local
		peer.Addresses.Local, peer.Addresses.Peer = link.Addresses.Peer, link.Addresses.Local
		pair, err := masque.GeneratePair(id, link.MASQUE.TLSServerName, 7)
		if err != nil {
			t.Fatal(err)
		}
		peerRoot := filepath.Join(root, fmt.Sprintf("peer-%d-%s-%s", i, transport, role))
		if err := os.Mkdir(peerRoot, 0700); err != nil {
			t.Fatal(err)
		}
		link, own, err := masquehost.BuildMaterial(localRoot, link, pair)
		if err != nil {
			t.Fatal(err)
		}
		// Encode the real private peer offer using the provider's canonical
		// source root, distinct from this lab's second endpoint runtime root.
		// The lab's endpoint-local queue setting is not transferable.
		receiver := peer
		receiver.TXQueue = domain.TXQueuePolicy{}
		receiver, originalFiles, offerErr := masquehost.BuildMaterial(localRoot, receiver, pair)
		if offerErr != nil {
			t.Fatal("cannot build original fixture handoff")
		}
		defer masquehost.ClearFiles(originalFiles)
		offer := masqueOfferV1{SchemaVersion: 1, Sender: link, Receiver: receiver, ReceiverMaterial: originalFiles}
		if err := offer.Validate(localRoot); err != nil {
			t.Fatal("invalid original fixture handoff")
		}
		originalRaw, offerErr := json.Marshal(offer)
		if offerErr != nil {
			t.Fatal("cannot encode original fixture handoff")
		}
		defer clear(originalRaw)
		originalDigest := setupLinkConfirmation(string(originalRaw))
		peer, files, err := masquehost.BuildMaterial(peerRoot, peer, pair)
		pair.Clear()
		if err != nil {
			masquehost.ClearFiles(own)
			t.Fatal(err)
		}
		err = masquehost.StageFiles(peerRoot, peer, files)
		masquehost.ClearFiles(files)
		if err != nil {
			masquehost.ClearFiles(own)
			t.Fatal(err)
		}
		f := &fixture{link: link, peer: peer, peerRoot: peerRoot}
		links = append(links, f)
		senderCtx := app.WithCarrierSenderHandoff(ctx, originalDigest, func() error {
			snap, err := state.NewFileStore(localRoot).Load(ctx)
			if err != nil {
				return err
			}
			pending, found := snap.FindPendingSender(link.ID)
			if !found || pending.Link != link || pending.HandoffSHA256 != originalDigest {
				return errors.New("original sender reservation not durable before publication")
			}
			return nil
		})
		_, err = engine.EnsureWithMASQUEProvision(senderCtx, link, func() error { return masquehost.StageFiles(localRoot, link, own) }, nil)
		masquehost.ClearFiles(own)
		if err != nil {
			t.Fatalf("actual managed Ensure without running peer: %v", err)
		}
		originalHost := observe(f)
		if !originalHost.RuntimeReady {
			t.Fatal("original systemd invocation/TUN not ready")
		}
		before := saved(f)
		var verificationOut, verificationErr bytes.Buffer
		if code := linkVerifyHandoffCommand([]string{"--backend", "masque", "--stdin", "--confirm", originalDigest, "--json"},
			bytes.NewReader(originalRaw), &verificationOut, &verificationErr, opts); code != 0 {
			t.Fatal("real committed MASQUE verification rejected original material")
		}
		var verified handoffVerificationResult
		if err := json.Unmarshal(verificationOut.Bytes(), &verified); err != nil ||
			verified.LinkID != link.ID || verified.Verification != (app.SenderHandoffVerification{Phase: "committed", Proof: "original_digest"}) {
			t.Fatal("incorrect original MASQUE proof")
		}
		currentHost := observe(f)
		if !reflect.DeepEqual(before, saved(f)) || currentHost.InvocationID != originalHost.InvocationID ||
			currentHost.InterfaceIndex != originalHost.InterfaceIndex {
			t.Fatal("saved-only original verification changed state or real host identity")
		}
		t.Logf("MASQUE_ORIGINAL_SENDER_VERIFICATION=PASS role=%s transport=%s", role, transport)
		startPeer(f)
		traffic(f)
		return f
	}
	for i, transport := range []string{"h2", "h3"} {
		newFixture(i, transport, "listen", normalSource)
	}
	if faultVM {
		// The two genuine helpers have established bilateral traffic. Stop
		// only the exact original generation, keeping the committed intent.
		quiesce := func(f *fixture) {
			t.Helper()
			stopPeer(f)
			before := observe(f)
			if !before.RuntimeReady {
				t.Fatal("fault fixture has no established original helper")
			}
			if _, err := host.Stop(ctx, f.link, before); err != nil {
				t.Fatal(err)
			}
			after := observe(f)
			if after.UnitExists || after.UnitActive || after.InterfaceExists {
				t.Fatal("original service/TUN vacancy was not independently observed")
			}
			_ = saved(f)
		}
		remove := func(f *fixture, incomplete bool) {
			t.Helper()
			id := string(f.link.ID)
			var out, diag bytes.Buffer
			code := linkLifecycleCommand([]string{"remove", id, "--confirm", id, "--json"}, nil, &out, &diag, opts)
			if incomplete {
				var failure lifecycleFailureResponse
				if code == 0 || json.Unmarshal(out.Bytes(), &failure) != nil ||
					failure.Outcome != "removed_cleanup_incomplete" || failure.PartialResult == nil || !failure.PartialResult.Removed ||
					failure.Error == nil || failure.Error.ReasonCode != "masque_material_retirement_incomplete" {
					t.Fatalf("expected truthful post-commit retirement refusal: %d %s %s", code, out.String(), diag.String())
				}
			} else {
				var result lifecycleResultResponse
				if code != 0 || json.Unmarshal(out.Bytes(), &result) != nil || !result.Removed {
					t.Fatalf("vacant Remove failed: %d %s %s; Inspect: %v", code, out.String(), diag.String(), traceHost.lastInspectError)
				}
			}
			snap, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, found := snap.Find(f.link.ID); found {
				t.Fatal("removed Link still committed")
			}
			if _, found := snap.FindMASQUEOperation(f.link.ID); found {
				t.Fatal("Remove journal was not consumed")
			}
			r, found := snap.FindMASQUERemovalReceipt(f.link.ID)
			if !found || r.Link != f.link || r.Retired == incomplete {
				t.Fatal("exact removal/retirement receipt disagrees with outcome")
			}
		}
		h2, h3 := links[0], links[1]
		siblingBefore, siblingSaved := observe(h3), saved(h3)
		quiesce(h2)
		// A missing launch executable must not prevent no-effect Remove.
		// Restore our fixture executable even on a failed assertion, before
		// the outer fixture attempts cleanup of its independent live helper.
		func() {
			if err := os.Rename(executable, executable+".missing"); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Rename(executable+".missing", executable); err != nil {
					t.Error(err)
				}
			}()
			remove(h2, false)
		}()
		if observe(h3) != siblingBefore || !reflect.DeepEqual(saved(h3), siblingSaved) {
			t.Fatal("vacant H2 Remove changed independent H3 owner")
		}
		traffic(h3)
		t.Log("MASQUE_H2_VACANT_MISSING_EXECUTABLE_PEER_OFFLINE_SIBLING=PASS")

		quiesce(h3)
		cmd("addr", "del", "198.51.100.21/30", "dev", localIF)
		material := filepath.Join(localRoot, "masque", string(h3.link.ID))
		tlsPath := filepath.Join(material, "server-cert.pem")
		backup := filepath.Join(root, "original-server-cert.pem")
		if err := os.Rename(tlsPath, backup); err != nil {
			t.Fatal(err)
		}
		// A changed file is not the original generation, even though its
		// name, mode and owner match. Do not silently erase it on Remove.
		if err := os.WriteFile(tlsPath, []byte("independent changed fixture certificate"), 0600); err != nil {
			t.Fatal(err)
		}
		remove(h3, true)
		got, err := os.ReadFile(tlsPath)
		if err != nil || string(got) != "independent changed fixture certificate" {
			t.Fatal("unverified replacement material was not preserved")
		}
		id := string(h3.link.ID)
		var out, diag bytes.Buffer
		if code := linkMASQUERetirementCommand([]string{id, "--confirm", id, "--json"}, &out, &diag, opts); code == 0 {
			t.Fatal("changed material authorized retirement")
		}
		// Only the fixture owner replaces its own intentional fault with
		// the exact original file. Receipt-bound retirement can now finish.
		if err := os.Rename(backup, tlsPath); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		diag.Reset()
		if code := linkMASQUERetirementCommand([]string{id, "--confirm", id, "--json"}, &out, &diag, opts); code != 0 {
			t.Fatalf("receipt-bound retry failed: %d %s %s", code, out.String(), diag.String())
		}
		if _, err := os.Lstat(material); !os.IsNotExist(err) {
			t.Fatal("original material survived verified retirement")
		}
		t.Log("MASQUE_H3_VACANT_CHANGED_TLS_MISSING_UNDERLAY_RECEIPT_RETRY=PASS")

		// Loss of the entire material parent is a different failure from a
		// partial/changed generation. Use a fresh, established fixture and
		// remove only the known test-owned directory after runtime vacancy.
		cmd("addr", "add", "198.51.100.21/30", "dev", localIF)
		third := newFixture(2, "h2", "listen", normalSource)
		quiesce(third)
		parent := filepath.Join(localRoot, "masque")
		entries, err := os.ReadDir(parent)
		if err != nil || len(entries) != 1 || entries[0].Name() != string(third.link.ID) {
			t.Fatal("material fault requires exactly the one fixture generation")
		}
		// Move the exact fixture generation out of the STL root rather
		// than deleting it; verify that this independent copy stays intact.
		archive := filepath.Join(root, "independent-material-copy")
		if err := os.Rename(parent, archive); err != nil {
			t.Fatal(err)
		}
		remove(third, false)
		if _, err := os.Stat(filepath.Join(archive, string(third.link.ID), "agent.json")); err != nil {
			t.Fatal("independent material copy was affected")
		}
		t.Log("MASQUE_VACANT_MISSING_MATERIAL_PARENT=PASS")
		return
	}
	for _, f := range links {
		sample := qualifyPassiveTraffic(t, opts, f.link.ID, func(ctx context.Context) error {
			_, err := runner.Run(ctx, "ping", "-n", "-c", "2", "-i", "0.1", "-W", "1", "-I", f.link.Addresses.Local.Addr().String(), f.link.Addresses.Peer.Addr().String())
			return err
		})
		current := observe(f)
		if current.TXQueueKnown && current.TXQueuePackets > 0 && (sample.Observation.TXQueuePackets == nil || *sample.Observation.TXQueuePackets != current.TXQueuePackets) {
			t.Fatal("sample queue differs from verified host readback")
		}
		t.Logf("STL_MASQUE_PASSIVE_TRAFFIC=PASS link=%s", f.link.ID)
	}
	// Simulate the installer's atomic executable swap with identical
	// fixture bytes. Existing invocations retain the now-unlinked inode;
	// the lifecycle must still identify them and create a new incarnation.
	if out, err := exec.Command("/usr/bin/cp", "-p", executable, executable+".next").CombinedOutput(); err != nil {
		t.Fatalf("stage executable update: %v: %s", err, out)
	}
	if err := os.Rename(executable+".next", executable); err != nil {
		t.Fatal(err)
	}
	for _, f := range links {
		if !observe(f).RuntimeReady {
			t.Fatal("canonical executable update stranded original invocation")
		}
	}
	// Deterministically cross the final observation/dispatch boundary
	// against the actual manager. A referenced unit can reincarnate its
	// process, but cannot be collected and recreated as a different unit
	// owner while the reference is held. All effects here are fixture-only.
	f := links[0]
	name := "simple-tun-link-masque-" + string(f.link.ID) + ".service"
	waitFor := func(predicate func(masquebackend.HostObservation) bool) masquebackend.HostObservation {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			o, err := host.Inspect(ctx, f.link)
			if err == nil && predicate(o) {
				return o
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("MASQUE generation transition not observed")
		return masquebackend.HostObservation{}
	}
	vacancy := func(o masquebackend.HostObservation) bool {
		return !o.UnitExists && !o.InterfaceExists && !o.UnitActive
	}
	reincarnate := func(old masquebackend.HostObservation) masquebackend.HostObservation {
		t.Helper()
		pidfd, err := unix.PidfdOpen(old.ProcessID, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(pidfd)
		if now := observe(f); now != old {
			t.Fatal("fixture process changed before intentional failure")
		}
		if err := unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0); err != nil {
			t.Fatal(err)
		}
		return waitFor(func(o masquebackend.HostObservation) bool {
			return o.RuntimeReady && o.UnitGeneration == old.UnitGeneration && o.InvocationID != old.InvocationID
		})
	}
	lease, err := systemdunit.OpenUnitLease(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if err := lease.RefExisting(ctx); err != nil {
		t.Fatal(err)
	}
	original := observe(f)
	successor := reincarnate(original)
	if _, err := host.Stop(ctx, f.link, original); err == nil || observe(f) != successor {
		t.Fatal("stale Host.Stop affected manager reincarnation")
	}
	// This dispatch uses the reference acquired before the invocation
	// changed. It may stop the SAME unit owner, not a replacement owner.
	if err := lease.Job(ctx, "Stop"); err != nil {
		t.Fatal(err)
	}
	stopped := observe(f)
	if !stopped.UnitExists || !stopped.UnitOwned || stopped.UnitGeneration != original.UnitGeneration || stopped.InterfaceExists || stopped.UnitActive {
		t.Fatal("referenced Stop did not preserve the quiescent original definition")
	}
	competitor, err := systemdunit.OpenUnitLease(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer competitor.Close()
	foreignSpec := systemdunit.TransientService{Description: "STL disposable unrelated owner fixture", Executable: "/usr/bin/sleep", Args: []string{"30"}, RestartDelay: 3 * time.Second}
	if err := competitor.Create(ctx, foreignSpec); !errors.Is(err, systemdunit.ErrUnitExists) {
		t.Fatalf("referenced unit must reject replacement with UnitExists: %v", err)
	}
	if o := observe(f); o.UnitGeneration != original.UnitGeneration || !o.UnitOwned || o.UnitActive {
		t.Fatal("failed replacement attempt disturbed original unit")
	}
	if err := lease.Job(ctx, "Stop"); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	lease.Close()
	absent := waitFor(vacancy)
	// Once reference is released, a different owner can legitimately
	// acquire the name. Neither a stale plan nor a rollback may stop it.
	if err := competitor.Create(ctx, foreignSpec); err != nil {
		t.Fatal(err)
	}
	foreign := observe(f)
	if !foreign.UnitExists || foreign.UnitOwned {
		t.Fatal("foreign synthetic definition was misclassified")
	}
	if _, _, err := host.Start(ctx, f.link, absent); err == nil {
		t.Fatal("stale Start adopted foreign definition")
	}
	if _, err := host.Stop(ctx, f.link, successor); err == nil {
		t.Fatal("stale Stop admitted foreign replacement")
	}
	if o := observe(f); !o.UnitExists || o.UnitOwned {
		t.Fatal("stale operations consumed foreign replacement")
	}
	if err := competitor.Job(ctx, "Stop"); err != nil {
		t.Fatal(err)
	}
	if err := competitor.Release(ctx); err != nil {
		t.Fatal(err)
	}
	competitor.Close()
	absent = waitFor(vacancy)
	started, undo, err := host.Start(ctx, f.link, absent)
	if err != nil || undo == nil {
		t.Fatalf("fixture Start compensation setup: %v", err)
	}
	successor = reincarnate(started)
	if err := undo(ctx); err == nil || observe(f) != successor {
		t.Fatal("stale Start compensation stopped an unverified successor")
	}
	if _, err := host.Stop(ctx, f.link, successor); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Repair(ctx, f.link.ID, nil); err != nil {
		t.Fatal(err)
	}
	traffic(f)
	traffic(links[1])
	t.Log("STL_MASQUE_REFERENCED_UNIT_GENERATION_BOUNDARY_PASS")
	for i, f := range links {
		sibling := links[1-i]
		original := observe(f)
		siblingRuntime, siblingState := observe(sibling), saved(sibling)
		before := saved(f)
		if i == 1 {
			stopPeer(f)
		} // H3 explicitly pauses/resumes without a peer.
		action(f, "pause", "absent", true)
		paused := saved(f)
		if !paused.Paused || paused.Desired != before.Desired || paused.MASQUELastEffectNonce == before.MASQUELastEffectNonce {
			t.Fatal("paused state not committed")
		}
		action(f, "pause", "absent", false)
		policy := domain.TXQueuePolicy{Managed: true, Packets: uint32(513 + i)}
		editQueue(f, policy, "absent", false, true)
		editMTU(f, "1200", "absent", false, true, 0)
		if _, err := engine.Repair(ctx, f.link.ID, nil); err == nil {
			t.Fatal("ordinary repair resumed paused Link")
		}
		if _, err := engine.RestoreAll(ctx); err != nil {
			t.Fatal(err)
		}
		if got := observe(f); got.UnitExists || got.InterfaceExists {
			t.Fatal("restore revived paused Link")
		}
		traffic(sibling)
		action(f, "resume", "up", true)
		resumed := observe(f)
		if !resumed.MatchesTXQueue(policy) || resumed.MTUBytes != 1200 {
			t.Fatal("Resume did not restore saved local queue")
		}
		if resumed.InvocationID == original.InvocationID || resumed.InvocationID == "" {
			t.Fatal("Resume did not establish a new exact systemd invocation")
		}
		if i == 1 {
			startPeer(f)
		}
		traffic(f)
		action(f, "resume", "up", false)
		editQueue(f, policy, "up", false, false)
		if observe(f) != resumed {
			t.Fatal("identical queue edit restarted the selected Link")
		}
		editMTU(f, "1200", "up", false, false, 1200)
		editMTU(f, "unmanaged", "up", false, true, 1200)
		if observe(f).UnitGeneration != resumed.UnitGeneration {
			t.Fatal("MTU no-op/opt-out recreated helper")
		}
		editMTU(f, "1280", "up", true, true, 1280)
		traffic(f)
		traffic(sibling)
		policy.Packets += 100
		editQueue(f, policy, "up", true, true)
		if got := observe(f); !got.MatchesTXQueue(policy) || got.UnitGeneration == resumed.UnitGeneration {
			t.Fatal("queue edit did not verify a new owned definition")
		}
		traffic(f)
		action(f, "restart", "up", true)
		restarted := observe(f)
		if !restarted.MatchesTXQueue(policy) {
			t.Fatal("Restart lost local queue policy")
		}
		if restarted.InvocationID == resumed.InvocationID || restarted.InvocationID == "" {
			t.Fatal("Restart did not establish a new exact systemd invocation")
		}
		traffic(f)
		if after := observe(sibling); after != siblingRuntime || saved(sibling).MASQUELastEffectNonce != siblingState.MASQUELastEffectNonce {
			t.Fatal("independent sibling generation changed")
		}
		traffic(sibling)
		t.Logf("MASQUE_MANAGED_%s_PAUSE_RESUME_RESTART_TRAFFIC_SIBLING=PASS", strings.ToUpper(string(f.link.MASQUE.TransportName())))
	}
	// Reuse the exact process-failure fixture to verify that a manager-only
	// reincarnation reapplies the immutable local queue without an Engine call.
	for i := range links {
		f = links[i]
		sibling := links[1-i]
		prior, siblingPrior := observe(f), observe(sibling)
		priorSaved := saved(f)
		next := reincarnate(prior)
		if !next.MatchesTXQueue(f.link.TXQueue) || !reflect.DeepEqual(saved(f), priorSaved) || observe(sibling) != siblingPrior {
			t.Fatal("manager-only recreation lost queue, changed State or disturbed sibling")
		}
		// A SIGKILL of H3 does not send CONNECTION_CLOSE. The existing
		// QUIC idle timeout is 75s; allow its normal reconnect/backoff
		// here, unlike a graceful lifecycle transition. No product timer
		// is changed, and the original peer process stays running.
		budget := 18 * time.Second
		if f.link.MASQUE.TransportName() == domain.MASQUETransportH3 {
			budget = 110 * time.Second
		}
		trafficWithin(f, budget)
		if _, err := host.Stop(ctx, f.link, next); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.RestoreAll(ctx); err != nil {
			t.Fatal(err)
		}
		if !observe(f).MatchesTXQueue(f.link.TXQueue) {
			t.Fatal("RestoreAll did not recreate saved queue")
		}
		traffic(f)
		// The driver may give zero a distinct datapath effect. Validate
		// configuration/readback, not throughput or delivery at zero.
		editQueue(f, domain.TXQueuePolicy{Managed: true}, "up", true, true)
		if !observe(f).MatchesTXQueue(domain.TXQueuePolicy{Managed: true}) {
			t.Fatal("explicit zero not accepted by this TUN")
		}
		editQueue(f, domain.TXQueuePolicy{}, "up", true, true)
		traffic(f)
		t.Logf("MASQUE_%s_TX_QUEUE_RECREATION_ZERO_UNMANAGED=PASS", strings.ToUpper(f.link.MASQUE.TransportName()))
	}
	// Exercise the replacement through the same CLI action dispatcher used
	// by automation and the PTY menu. The disposable peer namespace stands
	// in for the independent server, with actual bilateral private packets.
	exerciseReplacement := func(f, sibling *fixture, commit, foreignCollision bool, successorUnderlay domain.Underlay) {
		originalWasPaused := saved(f).Paused
		t.Helper()
		id, err := domain.NewLinkID()
		if err != nil {
			t.Fatal(err)
		}
		next := domain.Link{ID: id, Backend: domain.BackendGRE, Encapsulation: domain.EncapNative,
			Underlay: successorUnderlay, MTU: f.link.MTU,
			Addresses: domain.LinkAddresses{Local: netip.PrefixFrom(f.link.Addresses.Local.Addr(), 30), Peer: netip.PrefixFrom(f.link.Addresses.Peer.Addr(), 30)},
			GRE:       domain.GREOptions{KeyEnabled: true, Key: 4201}}
		siblingBefore, siblingSaved := observe(sibling), saved(sibling)
		run := func(action, confirmation string, peer bool) replacementResponse {
			t.Helper()
			traceHost.lastInspectError = nil
			traceBackend.lastVerifyError = nil
			r, err := executeReplacementAction(ctx, opts, action, f.link.ID, next, confirmation, false, peer)
			if err != nil {
				// Same disposable fixture evidence policy as action/queue
				// checks. No raw credentials, State or command output dump.
				t.Fatalf("replacement %s (%s/%s): %v; exact backend Inspect error: %v; exact backend Verify error: %v",
					action, f.link.MASQUE.TransportName(), f.link.MASQUE.Role, err,
					traceHost.lastInspectError, traceBackend.lastVerifyError)
			}
			return r
		}
		// An overlapping route in a separate, unused table exercises live
		// foreign inventory without modifying the runner's routing policy.
		foreign := func(action string) {
			cmd("route", action, f.link.Addresses.Peer.String(), "dev", localIF, "table", "17234")
		}
		if foreignCollision {
			foreign("add")
			if _, err := engine.PreviewReplacement(ctx, f.link.ID, next); err == nil {
				t.Fatal("foreign overlap admitted in preview")
			}
			foreign("del")
		}
		p := run("preview", "", false)
		originalRuntime := observe(f)
		r := run("stage", p.Confirmation, false)
		if r.Phase != state.ReplacementStaged || observe(f) != originalRuntime {
			t.Fatal("staging changed original runtime")
		}
		if originalWasPaused {
			if !saved(f).Paused || !vacancy(observe(f)) {
				t.Fatal("stage revived paused original")
			}
		} else {
			traffic(f)
		}
		offer := run("peer-setup", "", false)
		decoded, err := pairing.DecodeSetupLink(offer.SetupLink)
		if err != nil || decoded.IsSensitive() || decoded.ReceiverLink().Addresses.Local != next.Addresses.Peer || decoded.ReceiverLink().MTU != (domain.MTUPolicy{}) {
			t.Fatal("invalid replacement peer handoff")
		}
		peer := decoded.ReceiverLink()
		// Local cutover is not peer verification. The remote original is
		// deliberately stopped before the local successor is applied.
		if !originalWasPaused {
			stopPeer(f)
		}
		r = run("cutover", p.Confirmation, false)
		if r.Phase != state.ReplacementTrial || !r.LocalVerified || r.PeerConnectivity != "not_measured" || !vacancy(observe(f)) {
			t.Fatal("incorrect offline cutover evidence")
		}
		material := filepath.Join(localRoot, "masque", string(f.link.ID), "agent.json")
		if _, err := os.Stat(material); err != nil {
			t.Fatal("original protected material missing in trial", err)
		}
		name, err := grebackend.InterfaceName(next.ID)
		if err != nil {
			t.Fatal(err)
		}
		if nic, err := net.InterfaceByName(name); err != nil || nic.MTU != next.MTU.Bytes {
			t.Fatal("successor local MTU not preserved", err)
		}
		peerName := "stgpeer"
		cmd("-n", ns, "link", "add", peerName, "type", "gre", "local", peer.Underlay.Local.String(), "remote", peer.Underlay.Peer.String(), "key", strconv.FormatUint(uint64(peer.GRE.Key), 10))
		cmd("-n", ns, "addr", "add", peer.Addresses.Local.String(), "dev", peerName)
		cmd("-n", ns, "link", "set", peerName, "mtu", "1280", "up")
		deadline := time.Now().Add(18 * time.Second)
		for !pingBoth(next) {
			if time.Now().After(deadline) {
				t.Fatal("bilateral successor GRE traffic failed")
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !run("verify", p.Confirmation, false).LocalVerified {
			t.Fatal("trial verification not confirmed")
		}
		if commit {
			r = run("commit", p.Confirmation, true)
			s, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			receipt, ok := s.FindMASQUERemovalReceipt(f.link.ID)
			if !r.Completed || !ok || !receipt.Retired || len(s.Replacements) != 0 || !pingBoth(next) {
				t.Fatal("commit not verified")
			}
			if _, err := os.Stat(material); !os.IsNotExist(err) {
				t.Fatal("committed material not retired")
			}
			if _, err := engine.Remove(ctx, next.ID); err != nil {
				t.Fatal(err)
			}
			cmd("-n", ns, "link", "delete", peerName)
		} else {
			cmd("-n", ns, "link", "delete", peerName)
			if foreignCollision {
				foreign("add")
				if _, err := engine.AdvanceReplacement(ctx, f.link.ID, p.Confirmation, "rollback", false); err == nil || !vacancy(observe(f)) {
					t.Fatal("rollback restored onto foreign route")
				}
				foreign("del")
				r = run("continue", p.Confirmation, false)
			} else {
				r = run("rollback", p.Confirmation, false)
			}
			if !r.Completed || saved(f).Paused != originalWasPaused || saved(f).Desired != f.link {
				t.Fatal("original intent not restored")
			}
			if originalWasPaused {
				if !vacancy(observe(f)) {
					t.Fatal("paused original activated during rollback")
				}
				if _, err := os.Stat(material); err != nil {
					t.Fatal("paused original material lost", err)
				}
				t.Log("STL_REPLACEMENT_PAUSED_ORIGINAL_MISSING_UNDERLAY_ROLLBACK=PASS")
			} else {
				startPeer(f)
				traffic(f)
				if f.link.TXQueue.Managed {
					if !observe(f).MatchesTXQueue(f.link.TXQueue) {
						t.Fatal("replacement rollback lost managed source TX queue")
					}
					t.Log("STL_REPLACEMENT_MANAGED_SOURCE_TX_QUEUE_RESTORED=PASS")
				}
			}
		}
		if observe(sibling) != siblingBefore || !reflect.DeepEqual(saved(sibling), siblingSaved) {
			t.Fatal("replacement affected unrelated sibling")
		}
		traffic(sibling)
		if !originalWasPaused {
			t.Logf("STL_REPLACEMENT_%s_%s_COMMIT_%t_BILATERAL=PASS", strings.ToUpper(string(f.link.MASQUE.TransportName())), strings.ToUpper(f.link.MASQUE.Role), commit)
		}
	}
	// Existing listener fixtures cover reversible transfer/rollback for both
	// transports. Complement with dial originals and explicit final retirement.
	editQueue(links[0], domain.TXQueuePolicy{Managed: true, Packets: 963}, "up", true, true)
	traffic(links[0])
	exerciseReplacement(links[0], links[1], false, true, links[0].link.Underlay)
	exerciseReplacement(links[1], links[0], false, false, links[1].link.Underlay)
	for i, transport := range []string{"h2", "h3"} {
		dial := newFixture(i+2, transport, "dial", normalSource)
		exerciseReplacement(dial, links[0], true, false, dial.link.Underlay)
	}
	// A separately assigned address on our disposable veth represents an
	// old physical endpoint no longer assigned after the original is paused.
	oldSource := netip.MustParseAddr("198.51.100.25")
	cmd("addr", "add", oldSource.String()+"/32", "dev", localIF)
	cmd("-n", ns, "route", "add", oldSource.String()+"/32", "dev", peerIF)
	paused := newFixture(4, "h2", "dial", oldSource)
	stopPeer(paused)
	action(paused, "pause", "absent", true)
	cmd("addr", "del", oldSource.String()+"/32", "dev", localIF)
	cmd("-n", ns, "route", "del", oldSource.String()+"/32", "dev", peerIF)
	if err := masquehost.VerifyLocalUnderlay(oldSource); err == nil {
		t.Fatal("old physical source still assigned")
	}
	availableUnderlay := domain.Underlay{Local: normalSource, Peer: paused.link.Underlay.Peer}
	exerciseReplacement(paused, links[0], false, false, availableUnderlay)
	exerciseReplacement(paused, links[0], true, false, availableUnderlay)
	t.Log("STL_REPLACEMENT_PAUSED_ORIGINAL_MISSING_UNDERLAY_COMMIT=PASS")
	for _, f := range links[:2] {
		action(f, "pause", "absent", true)
		if _, err := engine.Remove(ctx, f.link.ID); err != nil {
			t.Fatal(err)
		}
		after, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		receipt, ok := after.FindMASQUERemovalReceipt(f.link.ID)
		if !ok || !receipt.Retired {
			t.Fatal("paused Remove did not retire exact original material")
		}
		if got := observe(f); got.UnitExists || got.InterfaceExists {
			t.Fatal("paused Remove revived host")
		}
	}
	t.Log("STL_MASQUE_MANAGED_LIFECYCLE_REAL_SYSTEMD_TUN_PASS")
}
