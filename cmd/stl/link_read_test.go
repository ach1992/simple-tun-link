package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"

	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	ipipbackend "github.com/ach1992/simple-tun-link/internal/backend/ipip"
	l2tpbackend "github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func fixtureReadLink(id string, local, peer string, backendKind domain.Backend) domain.Link {
	return domain.Link{
		ID: domain.LinkID(id), DisplayName: "private_key=DO_NOT_EXPOSE_OR_LOG",
		Backend: backendKind, Encapsulation: domain.EncapNative,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.1"), Peer: netip.MustParseAddr("192.0.2.2")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix(local), Peer: netip.MustParsePrefix(peer)},
	}
}

func storeReadLinks(t *testing.T, root string, links ...domain.Link) {
	t.Helper()
	if err := state.NewFileStore(root).Update(context.Background(), func(snapshot *state.Snapshot) error {
		for _, link := range links {
			snapshot.Upsert(state.LinkRecord{Desired: link})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func readCLI(t *testing.T, root string, backends []backend.Backend, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runWithRuntime(args, &stdout, &stderr, &runtimeOptions{stateRoot: root, backends: backends})
	return code, stdout.String(), stderr.String()
}

type readTestBackend struct {
	backend.Backend
	state   grebackend.DiagnosticState
	err     error
	calls   int
	observe func(context.Context, domain.Link)
}

func (*readTestBackend) Kind() domain.Backend { return domain.BackendGRE }

func (b *readTestBackend) DiagnosticState(ctx context.Context, link domain.Link) (grebackend.DiagnosticState, error) {
	b.calls++
	if b.observe != nil {
		b.observe(ctx, link)
	}
	if b.err != nil {
		return grebackend.DiagnosticState{}, b.err
	}
	return b.state, nil
}

func TestLinkListReportsConfiguredMultipleLinksWithoutSecrets(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	first := fixtureReadLink("lnk_11111111111111111111111111111111", "10.80.20.0/31", "10.80.20.1/31", domain.BackendGRE)
	second := fixtureReadLink("lnk_22222222222222222222222222222222", "10.80.30.0/31", "10.80.30.1/31", domain.BackendIPIP)
	storeReadLinks(t, root, second, first)
	code, stdout, stderr := readCLI(t, root, nil, "link", "list", "--json")
	if code != 0 || stderr != "" || strings.Contains(stdout, "private_key") || strings.Contains(stdout, "DO_NOT_EXPOSE") {
		t.Fatalf("leaked desired state or failed list: code=%d output=%q error=%q", code, stdout, stderr)
	}
	var payload linkListResponse
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != jsonSchemaVersion || len(payload.Links) != 2 || payload.Links[0].ID != first.ID ||
		payload.Links[1].ID != second.ID || payload.Links[0].LocalAddress != first.Addresses.Local.String() {
		t.Fatalf("incorrect ordered list: %+v", payload)
	}
	code, stdout, stderr = readCLI(t, root, nil, "link", "list")
	if code != 0 || stderr != "" || strings.Contains(stdout, "private_key") ||
		!strings.Contains(stdout, "Configured Links (not a live connectivity check)") {
		t.Fatalf("unsafe list human output: code=%d output=%q err=%q", code, stdout, stderr)
	}
}

func TestLinkListEmptyDoesNotCreateStateDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "no-state")
	code, stdout, stderr := readCLI(t, root, nil, "link", "list", "--json")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "\"links\":[]") {
		t.Fatalf("empty state list: %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only command created state dir: %v", err)
	}
}

func TestLinkStatusProvesLiveGREBeforeClaimingOperational(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	link := fixtureReadLink("lnk_33333333333333333333333333333333", "10.80.40.0/31", "10.80.40.1/31", domain.BackendGRE)
	storeReadLinks(t, root, link)
	name, _ := grebackend.InterfaceName(link.ID)
	inspector := &readTestBackend{state: grebackend.DiagnosticState{
		Interface: name, IfIndex: 77, Encapsulation: domain.EncapNative, InterfaceCounters: linux.InterfaceCounters{RXPackets: new(uint64(5)), TXPackets: new(uint64(6))},
	}}
	code, stdout, stderr := readCLI(t, root, []backend.Backend{inspector}, "link", "status", string(link.ID), "--json")
	if code != 0 || stderr != "" || inspector.calls != 1 || strings.Contains(stdout, "private_key") {
		t.Fatalf("failed or leaked live status: code=%d stdout=%q stderr=%q calls=%d", code, stdout, stderr, inspector.calls)
	}
	var got linkStatusResponse
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != 1 || !got.InterfaceVerified || got.Link.ID != link.ID || got.GREState == nil ||
		got.GREState.Interface != name || (got.GREState.TXPackets == nil || *got.GREState.TXPackets != 6) || got.Connectivity != "not_measured" {
		t.Fatalf("unverified operational claim: %+v", got)
	}
	code, stdout, stderr = readCLI(t, root, []backend.Backend{inspector}, "link", "status", string(link.ID))
	if code != 0 || stderr != "" || !strings.Contains(stdout, "connectivity not measured") || strings.Contains(stdout, "private_key") {
		t.Fatalf("bad human status: %d %q %q", code, stdout, stderr)
	}
}

func TestLinkStatusUnavailableIsNonzeroAndSecretSafe(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	link := fixtureReadLink("lnk_44444444444444444444444444444444", "10.80.50.0/31", "10.80.50.1/31", domain.BackendGRE)
	storeReadLinks(t, root, link)
	inspector := &readTestBackend{err: errors.New("private_key=DO_NOT_EXPOSE_OR_LOG")}
	code, stdout, stderr := readCLI(t, root, []backend.Backend{inspector}, "link", "status", string(link.ID), "--json")
	if code != 1 || stderr != "" || strings.Contains(stdout, "private_key") || strings.Contains(stdout, "DO_NOT_EXPOSE") {
		t.Fatalf("error path leaked or silently passed: %d %q %q", code, stdout, stderr)
	}
	var got linkReadErrorResponse
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != 1 || got.Error.Code != stlerr.CodeInspect || got.Error.Detail == "" {
		t.Fatalf("unstructured status failure: %+v", got)
	}
}

func TestLinkReadInvalidAndUnsupportedAreNotFalseSuccess(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	link := fixtureReadLink("lnk_55555555555555555555555555555555", "10.80.60.0/31", "10.80.60.1/31", domain.BackendIPIP)
	storeReadLinks(t, root, link)
	for _, tc := range []struct {
		args     []string
		code     int
		category stlerr.Code
	}{
		{[]string{"link", "status", string(link.ID), "--json"}, 4, stlerr.CodeUnsupported},
		{[]string{"link", "status", "lnk_invalid", "--json"}, 2, stlerr.CodeInvalid},
		{[]string{"link", "status", "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--json"}, 2, stlerr.CodeInvalid},
		{[]string{"link", "list", "bad", "--json"}, 2, stlerr.CodeInvalid},
		{[]string{"link", "status", "--json"}, 2, stlerr.CodeInvalid},
	} {
		code, stdout, stderr := readCLI(t, root, nil, tc.args...)
		if code != tc.code || stderr != "" || strings.Contains(stdout, "private_key") {
			t.Fatalf("bad status error code/safety: args=%v code=%d out=%q err=%q", tc.args, code, stdout, stderr)
		}
		if strings.HasSuffix(strings.Join(tc.args, " "), "--json") && len(tc.args) >= 3 && tc.args[len(tc.args)-1] == "--json" {
			var payload linkReadErrorResponse
			if json.Unmarshal([]byte(stdout), &payload) != nil || payload.SchemaVersion != 1 ||
				payload.Error == nil || payload.Error.Code != tc.category {
				t.Fatalf("bad JSON error schema: %q", stdout)
			}
		}
	}
}

func TestLinkListUnreadableStateDoesNotExposeRawBytes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "state.json"), []byte("private_key=DO_NOT_EXPOSE"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := readCLI(t, root, nil, "link", "list", "--json")
	if code != 1 || stderr != "" || strings.Contains(stdout, "private_key") {
		t.Fatalf("corrupted state error leaked raw content: %d %q %q", code, stdout, stderr)
	}
}

func TestLinkStatusRejectsInconsistentBackendIdentity(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	link := fixtureReadLink("lnk_66666666666666666666666666666666", "10.80.70.0/31", "10.80.70.1/31", domain.BackendGRE)
	storeReadLinks(t, root, link)
	name, _ := grebackend.InterfaceName(link.ID)
	for _, tc := range []struct {
		name   string
		mutate func(*grebackend.DiagnosticState)
	}{
		{"foreign interface", func(s *grebackend.DiagnosticState) { s.Interface = "foreign0" }},
		{"missing ifindex", func(s *grebackend.DiagnosticState) { s.IfIndex = 0 }},
		{"wrong encapsulation", func(s *grebackend.DiagnosticState) { s.Encapsulation = domain.EncapGUE }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := grebackend.DiagnosticState{Interface: name, IfIndex: 77, Encapsulation: domain.EncapNative}
			tc.mutate(&observed)
			inspector := &readTestBackend{state: observed}
			code, stdout, stderr := readCLI(t, root, []backend.Backend{inspector}, "link", "status", string(link.ID), "--json")
			if code != 1 || stderr != "" {
				t.Fatalf("trusted mismatched backend: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			var response linkStatusResponse
			if err := json.Unmarshal([]byte(stdout), &response); err != nil ||
				response.Error == nil || response.Error.Code != stlerr.CodeInspect ||
				response.InterfaceVerified || response.GREState != nil || response.LocalActivation == nil ||
				response.LocalActivation.State != "unknown" || response.Link.DesiredLifecycle != "active" {
				t.Fatalf("mismatched identity was not a structured inspection error: %q %v", stdout, err)
			}
		})
	}
}

// The production adapters prove local ownership separately. This projection
// fixture tests the consumer contract for their observations, including
// failures after an interrupted transition whose durable intent stays active.
type activationStatusFixture struct {
	backend.Backend
	kind                      domain.Backend
	seen                      backend.LocalActivation
	observeErr, diagnosticErr error
	observations, diagnostics int
	expectedClaim             domain.ResourceClaim
}

func (f *activationStatusFixture) Kind() domain.Backend { return f.kind }
func (f *activationStatusFixture) ObserveLocalActivation(_ context.Context, _ domain.Link, claims []domain.ResourceClaim) (backend.LocalActivation, error) {
	f.observations++
	if len(claims) != 1 || claims[0] != f.expectedClaim {
		return backend.LocalActivation{}, errors.New("missing exact committed ownership")
	}
	return f.seen, f.observeErr
}

type greActivationStatusFixture struct{ *activationStatusFixture }

func (f greActivationStatusFixture) DiagnosticState(context.Context, domain.Link) (grebackend.DiagnosticState, error) {
	f.diagnostics++
	return grebackend.DiagnosticState{}, f.diagnosticErr
}

type ipipActivationStatusFixture struct{ *activationStatusFixture }

func (f ipipActivationStatusFixture) DiagnosticState(context.Context, domain.Link) (ipipbackend.DiagnosticState, error) {
	f.diagnostics++
	return ipipbackend.DiagnosticState{}, f.diagnosticErr
}

type l2tpActivationStatusFixture struct{ *activationStatusFixture }

func (f l2tpActivationStatusFixture) DiagnosticState(context.Context, domain.Link) (l2tpbackend.DiagnosticState, error) {
	f.diagnostics++
	return l2tpbackend.DiagnosticState{}, f.diagnosticErr
}

type wgActivationStatusFixture struct{ *activationStatusFixture }

func (f wgActivationStatusFixture) DiagnosticState(context.Context, domain.Link) (wgbackend.DiagnosticState, error) {
	f.diagnostics++
	return wgbackend.DiagnosticState{}, f.diagnosticErr
}

func TestNativeActiveIntentStatusFailurePreservesLocalObservation(t *testing.T) {
	for _, kind := range []domain.Backend{domain.BackendGRE, domain.BackendIPIP, domain.BackendL2TPv3, domain.BackendWireGuard} {
		for _, tc := range []struct {
			name       string
			seen       backend.LocalActivation
			observeErr error
			want       string
		}{
			{"interrupted_pause_down", backend.LocalActivation{State: "down", IfIndex: 77}, nil, "down"},
			{"interrupted_restart_absent", backend.LocalActivation{State: "absent"}, nil, "absent"},
			{"unverified_foreign", backend.LocalActivation{State: "down", IfIndex: 77}, errors.New("private_key=DO_NOT_EXPOSE"), "unknown"},
			{"unverified_index", backend.LocalActivation{State: "down"}, nil, "unknown"},
			{"counter_failure_owned_up", backend.LocalActivation{State: "up", IfIndex: 77}, nil, "up"},
		} {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				link := fixtureReadLink("lnk_44444444444444444444444444444444", "10.80.50.0/31", "10.80.50.1/31", kind)
				name, _ := grebackend.InterfaceName(link.ID)
				if kind == domain.BackendIPIP {
					name, _ = ipipbackend.InterfaceName(link.ID)
				} else if kind == domain.BackendL2TPv3 {
					name, _ = l2tpbackend.InterfaceName(link.ID)
				} else if kind == domain.BackendWireGuard {
					link.Encapsulation = domain.EncapUDP
					completeWireGuardFixture(t, &link, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x32}, 32)))
					name, _ = wgbackend.InterfaceName(link.ID)
				}
				claim := domain.ResourceClaim{Kind: domain.ResourceInterface, Key: name}
				store := state.NewFileStore(root)
				if err := store.Update(context.Background(), func(s *state.Snapshot) error {
					s.Upsert(state.LinkRecord{Desired: link, OwnedResources: []domain.ResourceClaim{claim}})
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				f := &activationStatusFixture{kind: kind, seen: tc.seen, observeErr: tc.observeErr,
					diagnosticErr: errors.New("private_key=DO_NOT_EXPOSE"), expectedClaim: claim}
				var impl backend.Backend = greActivationStatusFixture{f}
				if kind == domain.BackendIPIP {
					impl = ipipActivationStatusFixture{f}
				} else if kind == domain.BackendL2TPv3 {
					impl = l2tpActivationStatusFixture{f}
				} else if kind == domain.BackendWireGuard {
					impl = wgActivationStatusFixture{f}
				}
				code, out, errText := readCLI(t, root, []backend.Backend{impl}, "link", "status", string(link.ID), "--json")
				var got linkStatusResponse
				if code != 1 || errText != "" || json.Unmarshal([]byte(out), &got) != nil ||
					got.Error == nil || got.Error.Code != stlerr.CodeInspect || got.Link.ID != link.ID ||
					got.Link.DesiredLifecycle != "active" || got.InterfaceVerified || got.Connectivity != "not_measured" ||
					got.LocalActivation == nil || got.LocalActivation.State != tc.want ||
					got.GREState != nil || got.IPIPState != nil || got.L2TPv3State != nil || got.WireGuardState != nil || strings.Contains(out, "DO_NOT_EXPOSE") {
					t.Fatalf("partial status: %d %s %s", code, out, errText)
				}
				if (tc.want == "down" || tc.want == "absent") && got.Error.ReasonCode != "local_activation_drift" {
					t.Fatalf("missing drift guidance: %+v", got.Error)
				}
				code, out, errText = readCLI(t, root, []backend.Backend{impl}, "link", "status", string(link.ID))
				if code != 1 || out != "" || !strings.Contains(errText, "desired active; local interface state: "+tc.want) ||
					!strings.Contains(errText, "Peer traffic not tested") || strings.Contains(errText, "DO_NOT_EXPOSE") {
					t.Fatalf("human status: %d %s %s", code, out, errText)
				}
				var menu, menuErr bytes.Buffer
				code = menuShowLocalStatus(link.ID, &menu, &menuErr, &runtimeOptions{stateRoot: root, backends: []backend.Backend{impl}})
				if code != 1 || !strings.Contains(menu.String(), "Desired lifecycle") || !strings.Contains(menu.String(), "Local interface state") ||
					!strings.Contains(menu.String(), tc.want) || strings.Contains(menu.String(), "[OK]") || menuErr.Len() != 0 ||
					f.observations != 3 || f.diagnostics != 3 {
					t.Fatalf("menu partial status: %d %s %s", code, menu.String(), menuErr.String())
				}
				snapshot, err := store.Load(context.Background())
				saved, ok := snapshot.Find(link.ID)
				if err != nil || !ok || saved.Paused || saved.Desired != link {
					t.Fatalf("read-only status modified active intent: %v", err)
				}
			})
		}
	}
}

func TestProviderIntentAndCapabilitiesAreReadOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	id := "lnk_11111111111111111111111111111111"
	code, out, stderr := readCLI(t, root, nil, "link", "intent", id, "--json")
	var absent linkIntentResponse
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &absent) != nil || absent.SavedState != "absent" || absent.Link != nil {
		t.Fatalf("unexpected absent intent: code=%d out=%s stderr=%s", code, out, stderr)
	}
	code, out, stderr = readCLI(t, root, nil, "link", "capabilities", "--json")
	var caps struct {
		SchemaVersion int            `json:"schema_version"`
		Modes         []providerMode `json:"modes"`
	}
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &caps) != nil || caps.SchemaVersion != 1 {
		t.Fatalf("unexpected capabilities: code=%d stderr=%s", code, stderr)
	}
	nativeWG, spoof := false, false
	for _, m := range caps.Modes {
		if m.LocalPrerequisites != "not_checked" || m.RoutedPeerPrefixes != (m.Backend == domain.BackendWireGuard) {
			t.Fatalf("incorrect static capability: %+v", m)
		}
		nativeWG = nativeWG || m.Backend == domain.BackendWireGuard
		spoof = spoof || m.Backend == domain.BackendSpoof
	}
	if !nativeWG || !spoof {
		t.Fatal("missing provider modes")
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only discovery created State: %v", err)
	}
	link := fixtureReadLink(id, "10.80.20.0/31", "10.80.20.1/31", domain.BackendGRE)
	storeReadLinks(t, root, link)
	code, out, stderr = readCLI(t, root, nil, "link", "intent", id, "--json")
	var saved linkIntentResponse
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &saved) != nil || saved.SavedState != "committed" ||
		saved.Link == nil || saved.Link.UnderlayLocal != link.Underlay.Local || saved.Link.GRE == nil ||
		strings.Contains(out, "DO_NOT_EXPOSE_OR_LOG") {
		t.Fatalf("unexpected committed intent: code=%d stderr=%s", code, stderr)
	}
}

// The selected observation excludes only mutations of that Link, not all
// provider operations. It must leave the lease released on return.
func TestProviderStatusHoldsSelectedLinkLeaseOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	link := fixtureReadLink("lnk_33333333333333333333333333333333", "10.80.40.0/31", "10.80.40.1/31", domain.BackendGRE)
	sibling := domain.LinkID("lnk_44444444444444444444444444444444")
	storeReadLinks(t, root, link)
	name, _ := grebackend.InterfaceName(link.ID)
	locks := state.NewLockManager(root)
	inspector := &readTestBackend{state: grebackend.DiagnosticState{Interface: name, IfIndex: 77, Encapsulation: domain.EncapNative}}
	inspector.observe = func(ctx context.Context, _ domain.Link) {
		wait, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer cancel()
		release, err := locks.Acquire(wait, []domain.ResourceClaim{app.LinkLockClaim(link.ID)})
		if err == nil {
			release()
			t.Fatal("selected Link observation lacked canonical lease")
		}
		other, err := locks.Acquire(ctx, []domain.ResourceClaim{app.LinkLockClaim(sibling)})
		if err != nil {
			t.Fatal("independent Link serialized", err)
		}
		other()
	}
	code, out, stderr := readCLI(t, root, []backend.Backend{inspector}, "link", "status", string(link.ID), "--json")
	var result linkStatusResponse
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &result) != nil || result.SavedObservationConsistency != "canonical_link_lease" || !result.InterfaceVerified {
		t.Fatalf("unexpected leased status: %d %s %s", code, out, stderr)
	}
	wait, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, err := locks.Acquire(wait, []domain.ResourceClaim{app.LinkLockClaim(link.ID)})
	if err != nil {
		t.Fatal("leaked observation lease", err)
	}
	release()
}
