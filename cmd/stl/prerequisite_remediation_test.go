package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestSelectedTUNMachineMenuArtifactVerificationParity(t *testing.T) {
	for _, sel := range []tunnelOption{
		{backend: domain.BackendMASQUE, mode: domain.EncapTLS},
		{backend: domain.BackendSpoof, mode: domain.EncapNative},
		{backend: domain.BackendSpoof, mode: domain.EncapNative, managedIngress: true},
	} {
		for _, tc := range []struct {
			name, initial, after, missing string
			ready                         bool
		}{
			{"builtin", "builtin", "builtin", "", true},
			{"verified", "installed_artifact", "installed_artifact", "", true},
			{"missing inspector", "inspection_tool_missing", "installed_artifact", "kmod", true},
			{"provider and inspector", "missing_modular_artifact", "installed_artifact", "linux-modules-extra-test kmod", true},
			{"damaged after preparation", "inspection_tool_missing", "artifact_unindexed", "kmod", false},
			{"unindexed", "artifact_unindexed", "artifact_unindexed", "", false},
			{"unknown", "unknown", "unknown", "", false},
		} {
			t.Run(string(sel.backend)+"/"+fmt.Sprint(sel.managedIngress)+"/"+tc.name, func(t *testing.T) {
				initial := selectedPackagePreview{
					kernelRelease: "test", kernelScope: "running",
					modules:  []selectedModuleObservation{{"tun", tc.initial}},
					packages: "iproute2", missing: tc.missing,
				}
				if tc.missing != "" {
					initial.packages += " " + tc.missing
					initial.aptInstall = tc.missing + "=1"
					initial.aptDigest = "exact-plan"
				}
				after := initial
				after.missing = ""
				after.aptInstall = ""
				after.modules = []selectedModuleObservation{{"tun", tc.after}}
				prepared := false
				installs := 0
				preview := func(_ context.Context, got tunnelOption) (selectedPackagePreview, error) {
					if got != sel {
						t.Fatalf("wrong selected scope: %+v", got)
					}
					if prepared {
						return after, nil
					}
					return initial, nil
				}
				ops := menuPackagePreparationOps{
					preview: preview, canPrepare: func(io.Reader, io.Writer) bool { return true },
					install: func(_ context.Context, _, _ io.Writer, args ...string) error {
						if !slices.Equal(args, selectedPackagePrepareArgs(sel, initial)) {
							t.Fatalf("wrong PREPARE %v", args)
						}
						installs++
						prepared = true
						return nil
					},
				}
				answer := "YES\n"
				if tc.missing != "" {
					answer = "PREPARE\nYES\n"
				}
				input := strings.NewReader(answer)
				reader := bufio.NewReader(input)
				var out, errs bytes.Buffer
				result := menuPrepareSelectedPackagesWithOps(input, reader, &out, &errs, sel, nil, ops)
				next, err := readMenuAnswer(reader)
				if result.canContinue != tc.ready || next != "YES" || err != nil || (installs == 1) != (tc.missing != "") {
					t.Fatalf("guided verification or independent Link consent drift: %+v %q %v %s", result, next, err, out.String())
				}
				// Machine command's final artifact status uses the same
				// evidence classification; verify actual command exit codes.
				for _, scope := range []string{"running", "installed"} {
					initial.kernelScope = scope
					after.kernelScope = scope
					prepared = false
					machineOps := prerequisiteCommandOps{
						preview: func(ctx context.Context, s tunnelOption, _ string) (selectedPackagePreview, error) {
							return preview(ctx, s)
						},
						snapshot: func(context.Context, *runtimeOptions) linux.CapabilityReport {
							t.Fatal("TUN artifact proof must not invoke native module preparation")
							return nil
						},
						prepare: func(_ context.Context, s tunnelOption, p selectedPackagePreview) error {
							if s != sel || p.kernelScope != scope {
								t.Fatal("wrong machine scope")
							}
							prepared = true
							return nil
						},
					}
					args := []string{"--backend", string(sel.backend), "--encapsulation", string(sel.mode), "--json"}
					if sel.managedIngress {
						args = append(args, "--manage-ingress")
					}
					plan := makePrerequisitePlan(sel, initial, nil)
					out.Reset()
					errs.Reset()
					if code := linkPrerequisiteCommandWithOps("prepare-prerequisites", append(slices.Clone(args), "--confirm", "stale"), &out, &errs, nil, machineOps); code == 0 || prepared {
						t.Fatal("stale machine consent reached PREPARE")
					}
					out.Reset()
					errs.Reset()
					code := linkPrerequisiteCommandWithOps("prepare-prerequisites", append(slices.Clone(args), "--confirm", plan.Confirmation), &out, &errs, nil, machineOps)
					if (code == 0) != tc.ready || !prepared {
						t.Fatalf("machine/menu mismatch scope=%s code=%d %s %s", scope, code, out.String(), errs.String())
					}
				}
			})
		}
	}
}

func TestSavedRepairPrerequisiteSelectionUsesCommittedModeAndIngress(t *testing.T) {
	for _, m := range providerModes() {
		record := state.LinkRecord{Desired: domain.Link{Backend: m.Backend, Encapsulation: m.Encapsulation}}
		for _, managed := range []bool{false, true} {
			if managed && m.Backend != domain.BackendSpoof {
				continue
			}
			record.Desired.Spoof.ManageIngress = managed
			sel, eligible := savedRepairPrerequisiteSelection(record, false)
			if !eligible || sel.backend != m.Backend || sel.mode != m.Encapsulation || sel.managedIngress != managed || selectedPackageBackends(sel) == "" {
				t.Fatalf("active saved mode lost prerequisite scope: %+v %v", sel, eligible)
			}
			if _, eligible := savedRepairPrerequisiteSelection(record, true); eligible {
				t.Fatal("MTU edit gained preparation")
			}
			record.Paused = true
			if _, eligible := savedRepairPrerequisiteSelection(record, false); eligible {
				t.Fatal("paused Link gained preparation")
			}
			record.Paused = false
		}
	}
}

func TestQuickReceiverScopedRecoveryRequiresFreshPositiveObservation(t *testing.T) {
	const receiver = "192.0.2.20"
	positive := greReceiverInventory("eth0", receiver)
	ambiguous := strings.TrimSuffix(positive, "]") + "," + strings.TrimPrefix(greReceiverInventory("eth1", receiver), "[")
	for _, tc := range []struct {
		name, inventory, answer         string
		initialErr, afterErr, errorPlan error
		want                            importReceiverStatus
		calls, installs                 int
		failed                          bool
	}{
		{"missing then assigned", positive, "PREPARE", exec.ErrNotFound, nil, nil, importReceiverAssigned, 2, 1, false},
		{"missing then wrong", greReceiverInventory("eth0", "192.0.2.21"), "PREPARE", exec.ErrNotFound, nil, nil, importReceiverNotAssigned, 2, 1, false},
		{"missing then ambiguous", ambiguous, "PREPARE", exec.ErrNotFound, nil, nil, importReceiverAmbiguous, 2, 1, false},
		{"missing then failed read", positive, "PREPARE", exec.ErrNotFound, errors.New("read failed"), nil, importReceiverUnverified, 2, 1, false},
		{"declined", positive, "", exec.ErrNotFound, nil, nil, importReceiverInspectionToolMissing, 1, 0, true},
		{"unavailable signed plan", positive, "PREPARE", exec.ErrNotFound, nil, errors.New("signed plan unavailable"), importReceiverInspectionToolMissing, 1, 0, true},
		{"wrong without missing", greReceiverInventory("eth0", "192.0.2.21"), "PREPARE", nil, nil, nil, importReceiverNotAssigned, 1, 0, false},
		{"ambiguous without missing", ambiguous, "PREPARE", nil, nil, nil, importReceiverAmbiguous, 1, 0, false},
		{"ordinary failed read", positive, "PREPARE", errors.New("denied"), nil, nil, importReceiverUnverified, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &greReceiverProbe{inventory: tc.inventory, err: tc.initialErr}
			preview := ImportPreviewResponse{LocalUnderlay: receiver, Backend: domain.BackendIPsec, Encapsulation: domain.EncapESP}
			inspection := tunnelOption{backend: receiverInspectionBackend}
			var out, errs bytes.Buffer
			installs := 0
			ready := false
			ops := menuPackagePreparationOps{
				preview: func(_ context.Context, sel tunnelOption) (selectedPackagePreview, error) {
					if sel != inspection {
						t.Fatal("receiver recovery selected backend packages")
					}
					if tc.errorPlan != nil {
						return selectedPackagePreview{}, tc.errorPlan
					}
					if ready {
						return selectedPackagePreview{packages: "iproute2"}, nil
					}
					return selectedPackagePreview{packages: "iproute2", missing: "iproute2", aptInstall: "iproute2=1"}, nil
				},
				canPrepare: func(io.Reader, io.Writer) bool { return true },
				install: func(_ context.Context, _, _ io.Writer, args ...string) error {
					if !slices.Equal(args, []string{"prepare", "--backends", "receiver-inspection", "--expected-missing", "iproute2", "--expected-apt-plan", "iproute2=1"}) {
						t.Fatalf("broadened recovery: %v", args)
					}
					installs++
					ready = true
					probe.err = tc.afterErr
					return nil
				},
			}
			input := strings.NewReader(tc.answer + "\nYES\n")
			reader := bufio.NewReader(input)
			status, failed := reviewQuickImportReceiver(&out, probe, preview, func() bool {
				return menuPrepareSelectedPackagesWithOps(input, reader, &out, &errs, inspection, nil, ops).canContinue
			})
			if status != tc.want || failed != tc.failed || probe.calls != tc.calls || installs != tc.installs {
				t.Fatalf("wrong receiver recovery status=%v failed=%v reads=%d installs=%d output=%s", status, failed, probe.calls, installs, out.String())
			}
			if strings.Contains(out.String(), "Import this tunnel?") {
				t.Fatal("recovery invoked actual import")
			}
			if status == importReceiverAssigned {
				next, e := readMenuAnswer(reader)
				if e != nil || next != "YES" {
					t.Fatal("recovery consumed independent Import consent")
				}
			}
		})
	}
}

// Unknown metadata and positive running capability are different facts.
// The fallback is never used to bless damage, an absent selected provider,
// another kernel, or failed post-install artifact verification.
func TestGuidedRunningTUNWitnessDoesNotRelaxArtifactPreparation(t *testing.T) {
	for _, sel := range []tunnelOption{
		{backend: domain.BackendMASQUE, mode: domain.EncapTLS},
		{backend: domain.BackendSpoof, mode: domain.EncapNative, managedIngress: true},
	} {
		for _, tc := range []struct {
			name, scope, release, status, missing, after string
			witness, want                                bool
			observations, installs                       int
		}{
			{"unknown healthy running", "running", runningKernelRelease(), "unknown", "", "", true, true, 1, 0},
			{"unknown unverified runtime", "running", runningKernelRelease(), "unknown", "", "", false, false, 1, 0},
			{"unknown installed", "installed", "another-kernel", "unknown", "", "", true, false, 0, 0},
			{"wrong running identity", "running", "another-kernel", "unknown", "", "", true, false, 0, 0},
			{"damaged", "running", runningKernelRelease(), "artifact_unindexed", "", "", true, false, 0, 0},
			{"absent provider", "running", runningKernelRelease(), "missing_modular_artifact", "", "", true, false, 0, 0},
			{"not configured", "running", runningKernelRelease(), "not_configured", "", "", true, false, 0, 0},
			{"built in", "running", runningKernelRelease(), "builtin", "", "", true, true, 0, 0},
			{"missing provider still unverified", "running", runningKernelRelease(), "missing_modular_artifact", "linux-modules-extra-test kmod", "unknown", true, false, 0, 1},
			{"damaged after inspection tooling", "running", runningKernelRelease(), "inspection_tool_missing", "kmod", "artifact_unindexed", true, false, 0, 1},
			{"provider installed and verified", "running", runningKernelRelease(), "missing_modular_artifact", "linux-modules-extra-test kmod", "installed_artifact", true, true, 0, 1},
		} {
			t.Run(string(sel.backend)+"/"+tc.name, func(t *testing.T) {
				plan := selectedPackagePreview{kernelRelease: tc.release, kernelScope: tc.scope, packages: "iproute2", missing: tc.missing,
					modules: []selectedModuleObservation{{"tun", tc.status}}}
				if tc.missing != "" {
					plan.packages += " " + tc.missing
					plan.aptInstall = tc.missing + "=1"
					plan.aptDigest = "exact"
				}
				after := plan
				after.missing, after.aptInstall = "", ""
				after.modules = []selectedModuleObservation{{"tun", tc.after}}
				observations, installs := 0, 0
				ops := menuPackagePreparationOps{
					preview: func(_ context.Context, got tunnelOption) (selectedPackagePreview, error) {
						if got != sel {
							t.Fatal("selection changed")
						}
						if installs != 0 {
							return after, nil
						}
						return plan, nil
					},
					canPrepare: func(io.Reader, io.Writer) bool { return true },
					install: func(_ context.Context, _, _ io.Writer, args ...string) error {
						if !slices.Equal(args, selectedPackagePrepareArgs(sel, plan)) {
							t.Fatal("exact consent changed")
						}
						installs++
						return nil
					},
					observeRunningTUN: func(context.Context) bool { observations++; return tc.witness },
				}
				answer := "REPAIR\n"
				if tc.missing != "" {
					answer = "PREPARE\n" + answer
				}
				in := strings.NewReader(answer)
				reader := bufio.NewReader(in)
				var out, errs bytes.Buffer
				got := menuPrepareSelectedPackagesWithOps(in, reader, &out, &errs, sel, nil, ops)
				if got.canContinue != tc.want || observations != tc.observations || installs != tc.installs {
					t.Fatalf("result=%+v runtime reads=%d installs=%d output=%s", got, observations, installs, out.String())
				}
				if tc.missing == "" && got.approvedFor(sel) {
					t.Fatal("read-only runtime witness authorized preparation")
				}
				if answer, err := readMenuAnswer(reader); err != nil || answer != "REPAIR" {
					t.Fatal("preparation consumed independent REPAIR")
				}
				if tc.status == "unknown" {
					if p := makePrerequisitePlan(sel, plan, nil); p.ArtifactStatus != "unverified" || p.Modules[0].Status != "unknown" {
						t.Fatal("machine artifact projection was promoted by live observation")
					}
					if tc.want && (!strings.Contains(out.String(), "tun: unknown") || !strings.Contains(out.String(), "Running TUN verified") || strings.Contains(out.String(), "Type PREPARE")) {
						t.Fatalf("misleading readiness report: %s", out.String())
					}
				}
			})
		}
	}
}

// Reuse the real Spoof backend's exact-claim validation and stronger
// queue-target observer rather than trusting the passive name/alias status.
type runningTUNSpoofHostFixture struct {
	spoofbackend.HostObservation
	witness      backend.LocalActivation
	witnessErr   error
	witnessCalls int
}

func (h *runningTUNSpoofHostFixture) Inspect(context.Context, domain.Link) (spoofbackend.HostObservation, error) {
	return h.HostObservation, nil
}
func (*runningTUNSpoofHostFixture) Preflight(context.Context, domain.Link, bool) error {
	return errors.New("unexpected mutation preflight")
}
func (*runningTUNSpoofHostFixture) StartObserved(context.Context, domain.Link, spoofbackend.HostObservation) (spoofbackend.HostObservation, backend.Rollback, error) {
	return spoofbackend.HostObservation{}, nil, errors.New("unexpected start")
}
func (*runningTUNSpoofHostFixture) StopObserved(context.Context, domain.Link, spoofbackend.HostObservation) (backend.Rollback, error) {
	return nil, errors.New("unexpected stop")
}
func (h *runningTUNSpoofHostFixture) ObserveQueueTarget(context.Context, domain.Link) (backend.LocalActivation, error) {
	h.witnessCalls++
	return h.witness, h.witnessErr
}

func (h *runningTUNSpoofHostFixture) VerifyLocalAttachment(ctx context.Context, l domain.Link, _ spoofbackend.HostObservation) (backend.LocalActivation, error) {
	return h.ObserveQueueTarget(ctx, l)
}

func TestSpoofStatusPublishesVerifiedAttachment(t *testing.T) {
	ctx := t.Context()
	link := domain.Link{
		ID: "lnk_1234567890abcdef1234567890abcdef", Backend: domain.BackendSpoof, Encapsulation: domain.EncapUDP,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.1"), Peer: netip.MustParseAddr("192.0.2.2")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.248.55.1/32"), Peer: netip.MustParsePrefix("10.248.55.2/32")},
		Spoof: domain.SpoofOptions{Role: "creator", SourceFile: "/root/stl/spoof/sources.txt", OuterProtocol: "udp",
			ListenPort: 48001, PeerPort: 48002, LocalPublicKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), MaterialSHA256: strings.Repeat("a", 64)},
	}
	h := &runningTUNSpoofHostFixture{HostObservation: spoofbackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true,
		InterfaceExists: true, InterfaceOwned: true, AddressReady: true, PeerRoute: true, RuntimeReady: true, InterfaceIndex: 21},
		witness: backend.LocalActivation{State: "up", IfIndex: 21}}
	b, err := spoofbackend.New(h)
	if err != nil {
		t.Fatal(err)
	}
	o, err := b.Inspect(ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.Plan(ctx, backend.Request{Operation: backend.OperationEnsure, Link: link}, o)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	record, err := (state.LinkRecord{Desired: link, OwnedResources: p.Resources()}).WithProviderIdentity(state.LinkRecord{}, true)
	if err != nil {
		t.Fatal(err)
	}
	store := state.NewFileStore(root)
	if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(record); return nil }); err != nil {
		t.Fatal(err)
	}
	check := func(want string, index int) {
		t.Helper()
		code, raw, stderr := readCLI(t, root, []backend.Backend{b}, "link", "status", string(link.ID), "--json")
		var got linkStatusResponse
		if code != 0 || stderr != "" || json.Unmarshal([]byte(raw), &got) != nil ||
			got.Link.ID != link.ID || got.Link.ProviderIdentity != record.ProviderIdentity ||
			got.SavedObservationConsistency != "canonical_link_lease" ||
			got.LocalActivation == nil || got.LocalActivation.State != want || got.LocalActivation.IfIndex != index ||
			got.InterfaceVerified != (want == "up") || got.Connectivity == "authenticated_bilateral" ||
			!got.Link.LocalActivationSupported {
			t.Fatalf("wrong attachment projection: %d %s %s", code, raw, stderr)
		}
		if want == "up" && got.Link.ThroughputInterface == "" {
			t.Fatal("missing committed private interface name")
		}
	}
	check("up", 21)
	h.witnessErr = errors.New("unverified live descriptor")
	check("unknown", 0)
	h.witnessErr = nil
	h.witness.IfIndex = 22
	check("unknown", 0)
	h.HostObservation = spoofbackend.HostObservation{}
	h.witness = backend.LocalActivation{State: "absent"}
	check("absent", 0)
	// An unresolved local journal reserves the committed identity but does
	// not attest an operational attachment or a passive traffic interval.
	h.HostObservation = spoofbackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true,
		InterfaceExists: true, InterfaceOwned: true, AddressReady: true, PeerRoute: true, RuntimeReady: true, InterfaceIndex: 21}
	h.witness = backend.LocalActivation{State: "up", IfIndex: 21}
	op := state.LocalHostOperation{Phase: state.LocalHostPrepared, Intent: link, Operation: "ensure",
		Nonce: strings.Repeat("a", 32), BaselineDigest: strings.Repeat("b", 64),
		PriorDigest: state.LocalOwnerDigest(record, true), Resources: record.OwnedResources}
	if err := store.Update(ctx, func(s *state.Snapshot) error { s.LocalHostOperations = append(s.LocalHostOperations, op); return nil }); err != nil {
		t.Fatal(err)
	}
	calls := h.witnessCalls
	code, raw, _ := readCLI(t, root, []backend.Backend{b}, "link", "status", string(link.ID), "--json")
	var blocked linkStatusResponse
	if code == 0 || json.Unmarshal([]byte(raw), &blocked) != nil || blocked.Error == nil ||
		blocked.Error.ReasonCode != "local_host_recovery_required" || blocked.Link.ProviderIdentity != record.ProviderIdentity ||
		blocked.InterfaceVerified || blocked.LocalActivation == nil || blocked.LocalActivation.State != "unknown" ||
		blocked.LocalActivation.IfIndex != 0 || h.witnessCalls != calls {
		t.Fatalf("pending recovery incorrectly attributed: %d %s", code, raw)
	}
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := samplingRecord(snapshot, link.ID); err == nil {
		t.Fatal("pending recovery permitted passive attribution")
	}

}

func TestRunningTUNWitnessUsesOriginalCommittedOwnership(t *testing.T) {
	ctx := t.Context()
	f := newMenuMASQUEFixture(t, false)
	s, err := f.store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := s.Find(f.id)
	if !ok || !observeRunningTUN(ctx, f.options, &rec) || !observeRunningTUN(ctx, f.options, nil) {
		t.Fatal("canonical MASQUE original runtime not recognized")
	}
	// Exact selected owner only, not a different healthy Link.
	other := rec
	other.Desired.ID = "lnk_99999999999999999999999999999999"
	if observeRunningTUN(ctx, f.options, &other) {
		t.Fatal("selected Repair borrowed a sibling witness")
	}
	f.host.observed.InterfaceOwned = false
	if observeRunningTUN(ctx, f.options, &rec) || observeRunningTUN(ctx, f.options, nil) {
		t.Fatal("foreign/unverified MASQUE TUN was accepted")
	}
	f.host.observed.InterfaceOwned = true
	f.host.observed.RuntimeReady = false
	if observeRunningTUN(ctx, f.options, &rec) {
		t.Fatal("partial MASQUE runtime accepted")
	}

	key := make([]byte, 32)
	key[0] = 1
	spoof := domain.Link{
		ID: "lnk_99999999999999999999999999999999", Backend: domain.BackendSpoof, Encapsulation: domain.EncapNative,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.10"), Peer: netip.MustParseAddr("192.0.2.11")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.71.10.1/32"), Peer: netip.MustParsePrefix("10.71.10.2/32")},
		Spoof: domain.SpoofOptions{Role: "creator", SourceFile: "/root/stl/spoof/sources.txt", ListenPort: 42001, PeerPort: 42002,
			BindIPv4: netip.MustParseAddr("192.0.2.10"), LocalPublicKey: base64.RawURLEncoding.EncodeToString(key),
			MaterialSHA256: strings.Repeat("a", 64), OuterProtocol: "icmp", ManageIngress: true, IngressInterface: "eth0"},
	}
	h := &runningTUNSpoofHostFixture{HostObservation: spoofbackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true,
		InterfaceExists: true, InterfaceOwned: true, AddressReady: true, PeerRoute: true, RuntimeReady: true, InterfaceIndex: 21},
		witness: backend.LocalActivation{State: "up", IfIndex: 21}}
	b, err := spoofbackend.New(h)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := b.Inspect(ctx, spoof)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.Plan(ctx, backend.Request{Operation: backend.OperationEnsure, Link: spoof}, obs)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := state.NewFileStore(root)
	saved := state.LinkRecord{Desired: spoof, OwnedResources: p.Resources()}
	if err := store.Update(ctx, func(s *state.Snapshot) error { s.Upsert(saved); return nil }); err != nil {
		t.Fatal(err)
	}
	opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}}
	if !observeRunningTUN(ctx, opts, &saved) || h.witnessCalls != 1 {
		t.Fatal("strong original Spoof witness not consumed")
	}
	h.witnessErr = errors.New("helper descriptor not owned")
	// Both observation and queue paths now consume the strong witness.
	if a, e := b.ObserveLocalActivation(ctx, spoof, saved.OwnedResources); e == nil || a.State != "unknown" {
		t.Fatal("unverified descriptor promoted by passive status")
	}
	if observeRunningTUN(ctx, opts, &saved) || h.witnessCalls != 3 {
		t.Fatal("passive Spoof status substituted for fd proof")
	}
	h.witnessErr = nil
	h.witness.IfIndex = 0
	if observeRunningTUN(ctx, opts, &saved) {
		t.Fatal("unverified interface generation accepted")
	}
	h.witness.IfIndex = 21
	if err := store.Update(ctx, func(s *state.Snapshot) error { saved.OwnedResources = nil; s.Upsert(saved); return nil }); err != nil {
		t.Fatal(err)
	}
	calls := h.witnessCalls
	if observeRunningTUN(ctx, opts, &saved) || h.witnessCalls != calls {
		t.Fatal("unowned claims reached Spoof live witness")
	}
}
