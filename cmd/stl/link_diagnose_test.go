package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type readGREDiagnosticBackend struct {
	backend.Backend
	state                grebackend.DiagnosticState
	capability           linux.CapabilityStatus
	err                  error
	capCalls, stateCalls int
}

func (*readGREDiagnosticBackend) Kind() domain.Backend { return domain.BackendGRE }
func (b *readGREDiagnosticBackend) Capability(context.Context, domain.Link) (linux.CapabilityStatus, error) {
	b.capCalls++
	if b.err != nil {
		return linux.CapabilityStatus{}, b.err
	}
	return b.capability, nil
}
func (b *readGREDiagnosticBackend) DiagnosticState(context.Context, domain.Link) (grebackend.DiagnosticState, error) {
	b.stateCalls++
	if b.err != nil {
		return grebackend.DiagnosticState{}, b.err
	}
	return b.state, nil
}

type readGREProbeRunner struct {
	link                     domain.Link
	name                     string
	probes                   int
	commands                 []string
	observedIndex            int
	routeErr                 error
	pingRepliesBeforeFailure int
	pingFailureResult        linux.CommandResult
	pingFailureErr           error
}

func (r *readGREProbeRunner) Run(_ context.Context, name string, args ...string) (linux.CommandResult, error) {
	str := name + " " + strings.Join(args, " ")
	r.commands = append(r.commands, str)
	switch str {
	case "ip -4 -json route get 192.0.2.2 from 192.0.2.1":
		if r.routeErr != nil {
			return linux.CommandResult{}, r.routeErr
		}
		return linux.CommandResult{Stdout: []byte(`[{"dst":"192.0.2.2","dev":"eth0","from":"192.0.2.1","mtu":1420}]`)}, nil
	case "ip -json link show dev eth0":
		return linux.CommandResult{Stdout: []byte(`[{"ifindex":3,"ifname":"eth0","mtu":1500,"flags":["UP"]}]`)}, nil
	case "ip -4 -json address show dev " + r.name:
		row := fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":%d}]}]`,
			r.observedIndex, r.name, r.link.Addresses.Local.Addr().String(), r.link.Addresses.Local.Bits())
		return linux.CommandResult{Stdout: []byte(row)}, nil
	default:
		if name != "env" {
			return linux.CommandResult{}, errors.New("unexpected OS command")
		}
		r.probes++
		if !strings.HasSuffix(str, " "+r.link.Addresses.Peer.Addr().String()) ||
			!strings.Contains(str, " -I "+r.name+" -I "+r.link.Addresses.Local.Addr().String()+" ") {
			return linux.CommandResult{}, fmt.Errorf("probe was not Link-scoped")
		}
		if r.pingFailureErr != nil && r.probes > r.pingRepliesBeforeFailure {
			return r.pingFailureResult, r.pingFailureErr
		}
		peer := r.link.Addresses.Peer.Addr().String()
		dataBytes, _ := strconv.Atoi(args[slices.Index(args, "-s")+1])
		return linux.CommandResult{Stdout: []byte(
			strconv.Itoa(dataBytes+8) + " bytes from " + peer + ": icmp_seq=1 ttl=64 time=0.050 ms\n" +
				"1 packets transmitted, 1 received, 0% packet loss\n")}, nil
	}
}

func fixtureDiagnose(t *testing.T) (string, domain.Link, *readGREDiagnosticBackend, *readGREProbeRunner) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state")
	link := fixtureReadLink("lnk_77777777777777777777777777777777", "10.80.80.0/31", "10.80.80.1/31", domain.BackendGRE)
	storeReadLinks(t, root, link)
	name, err := grebackend.InterfaceName(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	inspector := &readGREDiagnosticBackend{capability: linux.CapabilityStatus{Available: true}, state: grebackend.DiagnosticState{
		Interface: name, IfIndex: 77, Encapsulation: domain.EncapNative, InterfaceCounters: linux.InterfaceCounters{RXPackets: new(uint64(17)), TXPackets: new(uint64(22))},
	}}
	return root, link, inspector, &readGREProbeRunner{link: link, name: name, observedIndex: 77}
}

func execDiagnose(t *testing.T, root string, impl *readGREDiagnosticBackend, probe linux.Runner, args ...string) (int, string, string) {
	t.Helper()
	var bs []backend.Backend
	if impl != nil {
		bs = []backend.Backend{impl}
	}
	var stdout, stderr strings.Builder
	code := runWithRuntime(args, &stdout, &stderr, &runtimeOptions{stateRoot: root, backends: bs, probeRunner: probe})
	return code, stdout.String(), stderr.String()
}

func TestCLIDiagnoseGREProvidesVersionedMeasuredLinkReport(t *testing.T) {
	root, link, inspector, probe := fixtureDiagnose(t)
	code, stdout, stderr := execDiagnose(t, root, inspector, probe, "link", "diagnose", string(link.ID), "--json")
	if code != 0 || stderr != "" || strings.Contains(stdout, "private_key") {
		t.Fatalf("active diagnose failed or leaked: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var payload diagnostics.GREReport
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != 1 || payload.LinkID != link.ID || (payload.State.RXPackets == nil || *payload.State.RXPackets != 17) ||
		!payload.MTU.Verified || payload.MTU.SelectedMTU != 1396 ||
		!payload.Quality.Reachable || payload.Quality.PacketsReceived != 5 {
		t.Fatalf("incorrect measured GRE diagnostic response: %+v", payload)
	}
	if inspector.capCalls != 1 || inspector.stateCalls != 1 || probe.probes != 6 {
		t.Fatalf("unexpected inspection budget: capability=%d state=%d probes=%d", inspector.capCalls, inspector.stateCalls, probe.probes)
	}
	for _, call := range probe.commands {
		if strings.Contains(call, "iptables") || strings.Contains(call, "link set") || strings.Contains(call, "route add") || strings.Contains(call, "private_key") {
			t.Fatalf("diagnostics invoked a mutating or sensitive command: %q", call)
		}
	}
}

func TestCLIDiagnoseManualMTUAndHumanSummary(t *testing.T) {
	root, link, inspector, probe := fixtureDiagnose(t)
	code, stdout, stderr := execDiagnose(t, root, inspector, probe, "link", "diagnose", string(link.ID), "--mtu", "1300", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("manual failed: code=%d out=%q err=%q", code, stdout, stderr)
	}
	var report diagnostics.GREReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatal(err)
	}
	if report.MTU.Mode != "manual" || report.MTU.SelectedMTU != 1300 || report.MTU.Verified ||
		probe.probes != 5 {
		t.Fatalf("manual MTU was falsely auto-verified: %+v probes=%d", report.MTU, probe.probes)
	}
	code, stdout, stderr = execDiagnose(t, root, inspector, probe, "link", "diagnose", string(link.ID))
	if code != 0 || stderr != "" || !strings.Contains(stdout, "probe-confirmed") || !strings.Contains(stdout, "RX 17 packets") {
		t.Fatalf("missing human diagnostic result: code=%d out=%q err=%q", code, stdout, stderr)
	}
}

func TestCLIDiagnoseInvalidAndUnsupportedNeverProbe(t *testing.T) {
	root, link, inspector, probe := fixtureDiagnose(t)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"link", "diagnose", "bad", "--json"}, 2},
		{[]string{"link", "diagnose", "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--json"}, 2},
		{[]string{"link", "diagnose", string(link.ID), "--mtu", "67", "--json"}, 2},
		{[]string{"link", "diagnose", string(link.ID), "--mtu", "65536", "--json"}, 2},
		{[]string{"link", "diagnose", string(link.ID), "--mtu", "1k", "--json"}, 2},
		{[]string{"link", "diagnose", string(link.ID), "--mtu", "1300", "--mtu", "1400", "--json"}, 2},
		{[]string{"link", "diagnose", string(link.ID), "--json", "--json"}, 2},
		{[]string{"link", "diagnose", string(link.ID), "--bad", "--json"}, 2},
	} {
		code, stdout, stderr := execDiagnose(t, root, inspector, probe, tc.args...)
		if code != tc.code || stderr != "" {
			t.Fatalf("invalid request accepted: %v => %d %q %q", tc.args, code, stdout, stderr)
		}
		var out linkReadErrorResponse
		if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.SchemaVersion != 1 || out.Error == nil || out.Error.Code != stlerr.CodeInvalid {
			t.Fatalf("invalid request not structured JSON: %v out=%q", tc.args, stdout)
		}
	}
	if inspector.capCalls != 0 || probe.probes != 0 {
		t.Fatalf("invalid requests touched backend: %d %d", inspector.capCalls, probe.probes)
	}
}

func TestCLIDiagnoseRejectsUnavailableAndMismatchedObservedState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*domain.Link, *readGREDiagnosticBackend, *readGREProbeRunner)
		want   int
	}{
		{"capability missing", func(_ *domain.Link, b *readGREDiagnosticBackend, _ *readGREProbeRunner) {
			b.capability = linux.CapabilityStatus{Reason: "not supported"}
		}, 4},
		{"ifindex changed", func(_ *domain.Link, _ *readGREDiagnosticBackend, r *readGREProbeRunner) { r.observedIndex = 88 }, 1},
		{"state unavailable", func(_ *domain.Link, b *readGREDiagnosticBackend, _ *readGREProbeRunner) {
			b.err = errors.New("private_key=NEVER_LOG")
		}, 1},
		{"unsupported backend", func(l *domain.Link, _ *readGREDiagnosticBackend, _ *readGREProbeRunner) {
			l.Backend = domain.BackendIPIP
		}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, link, b, r := fixtureDiagnose(t)
			tc.mutate(&link, b, r)
			if link.Backend != domain.BackendGRE {
				root = filepath.Join(t.TempDir(), "unsupported")
				storeReadLinks(t, root, link)
			}
			code, stdout, stderr := execDiagnose(t, root, b, r, "link", "diagnose", string(link.ID), "--json")
			if code != tc.want || stderr != "" || strings.Contains(stdout, "private_key") {
				t.Fatalf("bad fail-closed behavior: %d %q %q", code, stdout, stderr)
			}
			var out linkReadErrorResponse
			if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.SchemaVersion != 1 || out.Error == nil {
				t.Fatalf("unstructured failed diagnostics: %q %v", stdout, err)
			}
			if r.probes != 0 {
				t.Fatalf("unsafe diagnostic probe after error: %d", r.probes)
			}
		})
	}
}

func TestCLIDiagnoseDoesNotGuessMTU(t *testing.T) {
	root, link, inspector, probe := fixtureDiagnose(t)
	for _, n := range []int{1400, 1476} {
		// The observed route MTU 1420 and GRE overhead 24 cap the
		// inner Link MTU at 1396; larger manual overrides must fail.
		code, out, _ := execDiagnose(t, root, inspector, probe, "link", "diagnose", string(link.ID), "--mtu", strconv.Itoa(n), "--json")
		if code == 0 || strings.Contains(out, "private_key") {
			t.Fatalf("invalid oversize MTU was accepted: %d %q", n, out)
		}
	}
}

func TestInnerMTUSampleCLIAdmission(t *testing.T) {
	for _, args := range [][]string{
		{"diagnose", "id", "--sample-inner-mtu", "--sample-inner-mtu"},
		{"diagnose", "id", "--sample-inner-mtu", "--mtu", "1280"},
		{"diagnose", "id", "--mtu", "1280", "--sample-inner-mtu"},
	} {
		if _, _, ok := parseDiagnoseOptions(args); ok {
			t.Fatalf("invalid sample args accepted: %v", args)
		}
	}
	if mtu, sample, ok := parseDiagnoseOptions([]string{"diagnose", "id", "--sample-inner-mtu", "--json"}); !ok || !sample || mtu != 0 {
		t.Fatal("sample flag not accepted")
	}
	root, link, inspector, probe := fixtureDiagnose(t)
	if code, _, _ := execDiagnose(t, root, inspector, probe, "link", "diagnose", string(link.ID), "--sample-inner-mtu", "--json"); code == 0 || probe.probes != 0 {
		t.Fatal("native backend accepted unsupported sample mode")
	}
}

func TestCLIDiagnoseRouteAndNetworkFailuresAcrossSurfaces(t *testing.T) {
	exit2 := &linux.CommandError{Command: "env", ExitCode: 2}
	sourceBind := linux.CommandResult{Stderr: []byte("ping: bind: Cannot assign requested address")}
	for _, tc := range []struct {
		name                 string
		routeFailure         bool
		result               linux.CommandResult
		failure              error
		repliesBeforeFailure int // includes the initial MTU probe
		wantReason           diagnostics.QualityReason
		wantMTUReason        diagnostics.MTUReason
		wantMenu             string
	}{
		{name: "route failure", routeFailure: true},
		{name: "ICMP host unreachable", result: linux.CommandResult{Stdout: []byte("1 packets transmitted, 0 received, +1 errors, 100% packet loss\n")}, failure: &linux.CommandError{Command: "env", ExitCode: 1}, wantReason: diagnostics.QualityReasonNetworkError, wantMTUReason: diagnostics.MTUReasonNetworkError, wantMenu: diagnostics.NetworkProbeSummary},
		{name: "source binding", result: sourceBind, failure: exit2, wantReason: diagnostics.QualityReasonNetworkError, wantMTUReason: diagnostics.MTUReasonNetworkError, wantMenu: diagnostics.NetworkProbeSummary},
		{name: "device binding", result: linux.CommandResult{Stderr: []byte("ping: SO_BINDTODEVICE stlqa301none: No such device")}, failure: exit2, wantReason: diagnostics.QualityReasonNetworkError, wantMTUReason: diagnostics.MTUReasonNetworkError, wantMenu: diagnostics.NetworkProbeSummary},
		{name: "unknown execution failure", result: linux.CommandResult{Stderr: []byte("ping: memory allocation failed: NEVER_LOG")}, failure: exit2, wantReason: diagnostics.QualityReasonProbeError, wantMTUReason: diagnostics.MTUReasonProbeError, wantMenu: "Probe error; ping result is unknown"},
		{name: "missing executable", result: linux.CommandResult{Stderr: []byte("env: 'ping': No such file or directory")}, failure: &linux.CommandError{Command: "env", ExitCode: 127}, wantReason: diagnostics.QualityReasonUnsupported, wantMTUReason: diagnostics.MTUReasonUnsupported, wantMenu: "ICMP probe facility unavailable"},
		{name: "unsupported option", result: linux.CommandResult{Stderr: []byte("ping: invalid option -- 'M'")}, failure: exit2, wantReason: diagnostics.QualityReasonUnsupported, wantMTUReason: diagnostics.MTUReasonUnsupported, wantMenu: "ICMP probe facility unavailable"},
		{name: "partial successful observation then local bind failure", result: sourceBind, failure: exit2, repliesBeforeFailure: 2, wantReason: diagnostics.QualityReasonNetworkError, wantMenu: diagnostics.NetworkProbeSummary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, link, impl, probe := fixtureDiagnose(t)
			if tc.routeFailure {
				probe.routeErr = errors.New("private_key=NEVER_LOG")
			}
			probe.pingRepliesBeforeFailure, probe.pingFailureResult, probe.pingFailureErr = tc.repliesBeforeFailure, tc.result, tc.failure
			partial := tc.repliesBeforeFailure > 0
			assertMeasurement := func(mtu diagnostics.MTUResult, quality diagnostics.QualityResult) {
				t.Helper()
				if quality.Reason != tc.wantReason || mtu.Reason != tc.wantMTUReason || mtu.Verified != partial {
					t.Fatalf("incorrect probe reason or MTU confidence: mtu=%+v quality=%+v", mtu, quality)
				}
				if partial {
					if quality.Status != diagnostics.QualityPartial || quality.ProbeCalls != 2 ||
						quality.PacketsSent != 1 || quality.PacketsReceived != 1 || !quality.Reachable ||
						quality.PacketLossPct == nil || *quality.PacketLossPct != 0 || quality.AvgRTTMs == nil ||
						mtu.SelectedMTU != 1396 {
						t.Fatalf("lost confirmed evidence or fabricated loss: mtu=%+v quality=%+v", mtu, quality)
					}
				} else if quality.Status != diagnostics.QualityUnavailable || quality.ProbeCalls != 1 ||
					quality.PacketsSent != 0 || quality.PacketsReceived != 0 || quality.PacketLossPct != nil ||
					quality.Reachable || quality.AvgRTTMs != nil {
					t.Fatalf("failed execution became a measurement: %+v", quality)
				}
			}
			code, out, stderr := execDiagnose(t, root, impl, probe, "link", "diagnose", string(link.ID), "--json")
			if stderr != "" || strings.Contains(out, "NEVER_LOG") {
				t.Fatalf("unsafe response: %q %q", out, stderr)
			}
			wantBatchReason := "link_probe_incomplete"
			wantGuidance := ""
			if tc.routeFailure {
				wantBatchReason = "diagnostic_underlay_route_unverified"
				var result linkReadErrorResponse
				if code != 1 || json.Unmarshal([]byte(out), &result) != nil || result.SchemaVersion != 1 || result.Error == nil || result.Error.ReasonCode != wantBatchReason || result.Error.NextStep == "" || probe.probes != 0 {
					t.Fatalf("route failure not identified before probing: %d %q", code, out)
				}
				wantGuidance = result.Error.NextStep
			} else {
				var result diagnostics.Report
				if code != 0 || json.Unmarshal([]byte(out), &result) != nil || result.SchemaVersion != 1 {
					t.Fatalf("changed diagnostic report/exit contract: %d %q", code, out)
				}
				assertMeasurement(result.MTU, result.Quality)
				if tc.wantReason == diagnostics.QualityReasonNetworkError {
					wantBatchReason = "link_probe_network_error"
					wantGuidance = diagnostics.NetworkProbeNextStep
				}
				probe.probes = 0
				humanCode, human, humanErr := execDiagnose(t, root, impl, probe, "link", "diagnose", string(link.ID))
				if humanCode != 0 || humanErr != "" || !strings.Contains(human, string(tc.wantReason)) ||
					(wantGuidance != "" && !strings.Contains(human, wantGuidance)) || strings.Contains(human, "NEVER_LOG") {
					t.Fatalf("human diagnosis lost the classification: %d %q %q", humanCode, human, humanErr)
				}
			}
			probe.probes = 0
			code, out, stderr = execDiagnose(t, root, impl, probe, "link", "diagnose", "--all", "--json")
			var batch healthCenterResponse
			if code != 1 || stderr != "" || json.Unmarshal([]byte(out), &batch) != nil || batch.SchemaVersion != 1 || batch.Total != 1 || batch.Unknown != 1 || len(batch.Checks) != 1 || batch.Checks[0].ReasonCode != wantBatchReason || batch.Checks[0].NextStep == "" || (wantGuidance != "" && batch.Checks[0].NextStep != wantGuidance) || strings.Contains(out, "NEVER_LOG") {
				t.Fatalf("batch lost the actual failure or guidance: %d %q %q", code, out, stderr)
			}
			if !tc.routeFailure {
				if batch.Checks[0].Observed == nil {
					t.Fatal("batch lost the quality/MTU observation")
				}
				assertMeasurement(batch.Checks[0].Observed.MTU, batch.Checks[0].Observed.Quality)
			}
			probe.probes = 0
			var menu strings.Builder
			code = menuCheckOneConnection(link.ID, &menu, &menu, &runtimeOptions{stateRoot: root, backends: []backend.Backend{impl}, probeRunner: probe})
			normalized := strings.Join(strings.Fields(menu.String()), " ")
			if (tc.wantMenu != "" && !strings.Contains(normalized, tc.wantMenu)) ||
				(wantGuidance != "" && !strings.Contains(normalized, wantGuidance)) ||
				strings.Contains(normalized, "NEVER_LOG") ||
				(tc.wantReason != diagnostics.QualityReasonUnsupported && strings.Contains(normalized, "ICMP probe facility unavailable")) ||
				strings.Contains(normalized, "100% packet loss") ||
				(tc.routeFailure && (code != 1 || probe.probes != 0)) || (!tc.routeFailure && code != 0) ||
				(partial && !strings.Contains(normalized, "1/1 replies (0% packet loss); test interrupted")) {
				t.Fatalf("menu lost guidance, fabricated loss or probed unverified route: %d %q", code, normalized)
			}
		})
	}
}

func TestFOUReceiveFailureSurvivesPublicReadPaths(t *testing.T) {
	root, link, inspector, probe := fixtureDiagnose(t)
	link.Encapsulation = domain.EncapFOU
	link.GRE.UDPPort = 5555
	storeReadLinks(t, root, link)
	for _, reason := range []string{"fou_receive_mapping_missing", "fou_receive_mapping_conflict", "fou_receive_mapping_unverified"} {
		t.Run(reason, func(t *testing.T) {
			e := stlerr.New(stlerr.CodeInspect, "receive_mapping", string(link.ID), string(link.Backend), "receiver unverified")
			e.ReasonCode = reason
			e.NextStep = "inspect receiver"
			inspector.err = e
			for _, args := range [][]string{{"link", "status", string(link.ID), "--json"}, {"link", "diagnose", string(link.ID), "--json"}, {"link", "diagnose", "--all", "--json"}} {
				code, out, stderr := execDiagnose(t, root, inspector, probe, args...)
				if !strings.Contains(out, reason) || probe.probes != 0 || stderr != "" || (args[2] != "--all" && code == 0) {
					t.Fatalf("receiver failure lost: %v code=%d out=%s stderr=%s probes=%d", args, code, out, stderr, probe.probes)
				}
			}
		})
	}
}

func TestNativeUnknownCountersDoNotBecomeMeasuredZero(t *testing.T) {
	root, link, inspector, probe := fixtureDiagnose(t)
	inspector.state.InterfaceCounters = linux.InterfaceCounters{RXPackets: new(uint64(0))}
	code, out, errOut := execDiagnose(t, root, inspector, probe, "link", "status", string(link.ID), "--json")
	var status linkStatusResponse
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &status) != nil || !status.InterfaceVerified || status.GREState == nil ||
		status.GREState.RXPackets == nil || *status.GREState.RXPackets != 0 || status.GREState.TXPackets != nil {
		t.Fatalf("status fabricated or lost counters: %d %s", code, out)
	}
	code, out, errOut = execDiagnose(t, root, inspector, probe, "link", "diagnose", string(link.ID), "--json")
	var report diagnostics.GREReport
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &report) != nil || report.State.TXPackets != nil || report.Quality.PacketsReceived != 5 {
		t.Fatalf("optional counter prevented real diagnosis: %d %s", code, out)
	}
	if v := nativePacketHealthProjection(linkDiagnostic{}, inspector.state.InterfaceCounters); v.counterUnit != "" {
		t.Fatal("incomplete counter pair represented as measured")
	}
}
