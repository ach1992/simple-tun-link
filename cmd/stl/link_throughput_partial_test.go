package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func partialFixtureReport(t *testing.T, link domain.Link, reverse bool) iperfReport {
	t.Helper()
	r := nativeEvidenceFixture(false, reverse, "TCP")
	r.Start.Connecting.Host = link.Addresses.Peer.Addr().String()
	r.Start.Connected[0].LocalHost = link.Addresses.Local.Addr().String()
	r.Start.Connected[0].RemoteHost = link.Addresses.Peer.Addr().String()
	r.Start.Timestamp = &struct {
		Unix *int64 `json:"timesecs"`
	}{Unix: new(int64)}
	*r.Start.Timestamp.Unix = 1700000000
	return r
}

func nativeFixtureJSON(t *testing.T, r iperfReport) string {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestPartialNativeEvidenceIndependentlyValidatedStart(t *testing.T) {
	_, link, _, _, _ := fixtureThroughput(t)
	o := throughputOptions{id: link.ID, seconds: 3, parallel: 1, port: 5201, protocol: "tcp"}
	for _, scenario := range []string{"native_error", "missing_workload", "missing_role", "missing_aggregate", "contradictory_endpoint", "ambiguous_stream", "unsupported_workload"} {
		t.Run(scenario, func(t *testing.T) {
			r := partialFixtureReport(t, link, false)
			r.Error = "RAW_PRIVATE_ERROR"
			switch scenario {
			case "native_error":
				r.End.Sent, r.End.Received = nil, nil
			case "missing_workload":
				r.Start.Test = nil
			case "missing_role":
				r.Start.Connecting = nil
			case "missing_aggregate":
				r.End.Sent = nil
			case "contradictory_endpoint":
				r.Start.Connected[0].RemoteHost = "192.0.2.44"
			case "ambiguous_stream":
				r.Start.Connected = append(r.Start.Connected, r.Start.Connected[0])
			case "unsupported_workload":
				*r.Start.Test.Bidir = 1
			}
			raw := nativeFixtureJSON(t, r)
			e := partialThroughputNativeEvidence([]byte(raw), o, link.Addresses.Local.Addr(), link.Addresses.Peer.Addr())
			if e == nil || e.Status != "partial" || e.SessionCookieSHA256 == "" || e.NativeVersion != "3.18" || e.NativeStartUnix == nil || *e.NativeStartUnix != 1700000000 {
				t.Fatal("validated native start facts lost", e)
			}
			if scenario != "missing_workload" && e.Workload == nil {
				t.Fatal("independent workload lost")
			}
			if scenario != "missing_role" && scenario != "contradictory_endpoint" &&
				(e.ControlPeer == nil || *e.ControlPeer != netip.AddrPortFrom(link.Addresses.Peer.Addr(), 5201)) {
				t.Fatal("validated control endpoint lost")
			}
			if scenario == "missing_role" || scenario == "contradictory_endpoint" {
				if e.ControlPeer != nil || len(e.Streams) != 0 || e.LocalAggregate != nil || e.LocalRoleVerified {
					t.Fatal("unknown/contradictory endpoint attributed to selected Link")
				}
			}
			if scenario == "ambiguous_stream" && len(e.Streams) != 0 {
				t.Fatal("ambiguous tuples published")
			}
			if scenario == "unsupported_workload" && (e.Workload.Bidir == nil || *e.Workload.Bidir != 1 || e.LocalAggregate != nil) {
				t.Fatal("unsupported workload concealed or qualified")
			}
			b, _ := json.Marshal(e)
			if strings.Contains(string(b), evidenceFixtureCookie) || strings.Contains(string(b), "RAW_PRIVATE_ERROR") || strings.Contains(string(b), "192.0.2.44") {
				t.Fatal("untrusted native content leaked")
			}
		})
	}
}

func TestThroughputAdmittedAttachmentSurvivesEarlyFailure(t *testing.T) {
	for _, scenario := range []string{"preflight", "capability"} {
		t.Run(scenario, func(t *testing.T) {
			root, link, opts, tool, runner := fixtureThroughput(t)
			var revision string
			if err := state.NewFileStore(root).Update(context.Background(), func(s *state.Snapshot) error {
				r, _ := s.Find(link.ID)
				r.OwnedResources = []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: runner.name}}
				s.Upsert(r)
				revision = throughputLinkRevision(r)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if scenario == "preflight" {
				runner.routeErr = errors.New("private underlay unavailable")
			} else {
				tool.versionErr = errors.New("private capability unavailable")
			}
			id := string(link.ID)
			code, raw, stderr := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--expected-link", revision, "--expected-ifindex", "77", "--json"}, opts)
			var report struct {
				Attempt throughputAttempt `json:"attempt"`
			}
			if err := json.Unmarshal([]byte(raw), &report); err != nil || code == 0 || stderr != "" || tool.calls != 0 {
				t.Fatalf("unexpected invocation result: %d %s", code, raw)
			}
			a := report.Attempt
			if a.AdmittedRevision != revision || a.Attachment == nil || a.Attachment.Selected == nil || a.Attachment.Selected.IfIndex != 77 || a.Attachment.Selected.MTU != 1400 ||
				a.Attachment.Interface != runner.name || a.PayloadClient != "not_started" || a.Attachment.Status != "unknown" || strings.Contains(raw, "private capability unavailable") {
				t.Fatalf("admission evidence lost: %s", raw)
			}
		})
	}
}

type throughputPostClientObservation struct {
	*throughputPreflightRunner
	tool   *throughputFakeTool
	after  string
	cancel context.CancelFunc
}

func (r *throughputPostClientObservation) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	if r.tool.calls > 0 && name == "ip" {
		command := strings.Join(args, " ")
		if command == "-4 -json address show dev "+r.name && r.after == "cancel" {
			r.cancel()
			return linux.CommandResult{}, ctx.Err()
		}
		if strings.HasPrefix(command, "-4 -json route get "+r.link.Addresses.Peer.Addr().String()+" from ") {
			if r.after == "unavailable" {
				return linux.CommandResult{}, errors.New("private route inventory unavailable")
			}
			if r.after == "changed" {
				r.badRoute = true
			}
		}
	}
	return r.throughputPreflightRunner.Run(ctx, name, args...)
}

func TestThroughputTerminalPartialEvidenceAndAttachment(t *testing.T) {
	for _, scenario := range []string{"native_error", "endpoint", "cancel", "changed", "unavailable", "batch_second"} {
		t.Run(scenario, func(t *testing.T) {
			_, link, opts, tool, runner := fixtureThroughput(t)
			r := partialFixtureReport(t, link, false)
			if scenario == "native_error" {
				r.Error = "RAW_PRIVATE_ERROR"
				r.End.Sent, r.End.Received = nil, nil
			}
			if scenario == "endpoint" {
				r.Start.Connected[0].RemoteHost = "192.0.2.44"
			}
			tool.output = nativeFixtureJSON(t, r)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			opts.probeRunner = &throughputPostClientObservation{throughputPreflightRunner: runner, tool: tool, after: scenario, cancel: cancel}
			id := string(link.ID)
			args := []string{"throughput", id, "--confirm", id, "--json"}
			if scenario == "batch_second" {
				args = []string{"throughput", id, "--confirm", id, "--direction", "both", "--json"}
				tool.onCall = func() {
					if tool.calls == 2 {
						r := partialFixtureReport(t, link, true)
						r.Error = "RAW_PRIVATE_ERROR"
						tool.output = nativeFixtureJSON(t, r)
					}
				}
			}
			var out, errOut strings.Builder
			code := linkThroughputWithContext(parent, args, &out, &errOut, opts)
			var report struct {
				Attempt      throughputAttempt         `json:"attempt"`
				Native       *nativeThroughputEvidence `json:"native_evidence"`
				Measurements []linkThroughputResult    `json:"measurements"`
			}
			raw := out.String()
			if err := json.Unmarshal([]byte(raw), &report); err != nil || errOut.Len() != 0 {
				t.Fatalf("bad report: %v %s %s", err, raw, errOut.String())
			}
			a := report.Attempt
			switch scenario {
			case "changed", "unavailable":
				want := "changed"
				if scenario == "unavailable" {
					want = "unknown"
				}
				if code != 0 || a.Attachment == nil || a.Attachment.Status != want || a.Attachment.Before == nil || a.Attachment.After == nil {
					t.Fatalf("incorrect attachment state: %s", raw)
				}
				if scenario == "changed" && report.Native.Status == "complete" {
					t.Fatal("contradictory attachment independently qualified")
				}
			default:
				p := a.PartialNativeEvidence
				if code == 0 || p == nil || p.Status != "partial" || p.SessionCookieSHA256 == "" || p.Workload == nil || p.NativeStartUnix == nil ||
					strings.Contains(raw, evidenceFixtureCookie) || strings.Contains(raw, "RAW_PRIVATE_ERROR") || strings.Contains(raw, "192.0.2.44") {
					t.Fatalf("terminal partial evidence missing or unsafe: %s", raw)
				}
				if scenario == "endpoint" && (p.LocalAggregate != nil || p.ControlPeer != nil || len(p.Streams) != 0) {
					t.Fatal("foreign attribution retained")
				}
				if scenario == "cancel" && a.Outcome != "canceled" {
					t.Fatalf("late cancellation misclassified: %s", raw)
				}
				if scenario == "batch_second" && (len(report.Measurements) != 1 || report.Measurements[0].Attempt.Outcome != "completed" ||
					report.Measurements[0].Attempt.PartialNativeEvidence != nil || a.Direction != "peer_to_local" || a.Preflight != "not_repeated") {
					t.Fatalf("prior batch receipt lost or overwritten: %s", raw)
				}
			}
		})
	}
}
