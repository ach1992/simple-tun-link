package main

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestThroughputCapabilitiesNoStateOrTraffic(t *testing.T) {
	for _, tc := range []struct {
		banner string
		err    error
		want   string
	}{
		{"iperf 3.18 (cJSON 1.7.15)", nil, "available"},
		{"iperf 3.10", nil, "unverified"},
		{"private banner", exec.ErrNotFound, "missing"},
	} {
		f := &throughputFakeTool{versionOutput: tc.banner, versionErr: tc.err}
		code, raw, stderr := callThroughput([]string{"link", "throughput-capabilities", "--json"}, &runtimeOptions{throughputRunner: f})
		var r struct {
			Status  string                    `json:"tool_status"`
			Role    bool                      `json:"native_local_role_verification"`
			TCP     throughputCapabilityRange `json:"tcp_block_bytes"`
			Consent bool                      `json:"udp_explicit_bitrate_required"`
			Attempt int                       `json:"attempt_schema_version"`
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil || code != 0 || stderr != "" || r.Status != tc.want || !r.Role || !r.Consent || r.TCP.Max != maxTCPBlockBytes || r.Attempt != 1 || f.calls != 0 || f.versionCalls != 1 || strings.Contains(raw, "private banner") {
			t.Fatalf("capability discovery failed: code=%d err=%v report=%+v stderr=%s", code, err, r, stderr)
		}
	}
}

func TestThroughputExpectedLinkBeforeTraffic(t *testing.T) {
	for _, scenario := range []string{"current", "stale_config", "removed", "paused", "route_changed", "ifindex_changed", "unrelated", "display_only"} {
		t.Run(scenario, func(t *testing.T) {
			root, link, opts, tool, runner := fixtureThroughput(t)
			store := state.NewFileStore(root)
			var revision string
			if err := store.Update(context.Background(), func(s *state.Snapshot) error {
				r, _ := s.Find(link.ID)
				r.OwnedResources = []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: runner.name}}
				s.Upsert(r)
				revision = throughputLinkRevision(r)
				switch scenario {
				case "stale_config":
					r.Desired.GRE.TTL = 123
					s.Upsert(r)
				case "removed":
					s.Delete(link.ID)
				case "paused":
					r.Paused = true
					s.Upsert(r)
				case "unrelated":
					other := r
					other.Desired.ID = "lnk_88888888888888888888888888888888"
					other.OwnedResources = nil
					s.Upsert(other)
				case "display_only":
					r.Desired.DisplayName = "not part of identity"
					s.Upsert(r)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if scenario == "route_changed" {
				runner.badRoute = true
			}
			if scenario == "ifindex_changed" {
				runner.observedIndex = 78
			}
			args := []string{"link", "throughput", string(link.ID), "--confirm", string(link.ID), "--expected-link", revision, "--expected-ifindex", "77", "--json"}
			code, raw, stderr := callThroughput(args, opts)
			var r struct {
				Attempt throughputAttempt `json:"attempt"`
			}
			if err := json.Unmarshal([]byte(raw), &r); err != nil || stderr != "" {
				t.Fatalf("invalid machine output: %v %s", err, stderr)
			}
			switch scenario {
			case "current", "unrelated", "display_only":
				if code != 0 || tool.calls != 1 || r.Attempt.AdmittedRevision != revision || r.Attempt.Attachment == nil || r.Attempt.Attachment.Status != "observed_same" {
					t.Fatalf("current selection refused: %d %s", code, raw)
				}
			default:
				if code == 0 || tool.calls != 0 || runner.probes != 0 || r.Attempt.Preflight != "not_attempted" || r.Attempt.PayloadClient != "not_started" {
					t.Fatalf("stale selection touched traffic: %d probes=%d calls=%d %s", code, runner.probes, tool.calls, raw)
				}
			}
		})
	}
}

func TestThroughputExplicitTCPBlock(t *testing.T) {
	_, link, opts, tool, _ := fixtureThroughput(t)
	id := string(link.ID)
	args := []string{"link", "throughput", id, "--confirm", id, "--tcp-block", "65536", "--json"}
	tool.output = strings.Replace(goodIperfJSON, `"duration":3`, `"duration":3,"blksize":65536`, 1)
	code, raw, _ := callThroughput(args, opts)
	var r linkThroughputResult
	if err := json.Unmarshal([]byte(raw), &r); err != nil || code != 0 || r.TCPBlockBytes == nil || *r.TCPBlockBytes != 65536 || r.RequestedTCPBlock == nil || *r.RequestedTCPBlock != 65536 || !strings.Contains(strings.Join(tool.args, " "), "--length 65536") {
		t.Fatalf("TCP block mismatch: %d %s", code, raw)
	}
	tool.output = goodIperfJSON
	if code, raw, _ := callThroughput(args, opts); code == 0 || !strings.Contains(raw, "throughput_result_unverified") {
		t.Fatalf("missing exact block was accepted: %d %s", code, raw)
	}
	for _, flags := range [][]string{{"--tcp-block", "1048577"}, {"--protocol", "udp", "--bitrate", "1", "--tcp-block", "10"}, {"--expected-ifindex", "77"}} {
		if code, _, _ := callThroughput(append([]string{"link", "throughput", id, "--confirm", id}, flags...), opts); code != 2 {
			t.Fatalf("invalid workload accepted: %v", flags)
		}
	}
}

type receiptThroughputTool struct {
	*throughputFakeTool
	execution *linux.ProcessExecution
	failure   error
}

func (r *receiptThroughputTool) RunBounded(ctx context.Context, limits linux.CaptureLimits, name string, args ...string) (linux.CommandResult, error) {
	result, err := r.throughputFakeTool.RunBounded(ctx, limits, name, args...)
	if len(args) == 1 && args[0] == "--version" {
		return result, err
	}
	result.Execution = r.execution
	return result, r.failure
}
func TestThroughputAttemptEvidence(t *testing.T) {
	for _, tc := range []struct {
		e                       *linux.ProcessExecution
		err                     error
		start, cleanup, outcome string
	}{
		{&linux.ProcessExecution{}, exec.ErrNotFound, "not_started", "not_applicable", "failed"},
		{&linux.ProcessExecution{Started: true, Reaped: true}, context.Canceled, "started", "reaped", "canceled"},
		{&linux.ProcessExecution{Started: true, Reaped: true}, context.DeadlineExceeded, "started", "reaped", "expired"},
		{nil, errors.New("private failure"), "unknown", "unknown", "failed"},
		{&linux.ProcessExecution{Started: true, Reaped: true}, nil, "started", "reaped", "completed"},
	} {
		_, link, opts, tool, _ := fixtureThroughput(t)
		opts.throughputRunner = &receiptThroughputTool{tool, tc.e, tc.err}
		id := string(link.ID)
		code, raw, _ := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--json"}, opts)
		var r struct {
			Attempt throughputAttempt `json:"attempt"`
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil || (code == 0) != (tc.err == nil) || r.Attempt.PayloadClient != tc.start || r.Attempt.ChildCleanup != tc.cleanup || r.Attempt.Outcome != tc.outcome || r.Attempt.Preflight != "observed" || strings.Contains(raw, "private failure") {
			t.Fatalf("incorrect attempt: %d %s", code, raw)
		}
	}
}

// The first passive selection is current, but the interface changes during
// the backend's subsequent ownership inspection. No active probe may run.
type throughputBoundaryDriftRunner struct {
	*throughputPreflightRunner
	inventoryReads int
}

func (r *throughputBoundaryDriftRunner) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	res, err := r.throughputPreflightRunner.Run(ctx, name, args...)
	if name == "ip" && strings.Join(args, " ") == "-4 -json address show dev "+r.name {
		r.inventoryReads++
		if r.inventoryReads > 1 {
			res.Stdout = []byte(strings.Replace(string(res.Stdout), "\"mtu\":1400", "\"mtu\":1300", 1))
		}
	}
	return res, err
}

func TestThroughputExpectedAttachmentRecheckedAtProbeBoundary(t *testing.T) {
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
	drift := &throughputBoundaryDriftRunner{throughputPreflightRunner: runner}
	opts.probeRunner = drift
	id := string(link.ID)
	code, raw, stderr := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--expected-link", revision, "--expected-ifindex", "77", "--json"}, opts)
	var r struct {
		Attempt throughputAttempt `json:"attempt"`
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil || code == 0 || stderr != "" || runner.probes != 0 || tool.calls != 0 ||
		r.Attempt.Preflight != "not_attempted" || !strings.Contains(raw, "throughput_expected_attachment_changed") {
		t.Fatalf("changed pre-probe attachment was not rejected: code=%d probes=%d client=%d report=%s", code, runner.probes, tool.calls, raw)
	}
}
