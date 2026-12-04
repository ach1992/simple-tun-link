package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const throughputCapabilitiesUsage = "stl link throughput-capabilities --json"

func inspectThroughputTool(ctx context.Context, tool linux.BoundedRunner) (string, error) {
	child, cancel := context.WithTimeout(ctx, throughputVersionBudget)
	defer cancel()
	result, err := tool.RunBounded(child, linux.CaptureLimits{Stdout: 2048, Stderr: 1024}, "iperf3", "--version")
	defer clear(result.Stdout)
	defer clear(result.Stderr)
	if child.Err() != nil {
		return "", child.Err()
	}
	if err != nil {
		return "", err
	}
	if !knownSafeIperf3TCPDeviceBinding(result.Stdout) {
		return "", errors.New("unverified iperf3 binding capability")
	}
	m := iperf3TCPBindVersion.FindStringSubmatch(strings.SplitN(string(result.Stdout), "\n", 2)[0])
	version := "3." + m[1]
	if m[2] != "" {
		version += "." + m[2]
	}
	return version, nil
}

type throughputCapabilityRange struct {
	Min uint64 `json:"min"`
	Max uint64 `json:"max"`
}

func throughputCapabilitiesCommand(args []string, out, errOut io.Writer, opts *runtimeOptions) int {
	if len(args) != 1 || args[0] != "--json" {
		return readCommandPublicError(out, errOut, false, stlerr.New(stlerr.CodeInvalid, "throughput_capabilities", "", "", "usage: "+throughputCapabilitiesUsage))
	}
	var tool linux.BoundedRunner = linux.ExecRunner{ParentBound: true}
	if opts != nil && opts.throughputRunner != nil {
		tool = opts.throughputRunner
	}
	version, err := inspectThroughputTool(context.Background(), tool)
	status := "available"
	if err != nil {
		status = "unverified"
		if errors.Is(err, exec.ErrNotFound) {
			status = "missing"
		}
	}
	// The producer's contract remains discoverable without iperf3 or State.
	// Availability describes local tool inspection only, not peer readiness.
	response := struct {
		SchemaVersion               int                       `json:"schema_version"`
		Operation                   string                    `json:"operation"`
		NativeEvidenceSchemaVersion int                       `json:"native_evidence_schema_version"`
		AttemptSchemaVersion        int                       `json:"attempt_schema_version"`
		NativeLocalRoleVerification bool                      `json:"native_local_role_verification"`
		ToolStatus                  string                    `json:"tool_status"`
		IperfVersion                string                    `json:"iperf3_version,omitempty"`
		Protocols                   []string                  `json:"protocols"`
		Directions                  []string                  `json:"directions"`
		Seconds                     throughputCapabilityRange `json:"seconds"`
		Parallel                    throughputCapabilityRange `json:"parallel"`
		Port                        throughputCapabilityRange `json:"port"`
		Bitrate                     throughputCapabilityRange `json:"bitrate_bps_per_stream"`
		UDPExplicitBitrateRequired  bool                      `json:"udp_explicit_bitrate_required"`
		UDPPayload                  throughputCapabilityRange `json:"udp_payload_bytes"`
		TCPBlock                    throughputCapabilityRange `json:"tcp_block_bytes"`
		ExpectedLinkRevisionVersion int                       `json:"expected_link_revision_version"`
		ExpectedIfIndex             bool                      `json:"expected_ifindex_supported"`
		OfflineReport               bool                      `json:"offline_report_supported"`
		ObserveLoad                 bool                      `json:"observe_load_supported"`
	}{1, "link_throughput_capabilities", 1, 1, true, status, version, []string{"tcp", "udp"}, []string{"send", "receive", "both"},
		throughputCapabilityRange{1, maxThroughputSeconds}, throughputCapabilityRange{1, maxThroughputStreams},
		throughputCapabilityRange{1, 65535}, throughputCapabilityRange{0, (1 << 53) - 1}, true,
		throughputCapabilityRange{16, 65507}, throughputCapabilityRange{1, maxTCPBlockBytes}, 1, true, true, true}
	if err := json.NewEncoder(out).Encode(response); err != nil {
		fmt.Fprintln(errOut, "failed to encode throughput capabilities")
		return 1
	}
	return 0
}
