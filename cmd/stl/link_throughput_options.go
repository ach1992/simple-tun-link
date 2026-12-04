package main

import (
	"strconv"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// The duration and stream bounds are iperf3's own MAX_TIME and MAX_STREAMS
// (src/iperf.h); these are not Link or forwarding quotas.
const (
	maxThroughputSeconds = 86400
	maxThroughputStreams = 128
	maxTCPBlockBytes     = 1 << 20
	throughputUsage      = "stl link throughput <link-id> --confirm <link-id> [--seconds <1..86400>] [--direction send|receive|both] [--protocol tcp|udp] [--parallel <1..128>] [--bitrate <bits/s per stream>] [--payload <UDP bytes>] [--tcp-block <bytes>] [--expected-link <revision>] [--expected-ifindex <index>] [--port <1..65535>] [--observe-load] [--json]"
)

type throughputOptions struct {
	id                               domain.LinkID
	seconds, parallel, port, payload int
	protocol, direction              string
	bitrate                          *uint64
	observeLoad                      bool
	tcpBlock, expectedIfIndex        int
	expectedRevision                 string
}

func (o throughputOptions) directions() []string {
	switch o.direction {
	case "both":
		return []string{"local_to_peer", "peer_to_local"}
	case "receive":
		return []string{"peer_to_local"}
	default:
		return []string{"local_to_peer"}
	}
}

func (o throughputOptions) budget() time.Duration {
	extra := time.Duration(0)
	if o.observeLoad {
		// Reserve one additional optional preflight witness read for WSS.
		// The backend is not known when the outer context is constructed.
		extra = time.Duration(1+2*len(o.directions())) * throughputObservationSnapshotBudget
	}
	return extra + throughputOperationBudget(o.seconds) +
		time.Duration(len(o.directions())-1)*(time.Duration(o.seconds)*time.Second+throughputBenchmarkOverhead+throughputPreparationReserve)
}

func (o throughputOptions) captureLimit() int {
	// --interval 0 suppresses periodic reports. Budget for the final
	// per-stream summaries rather than multiplying memory by duration.
	return (64 << 10) + (o.parallel-1)*(8<<10)
}

func (o throughputOptions) clientArgs(local, peer, iface, direction string) []string {
	args := []string{"--client", peer, "--bind", local, "--bind-dev", iface,
		"--port", strconv.Itoa(o.port), "--time", strconv.Itoa(o.seconds),
		"--connect-timeout", "2000", "--interval", "0", "--json"}
	if o.parallel != 1 {
		args = append(args, "--parallel", strconv.Itoa(o.parallel))
	}
	if o.bitrate != nil {
		args = append(args, "--bitrate", strconv.FormatUint(*o.bitrate, 10))
	}
	if o.protocol == "udp" {
		args = append(args, "--udp", "--udp-counters-64bit")
		if o.payload != 0 {
			args = append(args, "--length", strconv.Itoa(o.payload))
		}
	}
	if o.protocol == "tcp" && o.tcpBlock != 0 {
		args = append(args, "--length", strconv.Itoa(o.tcpBlock))
	}
	if direction == "peer_to_local" {
		args = append(args, "--reverse")
	}
	return args
}

// The repeated Link ID authorizes only the selected private-peer test.
// Every option is typed; no arbitrary destination, shell argv, or retry.
func parseThroughputArgs(args []string) (throughputOptions, bool, *stlerr.Error) {
	isJSON := len(args) > 0 && args[len(args)-1] == "--json"
	if isJSON {
		args = args[:len(args)-1]
	}
	o := throughputOptions{seconds: defaultThroughputSeconds, parallel: 1, port: 5201,
		protocol: "tcp", direction: "send"}
	usageError := stlerr.New(stlerr.CodeInvalid, "link_throughput", "", "", "usage: "+throughputUsage)
	if len(args) < 2 || args[0] != "throughput" {
		return o, isJSON, usageError
	}
	o.id = domain.LinkID(args[1])
	if o.id.Validate() != nil {
		return o, isJSON, usageError
	}
	// Preserve the existing invalid_request category/exit code. Only
	// diagnose confirmation failures after validating the selected ID;
	// never echo arbitrary supplied tokens or initialize runtime here.
	if len(args) < 4 || args[2] != "--confirm" || args[1] != args[3] {
		if len(args) < 4 || args[2] != "--confirm" {
			usageError.Detail = "throughput requires --confirm <link-id> immediately after the selected Link ID"
		} else {
			usageError.Detail = "the --confirm Link ID does not match the selected Link ID"
		}
		usageError.NextStep = "Use the same saved Link ID in both positions, review the remaining options, and explicitly retry. No throughput traffic was sent."
		return o, isJSON, usageError
	}
	rest := args[4:]
	seen := map[string]bool{}
	for len(rest) != 0 {
		if seen[rest[0]] {
			return o, isJSON, usageError
		}
		if rest[0] == "--observe-load" {
			seen[rest[0]] = true
			o.observeLoad = true
			rest = rest[1:]
			continue
		}
		if len(rest) < 2 {
			return o, isJSON, usageError
		}
		key, value := rest[0], rest[1]
		seen[key] = true
		switch key {
		case "--direction":
			if value != "send" && value != "receive" && value != "both" {
				return o, isJSON, usageError
			}
			o.direction = value
		case "--protocol":
			if value != "tcp" && value != "udp" {
				return o, isJSON, usageError
			}
			o.protocol = value
		case "--expected-link":
			if !validThroughputRevision(value) {
				return o, isJSON, usageError
			}
			o.expectedRevision = value
		case "--seconds", "--parallel", "--port", "--payload", "--tcp-block", "--expected-ifindex":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				return o, isJSON, usageError
			}
			switch key {
			case "--seconds":
				if n > maxThroughputSeconds {
					return o, isJSON, usageError
				}
				o.seconds = n
			case "--parallel":
				if n > maxThroughputStreams {
					return o, isJSON, usageError
				}
				o.parallel = n
			case "--port":
				if n > 65535 {
					return o, isJSON, usageError
				}
				o.port = n
			case "--tcp-block":
				if n > maxTCPBlockBytes {
					return o, isJSON, usageError
				}
				o.tcpBlock = n
			case "--expected-ifindex":
				o.expectedIfIndex = n
			case "--payload":
				// iperf UDP timestamp/counter header and IPv4 UDP payload bounds.
				if n < 16 || n > 65507 {
					return o, isJSON, usageError
				}
				o.payload = n
			}
		case "--bitrate":
			// The tool exchanges this setting as a cJSON number (double).
			// Retain exact integer representation, rather than rounding it.
			n, err := strconv.ParseUint(value, 10, 53)
			if err != nil {
				return o, isJSON, usageError
			}
			o.bitrate = &n
		default:
			return o, isJSON, usageError
		}
		rest = rest[2:]
	}
	// An offered UDP load, including an explicitly unlimited test, must
	// be deliberate. Do not silently substitute the tool's default rate.
	if (o.protocol == "udp" && o.bitrate == nil) || (o.protocol != "udp" && o.payload != 0) || (o.protocol != "tcp" && o.tcpBlock != 0) || (o.expectedIfIndex != 0 && o.expectedRevision == "") {
		return o, isJSON, usageError
	}
	return o, isJSON, nil
}
