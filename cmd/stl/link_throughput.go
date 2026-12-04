package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	spoofcarrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const (
	defaultThroughputSeconds = 3

	throughputVersionBudget     = 3 * time.Second
	throughputBenchmarkOverhead = 6 * time.Second
	// Allow for the installation/Link locks, two state snapshots and exact
	// route verification outside the already bounded diagnostic phase.
	throughputPreparationReserve = 5 * time.Second
	// Parsing and reporting must not race the parent immediately after a
	// benchmark that finishes within its own bounded subprocess allowance.
	throughputCompletionReserve = 2 * time.Second
)

// A slow but in-budget 35-second diagnostic must not consume the version
// check or the explicitly requested benchmark's execution allowance.
// This increases only the outer cancellation budget: no extra probes,
// retries, iperf3 traffic or on-wire duration are authorized.
func throughputOperationBudget(seconds int) time.Duration {
	return diagnoseOperationTimeout + throughputPreparationReserve +
		throughputVersionBudget + time.Duration(seconds)*time.Second +
		throughputBenchmarkOverhead + throughputCompletionReserve
}

// iperf3 3.10 exposed --bind-dev but could leave TCP *data* sockets
// unbound (esnet/iperf #1153, fixed in 3.11). A successful run on
// 3.10 does not prove that high-rate traffic stayed on the chosen Link.
// Only this known-safe 3.x release family is accepted.
var iperf3TCPBindVersion = regexp.MustCompile(`^iperf(?:3)?[ \t]+(?:version[ \t]+)?3\.([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:[ \t(]|$)`)

func knownSafeIperf3TCPDeviceBinding(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 2048 || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return false
	}
	// Trust only the first line, not a later injected banner/help string.
	first := string(raw)
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	if len(first) > 240 || strings.ContainsRune(first, '\r') {
		return false
	}
	match := iperf3TCPBindVersion.FindStringSubmatch(first)
	if len(match) != 3 {
		return false
	}
	minor, err := strconv.Atoi(match[1])
	return err == nil && minor >= 11
}

func throughputMeasuredInterface(m linkDiagnostic, desired domain.Backend) string {
	switch r := m.report.(type) {
	case diagnostics.GREReport:
		return r.State.Interface
	case diagnostics.IPIPReport:
		return r.State.Interface
	case diagnostics.L2TPv3Report:
		return r.State.Interface
	case diagnostics.WireGuardReport:
		return r.State.Interface
	case diagnostics.IPsecReport:
		return r.State.Interface
	case diagnostics.Report:
		// Generic reports come from distinct managed carriers. Choose the
		// device from the committed backend, not a guessed WireGuard name.
		var name string
		var err error
		switch desired {
		case domain.BackendMASQUE:
			name, err = masque.AgentInterfaceName(r.LinkID)
		case domain.BackendSpoof:
			name, err = spoofcarrier.TunnelName(r.LinkID)
		case domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
			name, err = wgbackend.InterfaceName(r.LinkID)
		default:
			return ""
		}
		if err == nil {
			return name
		}
		return ""
	default:
		return ""
	}
}

// Only accept canonical interface strings inside iperf3's Linux
// SO_BINDTODEVICE syntax. No interface or peer is accepted from argv.
func safeThroughputInterface(name string) bool {
	if name == "" || len(name) > 15 || name[0] == '-' || strings.ContainsAny(name, " \t\n\r\x00%/:=") {
		return false
	}
	for _, c := range name {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func throughputFailure(out, errOut io.Writer, asJSON bool, code stlerr.Code, reason, summary, next string) int {
	e := stlerr.New(code, "link_throughput", "", "", summary)
	e.ReasonCode, e.NextStep = reason, next
	return readCommandPublicError(out, errOut, asJSON, e)
}

// Optional throughput is deliberately traffic-generating but requires
// specific operator opt-in, prior Link identity/reachability verification,
// route-to-peer ownership, and a client *bound to the Link device*.
// It neither configures a server nor permits arbitrary destination choices.
func linkThroughputCommand(args []string, out, errOut io.Writer, opts *runtimeOptions) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return linkThroughputWithContext(ctx, args, out, errOut, opts)
}

// This context seam allows deterministic cancellation tests of the actual
// opt-in command. Production derives its bounded context from an interruptible command.
func linkThroughputWithContext(parent context.Context, args []string, out, errOut io.Writer, opts *runtimeOptions) int {
	o, asJSON, issue := parseThroughputArgs(args)
	if issue != nil {
		return readCommandPublicError(out, errOut, asJSON, issue)
	}
	id, seconds := o.id, o.seconds
	ctx, cancel := context.WithTimeout(parent, o.budget())
	defer cancel()

	root := state.DefaultRoot
	if opts != nil {
		root = opts.stateRoot
	}
	if root == "" {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
			"throughput_state_unavailable", "local desired state unavailable", "Repair local state access; no traffic was attempted.")
	}
	store := state.NewFileStore(root)
	// Engine.InspectQUIC itself acquires the non-reentrant maintenance, Link
	// and resource leases. Inspect first, then take the throughput leases and
	// require a byte-for-byte equivalent committed owner before traffic.
	var preflight *linkDiagnostic
	var preflightRecord state.LinkRecord
	if preliminary, loadErr := store.Load(ctx); loadErr == nil {
		if candidate, present := preliminary.Find(id); present && candidate.Desired.Backend == domain.BackendWireGuardQUIC {
			if opts == nil {
				initialized, initErr := assembleRuntimeOptionsForBackend(root, candidate.Desired.Backend)
				if initErr != nil {
					return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
						"throughput_backend_unavailable", "cannot initialize observational runtime", "Inspect backend prerequisites; no traffic was attempted.")
				}
				opts = initialized
			}
			observeCtx, done := context.WithTimeout(ctx, diagnoseOperationTimeout)
			observed, observeErr := inspectLinkDiagnostic(observeCtx, candidate.Desired, *opts, 0, false)
			expired := observeCtx.Err()
			done()
			if observeErr != nil || expired != nil || ctx.Err() != nil {
				return throughputFailure(out, errOut, asJSON, stlerr.CodeInspect,
					"throughput_identity_unverified", "owned Link identity or quality observation unavailable",
					"Run link diagnose and resolve ownership/reachability problems before opting into throughput.")
			}
			preflightRecord = candidate
			preflight = &observed
		}
	}
	// Use the same order and exact claim as Engine: installation's shared
	// maintenance gate first (production default root), then the per-Link
	// lock. Holding it through the short iperf run prevents STL-driven
	// Remove/Ensure/restore from replacing this Link mid-transmission.
	if root == state.DefaultRoot {
		unlockMaintenance, err := maintenance.NewInstalledGate().Acquire(ctx)
		if err != nil {
			return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
				"throughput_maintenance_blocked", "installed runtime maintenance gate unavailable",
				"Recheck installation/maintenance and retry only after it is stable.")
		}
		defer unlockMaintenance()
	}
	unlockLink, err := state.NewLockManager(root).Acquire(ctx,
		[]domain.ResourceClaim{{Kind: "stl-link", Key: string(id)}})
	if err != nil {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
			"throughput_link_busy", "canonical Link lock unavailable",
			"Wait for the selected Link lifecycle operation to finish; no traffic was attempted.")
	}
	defer unlockLink()
	snapshot, err := store.Load(ctx)
	if err != nil {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
			"throughput_state_unavailable", "cannot inspect committed Link", "Repair local state access; no traffic was attempted.")
	}
	record, exists := snapshot.Find(id)
	if !exists {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeInvalid,
			"throughput_link_not_found", "Link is not committed locally", "Choose a committed Link; no traffic was attempted.")
	}
	if record.Paused {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeConflict, "link_paused", "Link is intentionally paused; no traffic was attempted.", "Explicitly resume before benchmarking.")
	}
	if opts == nil {
		opts, err = assembleRuntimeOptionsForBackend(root, record.Desired.Backend)
		if err != nil {
			return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
				"throughput_backend_unavailable", "cannot initialize observational runtime", "Inspect backend prerequisites; no traffic was attempted.")
		}
	}
	if record.Desired.Backend == domain.BackendIPsec && !hasOperationalIPsec(*opts) {
		return ipsecUnregisteredError(out, errOut, asJSON, "link_throughput", id)
	}
	runner := opts.probeRunner
	if runner == nil {
		runner = linux.ExecRunner{}
	}
	// Non-QUIC diagnostics run under the throughput lease; QUIC was
	// already inspected safely under Engine's separately acquired lease.
	var measurement linkDiagnostic
	if record.Desired.Backend == domain.BackendWireGuardQUIC {
		if preflight == nil || !reflect.DeepEqual(preflightRecord, record) {
			return throughputFailure(out, errOut, asJSON, stlerr.CodeConflict,
				"throughput_state_changed", "committed QUIC identity changed since trusted inspection",
				"Retry after the Link lifecycle stabilizes; no traffic was attempted.")
		}
		measurement = *preflight
	} else {
		var wssIndex int
		if o.observeLoad && record.Desired.Backend == domain.BackendWireGuardWSS {
			// This backend's legacy diagnostic does not retain a kernel index.
			// Take the existing exact-owner activation witness before diagnostics,
			// under the current Link lease. No recursive QUIC inspection.
			witnessCtx, endWitness := context.WithTimeout(ctx, throughputObservationSnapshotBudget)
			if a := observeSavedLocalActivation(witnessCtx, record, selectReadBackend(opts, record.Desired.Backend)); a.State == "up" {
				wssIndex = a.IfIndex
			}
			endWitness()
		}
		diagnoseCtx, endDiagnose := context.WithTimeout(ctx, diagnoseOperationTimeout)
		observed, inspectErr := inspectLinkDiagnostic(diagnoseCtx, record.Desired, *opts, 0, false)
		if record.Desired.Backend == domain.BackendWireGuardWSS {
			observed.interfaceIndex = wssIndex
		}
		diagnoseErr := diagnoseCtx.Err()
		endDiagnose()
		if inspectErr != nil || diagnoseErr != nil || ctx.Err() != nil {
			return throughputFailure(out, errOut, asJSON, stlerr.CodeInspect,
				"throughput_identity_unverified", "owned Link identity or quality observation unavailable",
				"Run link diagnose and resolve ownership/reachability problems before opting into throughput.")
		}
		measurement = observed
	}
	iface := throughputMeasuredInterface(measurement, record.Desired.Backend)
	if !safeThroughputInterface(iface) ||
		measurement.quality.Status != diagnostics.QualityMeasured ||
		!measurement.quality.Reachable {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeInspect,
			"throughput_peer_unverified", "the exact peer Link Address did not pass preflight",
			"Check the selected Link's peer response with link diagnose; no throughput test ran.")
	}
	route, err := (linux.RouteResolver{Runner: runner}).ResolveFrom(ctx, record.Desired.Addresses.Peer.Addr(), record.Desired.Addresses.Local.Addr())
	if err != nil || route.Source != record.Desired.Addresses.Local.Addr() ||
		route.Device != iface || route.Gateway.IsValid() || ctx.Err() != nil {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeInspect,
			"throughput_route_unverified", "peer Link Address route or source is not exact",
			"Repair the owned Link route; no throughput test ran.")
	}
	// A change to the local committed Link invalidates earlier preflight.
	// The iperf3 device bind additionally fails closed after route drift.
	now, err := store.Load(ctx)
	if err != nil {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeState,
			"throughput_state_changed", "local Link snapshot unavailable after preflight",
			"Retry only after the Link lifecycle stabilizes.")
	}
	current, exists := now.Find(id)
	if !exists || current.Desired != record.Desired {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeConflict,
			"throughput_state_changed", "local Link changed during preflight",
			"Retry only after the Link lifecycle stabilizes.")
	}

	tool := opts.throughputRunner
	if tool == nil {
		tool = linux.ExecRunner{Timeout: time.Duration(seconds)*time.Second + throughputBenchmarkOverhead}
	}
	// A local, bounded version inspection MUST complete before the first
	// iperf3 client socket is opened. Older 3.x versions could bind the
	// control socket but silently leave the TCP data socket unbound.
	versionCtx, versionCancel := context.WithTimeout(ctx, throughputVersionBudget)
	versionOutput, versionErr := tool.RunBounded(versionCtx,
		linux.CaptureLimits{Stdout: 2048, Stderr: 1024}, "iperf3", "--version")
	versionTimedOut := versionCtx.Err() != nil
	versionCancel()
	compatible := versionErr == nil && !versionTimedOut && knownSafeIperf3TCPDeviceBinding(versionOutput.Stdout)
	var iperfVersion string
	if compatible {
		first := strings.SplitN(string(versionOutput.Stdout), "\n", 2)[0]
		match := iperf3TCPBindVersion.FindStringSubmatch(first)
		if len(match) == 3 {
			iperfVersion = "3." + match[1]
			if match[2] != "" {
				iperfVersion += "." + match[2]
			}
		}
	}
	clear(versionOutput.Stdout)
	clear(versionOutput.Stderr)
	if ctx.Err() != nil {
		return throughputFailure(out, errOut, asJSON, stlerr.CodeInspect,
			"throughput_interrupted", "operation expired during throughput tool verification",
			"Recheck the Link and explicitly retry when host resources are available; no benchmark was started.")
	}
	if !compatible {
		code, reason := stlerr.CodeUnsupported, "throughput_tool_incompatible"
		next := "Use iperf3 >= 3.11 with reliable TCP --bind-dev support; do not use older or unverified builds."
		if errors.Is(versionErr, exec.ErrNotFound) {
			reason = "throughput_tool_unavailable"
			next = "Install iperf3 >= 3.11 before explicitly retrying; no throughput traffic was sent."
		}
		return throughputFailure(out, errOut, asJSON, code, reason,
			"cannot verify local iperf3 data-socket binding capability", next)
	}
	batch := linkThroughputBatch{SchemaVersion: jsonSchemaVersion, Operation: "link_throughput",
		LinkID: id, Backend: record.Desired.Backend, Direction: "both_sequential", Status: "complete",
		Measurements: []linkThroughputResult{}}
	directions := o.directions()
	fail := func(direction string, code stlerr.Code, reason, summary, next string) int {
		if len(batch.Measurements) == 0 || len(directions) == 1 {
			return throughputFailure(out, errOut, asJSON, code, reason, summary, next)
		}
		batch.Status, batch.FailedDirection, batch.Reason = "partial", direction, reason
		batch.Detail, batch.NextStep = summary, next
		if asJSON {
			if json.NewEncoder(out).Encode(batch) != nil {
				fmt.Fprintln(errOut, "failed to encode throughput report")
			}
		} else {
			for _, m := range batch.Measurements {
				writeThroughputMeasurement(out, m)
			}
			fmt.Fprintf(errOut, "Partial throughput: %s failed: %s. %s\n", direction, summary, next)
		}
		return 1
	}
	for index, direction := range directions {
		if ctx.Err() != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_interrupted", "operation expired before benchmark", "Retry explicitly after checking Link state.")
		}
		if index != 0 {
			// Keep the canonical lease throughout both tests. Recheck
			// live route and saved identity before the next traffic window.
			now, loadErr := store.Load(ctx)
			if loadErr != nil {
				return fail(direction, stlerr.CodeState, "throughput_state_changed", "cannot read Link between measurements", "Retry after the Link stabilizes.")
			}
			current, exists := now.Find(id)
			if !exists || current.Desired != record.Desired {
				return fail(direction, stlerr.CodeConflict, "throughput_state_changed", "local Link changed between measurements", "Retry after the Link stabilizes.")
			}
		}
		var observer *throughputObserver
		if o.observeLoad {
			observer = prepareThroughputObserver(ctx, record.Desired, iface, measurement.interfaceIndex, runner, measurement.quality)
		}
		// Recheck after local tool inspection and optional statistics sampling.
		route, err := (linux.RouteResolver{Runner: runner}).ResolveFrom(ctx, record.Desired.Addresses.Peer.Addr(), record.Desired.Addresses.Local.Addr())
		if err != nil || route.Device != iface || route.Source != record.Desired.Addresses.Local.Addr() || route.Gateway.IsValid() || ctx.Err() != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_route_unverified", "peer route changed before benchmark", "Check the owned Link route; no further test ran.")
		}
		benchCtx, finish := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+throughputBenchmarkOverhead)
		if observer != nil {
			observer.begin(benchCtx)
		}
		started := time.Now()
		result, err := tool.RunBounded(benchCtx, linux.CaptureLimits{Stdout: o.captureLimit(), Stderr: 2048},
			"iperf3", o.clientArgs(record.Desired.Addresses.Local.Addr().String(),
				record.Desired.Addresses.Peer.Addr().String(), iface, direction)...)
		ended := time.Now()
		benchErr := benchCtx.Err()
		if observer != nil {
			observer.end()
		}
		finish()
		if ctx.Err() != nil || benchErr != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_interrupted",
				"operation expired before the benchmark could be verified", "Recheck Link state and explicitly retry; no complete measurement was recorded for this direction.")
		}
		if err != nil {
			code, reason := stlerr.CodeInspect, "throughput_server_unavailable"
			if errors.Is(err, linux.ErrOutputLimit) {
				return fail(direction, stlerr.CodeInspect, "throughput_output_limit", "iperf3 exceeded bounded report capture", "Inspect the local tool and peer; the incomplete result was not published.")
			}
			if errors.Is(err, exec.ErrNotFound) {
				code, reason = stlerr.CodeUnsupported, "throughput_tool_unavailable"
			}
			return fail(direction, code, reason, "bounded iperf3 client measurement did not complete",
				fmt.Sprintf("Use compatible iperf3 and have the authorized peer explicitly listen on its Link Address port %d; STL never starts a server.", o.port))
		}
		projected, err := parseThroughputOutput(result.Stdout, o, record.Desired.Backend, direction)
		if ctx.Err() != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_interrupted", "operation expired before results were verified",
				"Recheck the Link and explicitly retry; the expired observation was not published.")
		}
		if err != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_result_unverified", "no complete matching numeric throughput measurement",
				"Inspect the separately managed peer listener and explicitly retry.")
		}
		if !projected.NativeEvidence.matchesClientEndpoints(record.Desired.Addresses.Local.Addr(), record.Desired.Addresses.Peer.Addr(), o.port) {
			return fail(direction, stlerr.CodeInspect, "throughput_result_unverified", "native data sockets contradict the verified Link endpoints",
				"Inspect the local tool, route and separately managed peer listener before retrying.")
		}
		projected.Comparison = benchmarkContext(record.Desired, iperfVersion, started, ended)
		if observer != nil {
			projected.Load = observer.finish(ctx)
			if ctx.Err() != nil {
				return fail(direction, stlerr.CodeInspect, "throughput_interrupted", "operation expired during final observation", "Explicitly retry after checking Link state.")
			}
		}
		batch.Measurements = append(batch.Measurements, projected)
	}
	if asJSON {
		var report any = batch.Measurements[0]
		if len(directions) > 1 {
			report = batch
		}
		if json.NewEncoder(out).Encode(report) != nil {
			fmt.Fprintln(errOut, "failed to encode throughput report")
			return 1
		}
		return 0
	}
	for _, m := range batch.Measurements {
		writeThroughputMeasurement(out, m)
	}
	fmt.Fprintln(out, "An opt-in sample is not a sustained-capacity or availability guarantee.")
	return 0
}
