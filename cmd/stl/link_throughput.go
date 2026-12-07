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

	"github.com/ach1992/simple-tun-link/internal/app"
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
	attempt := newThroughputAttempt(o)
	if issue != nil {
		return writeThroughputAttemptError(out, errOut, asJSON, issue, attempt)
	}
	id, seconds := o.id, o.seconds
	ctx, cancel := context.WithTimeout(parent, o.budget())
	defer cancel()
	failAttempt := func(code stlerr.Code, reason, summary, next string) int {
		if attempt.Outcome != "expired" && attempt.Outcome != "canceled" {
			attempt.failure(ctx.Err())
		}
		e := stlerr.New(code, "link_throughput", "", "", summary)
		e.ReasonCode, e.NextStep = reason, next
		return writeThroughputAttemptError(out, errOut, asJSON, e, attempt)
	}
	attempt.Stage = "local_identity"
	root := state.DefaultRoot
	if opts != nil {
		root = opts.stateRoot
	}
	if root == "" {
		return failAttempt(stlerr.CodeState,
			"throughput_state_unavailable", "local desired state unavailable", "Repair local state access; no traffic was attempted.")
	}
	store := state.NewFileStore(root)
	// Engine.InspectQUIC itself acquires the non-reentrant maintenance, Link
	// and resource leases. Inspect first, then take the throughput leases and
	// require a byte-for-byte equivalent committed owner before traffic.
	var preflight *QUICLinkDiagnostics
	var preflightRunner linux.Runner
	var preflightRecord state.LinkRecord
	if preliminary, loadErr := store.Load(ctx); loadErr == nil {
		if candidate, present := preliminary.Find(id); present && !candidate.Paused && candidate.Desired.Backend == domain.BackendWireGuardQUIC {
			// Reject an already stale revision before the relatively costly
			// passive managed-runtime observation. This is only an early
			// negative admission; the later locked revision check remains
			// authoritative for any request that may actually send traffic.
			if o.expectedRevision != "" && o.expectedRevision != throughputLinkRevision(candidate) {
				return failAttempt(stlerr.CodeConflict,
					"throughput_expected_link_changed", "selected Link no longer matches the expected revision", "Refresh link status/list and explicitly retry; no traffic was attempted.")
			}
			if opts == nil {
				initialized, initErr := assembleRuntimeOptionsForBackend(root, candidate.Desired.Backend)
				if initErr != nil {
					return failAttempt(stlerr.CodeState,
						"throughput_backend_unavailable", "cannot initialize observational runtime", "Inspect backend prerequisites; no traffic was attempted.")
				}
				opts = initialized
			}
			observeCtx, done := context.WithTimeout(ctx, diagnoseOperationTimeout)
			observed, observedRunner, observeErr := trustedQUICObservation(observeCtx, candidate.Desired, *opts)
			expired := observeCtx.Err()
			done()
			if observeErr != nil || expired != nil || ctx.Err() != nil {
				return failAttempt(stlerr.CodeInspect,
					"throughput_identity_unverified", "owned Link identity or quality observation unavailable",
					"Run link diagnose and resolve ownership/reachability problems before opting into throughput.")
			}
			preflightRecord = candidate
			preflight = &observed
			preflightRunner = observedRunner
		}
	}
	// Use the same order and exact claim as Engine: installation's shared
	// maintenance gate first (production default root), then the per-Link
	// lock. Holding it through the short iperf run prevents STL-driven
	// Remove/Ensure/restore from replacing this Link mid-transmission.
	if root == state.DefaultRoot {
		unlockMaintenance, err := maintenance.NewInstalledGate().Acquire(ctx)
		if err != nil {
			return failAttempt(stlerr.CodeState,
				"throughput_maintenance_blocked", "installed runtime maintenance gate unavailable",
				"Recheck installation/maintenance and retry only after it is stable.")
		}
		defer unlockMaintenance()
	}
	unlockLink, err := state.NewLockManager(root).Acquire(ctx,
		[]domain.ResourceClaim{app.LinkLockClaim(id)})
	if err != nil {
		return failAttempt(stlerr.CodeState,
			"throughput_link_busy", "canonical Link lock unavailable",
			"Wait for the selected Link lifecycle operation to finish; no traffic was attempted.")
	}
	defer unlockLink()
	snapshot, err := store.Load(ctx)
	if err != nil {
		return failAttempt(stlerr.CodeState,
			"throughput_state_unavailable", "cannot inspect committed Link", "Repair local state access; no traffic was attempted.")
	}
	record, exists := snapshot.Find(id)
	if !exists {
		return failAttempt(stlerr.CodeInvalid,
			"throughput_link_not_found", "Link is not committed locally", "Choose a committed Link; no traffic was attempted.")
	}
	if o.expectedRevision != "" && o.expectedRevision != throughputLinkRevision(record) {
		return failAttempt(stlerr.CodeConflict,
			"throughput_expected_link_changed", "selected Link no longer matches the expected revision", "Refresh link status/list and explicitly retry; no traffic was attempted.")
	}
	if preflight != nil && !reflect.DeepEqual(preflightRecord, record) {
		return failAttempt(stlerr.CodeConflict, "throughput_state_changed", "committed identity changed since trusted QUIC inspection", "Refresh Link status and explicitly retry; no traffic was attempted.")
	}
	if record.Paused {
		return failAttempt(stlerr.CodeConflict, "link_paused", "Link is intentionally paused; no traffic was attempted.", "Explicitly resume before benchmarking.")
	}
	if opts == nil {
		opts, err = assembleRuntimeOptionsForBackend(root, record.Desired.Backend)
		if err != nil {
			return failAttempt(stlerr.CodeState,
				"throughput_backend_unavailable", "cannot initialize observational runtime", "Inspect backend prerequisites; no traffic was attempted.")
		}
	}
	if record.Desired.Backend == domain.BackendIPsec && !hasOperationalIPsec(*opts) {
		e := stlerr.New(stlerr.CodeUnsupported, "link_throughput", string(id), string(domain.BackendIPsec), ipsecUnregisteredHelp)
		e.ReasonCode, e.NextStep = diagnostics.IPsecRuntimeNotRegisteredReason, ipsecDoctorNextStep
		return writeThroughputAttemptError(out, errOut, asJSON, e, attempt)
	}
	// Request best-effort Linux parent-death signaling for transient
	// probes. Credential-changing executables can clear that signal;
	// do not claim the payload child's cleanup receipt covers probes.
	localOptions := *opts
	if native, ok := localOptions.probeRunner.(linux.ExecRunner); ok {
		native.ParentBound = true
		localOptions.probeRunner = native
	} else if localOptions.probeRunner == nil {
		localOptions.probeRunner = linux.ExecRunner{ParentBound: true}
	}
	opts = &localOptions
	runner := opts.probeRunner
	if native, ok := preflightRunner.(linux.ExecRunner); ok {
		native.ParentBound = true
		preflightRunner = native
	}
	// Optional selection admission precedes all active probes, including QUIC.
	var expectedAttachment *diagnostics.PrivateLinkAttachment
	if o.expectedRevision != "" {
		name, claimErr := trafficInterface(record)
		a, attachmentErr := diagnostics.ObservePrivateLinkAttachment(ctx, record.Desired, name, runner)
		if claimErr != nil || attachmentErr != nil || (o.expectedIfIndex != 0 && o.expectedIfIndex != a.IfIndex) {
			return failAttempt(stlerr.CodeConflict,
				"throughput_expected_attachment_changed", "selected Link attachment is not the expected interface and route", "Refresh Link status and explicitly retry; no traffic was attempted.")
		}
		expectedAttachment = &a
	}
	attempt.AdmittedRevision = throughputLinkRevision(record)
	admittedInterface, _ := trafficInterface(record)
	newAttachment := func(iface string) *throughputAttachment {
		return &throughputAttachment{Interface: iface, LocalAddress: record.Desired.Addresses.Local.String(),
			PeerAddress: record.Desired.Addresses.Peer.String(), Selected: expectedAttachment, Status: "unknown"}
	}
	attempt.Attachment = newAttachment(admittedInterface)
	// All active diagnostics run under the throughput lease. QUIC's
	// non-reentrant Engine observation above was passive only.
	var measurement linkDiagnostic
	attempt.Stage = "active_preflight"
	if record.Desired.Backend == domain.BackendWireGuardQUIC {
		if preflight == nil {
			return failAttempt(stlerr.CodeConflict,
				"throughput_state_changed", "committed QUIC identity changed since trusted inspection",
				"Retry after the Link lifecycle stabilizes; no traffic was attempted.")
		}
		diagnoseCtx, endDiagnose := context.WithTimeout(ctx, diagnoseOperationTimeout)
		if expectedAttachment != nil {
			diagnoseCtx = diagnostics.WithSelectedPrivateLinkAttachment(diagnoseCtx, *expectedAttachment)
		}
		attempt.Preflight = "unknown"
		observed, inspectErr := measureQUICQuality(diagnoseCtx, record.Desired, *preflight, preflightRunner, false)
		if observed.quality.ProbeCalls > 0 {
			attempt.Preflight = "observed"
		}
		diagnoseErr := diagnoseCtx.Err()
		endDiagnose()
		if diagnostics.PrivateLinkAttachmentChanged(inspectErr) {
			attempt.Attachment.Status = "changed"
		}
		if errors.Is(inspectErr, diagnostics.ErrSelectedPrivateLinkChanged) {
			attempt.Preflight = "not_attempted"
			return failAttempt(stlerr.CodeConflict, "throughput_expected_attachment_changed", "selected private attachment changed before active preflight", "Refresh Link status; no traffic was attempted.")
		}
		if inspectErr != nil || diagnoseErr != nil || ctx.Err() != nil {
			attempt.failure(errors.Join(diagnoseErr, ctx.Err()))
			return failAttempt(stlerr.CodeInspect,
				"throughput_identity_unverified", "owned QUIC identity or quality observation unavailable",
				"Recheck the selected Link and explicitly retry.")
		}
		measurement = observed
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
		if expectedAttachment != nil {
			diagnoseCtx = diagnostics.WithSelectedPrivateLinkAttachment(diagnoseCtx, *expectedAttachment)
		}
		attempt.Preflight = "unknown"
		observed, inspectErr := inspectLinkDiagnostic(diagnoseCtx, record.Desired, *opts, 0, false)
		if record.Desired.Backend == domain.BackendWireGuardWSS {
			observed.interfaceIndex = wssIndex
		}
		if observed.quality.ProbeCalls > 0 {
			attempt.Preflight = "observed"
		}
		diagnoseErr := diagnoseCtx.Err()
		endDiagnose()
		if diagnostics.PrivateLinkAttachmentChanged(inspectErr) {
			attempt.Attachment.Status = "changed"
		}
		if errors.Is(inspectErr, diagnostics.ErrSelectedPrivateLinkChanged) {
			attempt.Preflight = "not_attempted"
			return failAttempt(stlerr.CodeConflict, "throughput_expected_attachment_changed", "selected private attachment changed before active preflight", "Refresh Link status; no traffic was attempted.")
		}
		if inspectErr != nil || diagnoseErr != nil || ctx.Err() != nil {
			attempt.failure(errors.Join(diagnoseErr, ctx.Err()))
			return failAttempt(stlerr.CodeInspect,
				"throughput_identity_unverified", "owned Link identity or quality observation unavailable",
				"Run link diagnose and resolve ownership/reachability problems before opting into throughput.")
		}
		measurement = observed
	}
	iface := throughputMeasuredInterface(measurement, record.Desired.Backend)
	if safeThroughputInterface(iface) && attempt.Attachment.Interface == "" {
		attempt.Attachment.Interface = iface
	}
	if expectedAttachment != nil && (iface != expectedAttachment.Interface ||
		(measurement.interfaceIndex > 0 && measurement.interfaceIndex != expectedAttachment.IfIndex)) {
		attempt.Attachment.Status = "changed"
		return failAttempt(stlerr.CodeConflict,
			"throughput_expected_attachment_changed", "Link attachment changed during preflight", "Refresh Link status; no benchmark was started.")
	}
	if !safeThroughputInterface(iface) ||
		measurement.quality.Status != diagnostics.QualityMeasured ||
		!measurement.quality.Reachable {
		return failAttempt(stlerr.CodeInspect,
			"throughput_peer_unverified", "the exact peer Link Address did not pass preflight",
			"Check the selected Link's peer response with link diagnose; no throughput test ran.")
	}
	route, err := (linux.RouteResolver{Runner: runner}).ResolveFrom(ctx, record.Desired.Addresses.Peer.Addr(), record.Desired.Addresses.Local.Addr())
	if err != nil || route.Source != record.Desired.Addresses.Local.Addr() ||
		route.Device != iface || route.Gateway.IsValid() || ctx.Err() != nil {
		if err == nil && (route.Source != record.Desired.Addresses.Local.Addr() || route.Device != iface || route.Gateway.IsValid()) {
			attempt.Attachment.Status = "changed"
		}
		return failAttempt(stlerr.CodeInspect,
			"throughput_route_unverified", "peer Link Address route or source is not exact",
			"Repair the owned Link route; no throughput test ran.")
	}
	// A change to the local committed Link invalidates earlier preflight.
	// The iperf3 device bind additionally fails closed after route drift.
	now, err := store.Load(ctx)
	if err != nil {
		return failAttempt(stlerr.CodeState,
			"throughput_state_changed", "local Link snapshot unavailable after preflight",
			"Retry only after the Link lifecycle stabilizes.")
	}
	current, exists := now.Find(id)
	if !exists || !reflect.DeepEqual(current, record) {
		return failAttempt(stlerr.CodeConflict,
			"throughput_state_changed", "local Link changed during preflight",
			"Retry only after the Link lifecycle stabilizes.")
	}

	attempt.Stage = "local_capability"
	tool := opts.throughputRunner
	if tool == nil {
		tool = linux.ExecRunner{Timeout: time.Duration(seconds)*time.Second + throughputBenchmarkOverhead, ParentBound: true}
	}
	// A local, bounded version inspection MUST complete before the first
	// iperf3 client socket is opened. Older 3.x versions could bind the
	// control socket but silently leave the TCP data socket unbound.
	iperfVersion, versionErr := inspectThroughputTool(ctx, tool)
	compatible := versionErr == nil
	if ctx.Err() != nil {
		return failAttempt(stlerr.CodeInspect,
			"throughput_interrupted", "operation expired during throughput tool verification",
			"Recheck the Link and explicitly retry when host resources are available; no benchmark was started.")
	}
	if !compatible {
		attempt.failure(versionErr)
		code, reason := stlerr.CodeUnsupported, "throughput_tool_incompatible"
		next := "Use iperf3 >= 3.11 with reliable TCP --bind-dev support; do not use older or unverified builds."
		if errors.Is(versionErr, exec.ErrNotFound) {
			reason = "throughput_tool_unavailable"
			next = "Install iperf3 >= 3.11 before explicitly retrying; no throughput traffic was sent."
		}
		return failAttempt(code, reason,
			"cannot verify local iperf3 data-socket binding capability", next)
	}
	batch := linkThroughputBatch{SchemaVersion: jsonSchemaVersion, Operation: "link_throughput",
		LinkID: id, Backend: record.Desired.Backend, Direction: "both_sequential", Status: "complete",
		Measurements: []linkThroughputResult{}}
	directions := o.directions()
	var nativeRaw []byte
	fail := func(direction string, code stlerr.Code, reason, summary, next string) int {
		attempt.PartialNativeEvidence = partialThroughputNativeEvidence(nativeRaw, o,
			record.Desired.Addresses.Local.Addr(), record.Desired.Addresses.Peer.Addr())
		if len(batch.Measurements) == 0 || len(directions) == 1 {
			return failAttempt(code, reason, summary, next)
		}
		if attempt.Outcome != "expired" && attempt.Outcome != "canceled" {
			attempt.failure(ctx.Err())
		}
		batch.Attempt = &attempt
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
		attempt.Direction = direction
		if index > 0 {
			attempt.Preflight = "not_repeated"
		}
		attempt.Stage = "client_admission"
		attempt.Outcome = "failed"
		attempt.PayloadClient, attempt.ChildCleanup = "not_started", "not_applicable"
		attempt.Attachment = newAttachment(iface)
		nativeRaw = nil
		attempt.PartialNativeEvidence = nil
		attempt.ClientInvocationStart, attempt.ClientInvocationEnd = nil, nil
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
			if !exists || !reflect.DeepEqual(current, record) {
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
			if err == nil && (route.Device != iface || route.Source != record.Desired.Addresses.Local.Addr() || route.Gateway.IsValid()) {
				attempt.Attachment.Status = "changed"
			}
			return fail(direction, stlerr.CodeInspect, "throughput_route_unverified", "peer route changed before benchmark", "Check the owned Link route; no further test ran.")
		}
		before, attachmentErr := diagnostics.ObservePrivateLinkAttachment(ctx, record.Desired, iface, runner)
		if before.IfIndex > 0 && safeThroughputInterface(before.Interface) {
			attempt.Attachment.Before = &before
		}
		if diagnostics.PrivateLinkAttachmentChanged(attachmentErr) ||
			(attempt.Attachment.Before != nil && ((measurement.interfaceIndex > 0 && before.IfIndex != measurement.interfaceIndex) ||
				(expectedAttachment != nil && before != *expectedAttachment))) {
			attempt.Attachment.Status = "changed"
			if expectedAttachment != nil {
				return fail(direction, stlerr.CodeConflict, "throughput_expected_attachment_changed", "Link attachment changed before benchmark", "Refresh Link status; no further client was started.")
			}
		}
		if attachmentErr != nil && expectedAttachment != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_expected_attachment_changed", "expected Link attachment could not be reverified", "Refresh Link status; no further client was started.")
		}
		benchCtx, finish := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+throughputBenchmarkOverhead)
		if observer != nil {
			observer.begin(benchCtx)
		}
		attempt.Stage = "native_client"
		started := time.Now()
		result, err := tool.RunBounded(benchCtx, linux.CaptureLimits{Stdout: o.captureLimit(), Stderr: 2048},
			"iperf3", o.clientArgs(record.Desired.Addresses.Local.Addr().String(),
				record.Desired.Addresses.Peer.Addr().String(), iface, direction)...)
		ended := time.Now()
		beginUTC, endUTC := started.UTC(), ended.UTC()
		attempt.ClientInvocationStart, attempt.ClientInvocationEnd = &beginUTC, &endUTC
		attempt.execution(result.Execution)
		nativeRaw = result.Stdout
		defer clear(result.Stdout)
		defer clear(result.Stderr)
		benchErr := benchCtx.Err()
		if observer != nil {
			observer.end()
		}
		finish()
		if ctx.Err() != nil || benchErr != nil {
			attempt.failure(errors.Join(ctx.Err(), benchErr))
			return fail(direction, stlerr.CodeInspect, "throughput_interrupted",
				"operation expired before the benchmark could be verified", "Recheck Link state and explicitly retry; no complete measurement was recorded for this direction.")
		}
		if err != nil {
			attempt.failure(err)
			code, reason := stlerr.CodeInspect, throughputNativeFailure(result.Stdout)
			if errors.Is(err, linux.ErrOutputLimit) {
				return fail(direction, stlerr.CodeInspect, "throughput_output_limit", "iperf3 exceeded bounded report capture", "Inspect the local tool and peer; the incomplete result was not published.")
			}
			if errors.Is(err, exec.ErrNotFound) {
				code, reason = stlerr.CodeUnsupported, "throughput_tool_unavailable"
			}
			return fail(direction, code, reason, "bounded iperf3 client measurement did not complete",
				fmt.Sprintf("Use compatible iperf3 and have the authorized peer explicitly listen on its Link Address port %d; STL never starts a server.", o.port))
		}
		attempt.Stage = "result_verification"
		projected, err := parseThroughputOutput(result.Stdout, o, record.Desired.Backend, direction,
			record.Desired.Addresses.Local.Addr(), record.Desired.Addresses.Peer.Addr())
		if ctx.Err() != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_interrupted", "operation expired before results were verified",
				"Recheck the Link and explicitly retry; the expired observation was not published.")
		}
		if errors.Is(err, errNativeClientEndpointConflict) {
			return fail(direction, stlerr.CodeInspect, "throughput_result_unverified", "native data sockets contradict the verified Link endpoints",
				"Inspect the local tool, route and separately managed peer listener before retrying.")
		}
		if err != nil {
			return fail(direction, stlerr.CodeInspect, "throughput_result_unverified", "no complete matching numeric throughput measurement",
				"Inspect the separately managed peer listener and explicitly retry.")
		}
		after, afterErr := diagnostics.ObservePrivateLinkAttachment(ctx, record.Desired, iface, runner)
		if after.IfIndex > 0 && safeThroughputInterface(after.Interface) {
			attempt.Attachment.After = &after
		}
		if diagnostics.PrivateLinkAttachmentChanged(afterErr) ||
			(attempt.Attachment.Before != nil && attempt.Attachment.After != nil && before != after) {
			attempt.Attachment.Status = "changed"
		} else if attachmentErr == nil && afterErr == nil && attempt.Attachment.Status != "changed" {
			attempt.Attachment.Status = "observed_same"
		}
		if ctx.Err() != nil {

			return fail(direction, stlerr.CodeInspect, "throughput_interrupted", "operation expired during attachment observation", "Refresh Link status and explicitly retry.")
		}
		// Numeric legacy measurement remains useful, but independent
		// attachment attribution must not silently qualify changed/unknown
		// boundaries. Preserve the native endpoint evidence separately.
		if attempt.Attachment.Status == "changed" && projected.NativeEvidence.Status == "complete" {
			projected.NativeEvidence.Status = "partial"
			projected.NativeEvidence.Reason = "native_attachment_changed"
		}
		projected.Comparison = benchmarkContext(record.Desired, iperfVersion, started, ended)
		if observer != nil {
			projected.Load = observer.finish(ctx)
			if ctx.Err() != nil {

				return fail(direction, stlerr.CodeInspect, "throughput_interrupted", "operation expired during final observation", "Explicitly retry after checking Link state.")
			}
		}
		attempt.Stage, attempt.Outcome = "completed", "completed"
		receipt := attempt
		projected.Attempt = &receipt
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
