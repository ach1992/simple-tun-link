package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"reflect"
	"slices"
	"syscall"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const defaultTrafficSample = 3 * time.Second
const sampleUsage = "stl link status <link-id> --sample <duration> [--json]"

type trafficSampleResult struct {
	SchemaVersion    int                          `json:"schema_version"`
	Operation        string                       `json:"operation"`
	Link             linkSummary                  `json:"link"`
	RequestedSeconds float64                      `json:"requested_seconds"`
	Connectivity     string                       `json:"connectivity"`
	Observation      diagnostics.InterfaceTraffic `json:"traffic_observation"`
}

func sampleError(id domain.LinkID, code stlerr.Code, reason, detail, next string) *stlerr.Error {
	e := stlerr.New(code, "link_status_sample", string(id), "", detail)
	e.ReasonCode, e.NextStep = reason, next
	return e
}

func parseTrafficDuration(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("enter a positive duration, for example 3s or 1m")
	}
	return d, nil
}

func linkTrafficCommand(args []string, out, errOut io.Writer, options *runtimeOptions) int {
	asJSON := slices.Contains(args, "--json")
	if !(len(args) == 4 || len(args) == 5 && args[4] == "--json") || args[2] != "--sample" || domain.LinkID(args[1]).Validate() != nil {
		return readCommandError(out, errOut, asJSON, stlerr.CodeInvalid, "link_status_sample", "usage: "+sampleUsage)
	}
	id := domain.LinkID(args[1])
	duration, err := parseTrafficDuration(args[3])
	if err != nil {
		return readCommandPublicError(out, errOut, asJSON, sampleError(id, stlerr.CodeInvalid, "sample_duration_invalid", err.Error(), "Use "+sampleUsage+"."))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := sampleLinkTraffic(ctx, id, duration, options)
	if err != nil && !asJSON {
		return writeTrafficSample(errOut, errOut, false, r, err)
	}
	return writeTrafficSample(out, errOut, asJSON, r, err)
}

type trafficEndpoint struct {
	record      state.LinkRecord
	replacement *state.ReplacementOperation
	sample      diagnostics.PrivateInterfaceSample
}

func samplingRecord(s state.Snapshot, id domain.LinkID) (state.LinkRecord, *state.ReplacementOperation, error) {
	r, ok := s.Find(id)
	if !ok {
		return r, nil, sampleError(id, stlerr.CodeInvalid, "sample_link_not_found", "Saved tunnel not found.", "Select a saved tunnel using stl link list.")
	}
	if r.Paused {
		return r, nil, sampleError(id, stlerr.CodeConflict, "link_paused", "Tunnel is intentionally paused; no active traffic interval is asserted.", "Use Local status to inspect the paused tunnel; resume only if you want traffic.")
	}
	if r.WSSSupersededBy != "" {
		return r, nil, sampleError(id, stlerr.CodeConflict, "wss_original_superseded", "This original tunnel has been superseded.", "Select the active successor or inspect the original recovery status.")
	}
	if e := app.WSSRecoveryRequired(s, id, "link_status_sample"); e != nil {
		return r, nil, e
	}
	if e := app.QUICActivationRecoveryRequired(s, id, "link_status_sample"); e != nil {
		return r, nil, e
	}
	if e := app.LocalHostRecoveryRequired(s, id, "link_status_sample"); e != nil {
		return r, nil, e
	}
	_, masquePending := s.FindMASQUEOperation(id)
	_, ipsecPending := s.FindPendingIPsec(id)
	_, viciPending := s.FindIPsecVICIOperation(id)
	_, reapplyPending := s.FindIPsecReapplyOperation(id)
	_, removePending := s.FindIPsecRemoveOperation(id)
	_, xfrmPending := s.FindIPsecXFRMOperation(id)
	_, wssPending := s.FindWSSCrashOperation(id)
	_, quicPending := s.FindQUICCrashOperation(id)
	if masquePending || ipsecPending || viciPending || reapplyPending || removePending || xfrmPending || wssPending || quicPending {
		return r, nil, sampleError(id, stlerr.CodeConflict, "sample_recovery_pending", "An unresolved local lifecycle operation prevents verified attribution.", "Inspect the existing recovery guidance in Local status; preserve saved intent.")
	}
	var replacement *state.ReplacementOperation
	if op, ok := s.FindReplacement(id); ok {
		replacement = &op
	}
	return r, replacement, nil
}

// Bind to a committed interface claim and backend-proven runtime, never an
// argv-supplied interface. A future adapter with multiple private interfaces
// can project the selected interface explicitly instead of guessing a claim.
func trafficInterface(record state.LinkRecord) (string, error) {
	name := ""
	for _, c := range record.OwnedResources {
		if c.Kind == domain.ResourceInterface {
			if name != "" && name != c.Key {
				return "", fmt.Errorf("private interface identity ambiguous")
			}
			name = c.Key
		}
	}
	if !safeThroughputInterface(name) {
		return "", fmt.Errorf("private interface ownership unavailable")
	}
	return name, nil
}

func captureTrafficEndpoint(parent context.Context, id domain.LinkID, options *runtimeOptions) (trafficEndpoint, error) {
	ctx, cancel := context.WithTimeout(parent, readOperationTimeout)
	defer cancel()
	root := createStateRoot(options)
	store := state.NewFileStore(root)
	s, err := store.Load(ctx)
	if err != nil {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeState, "sample_state_unavailable", "Cannot read saved tunnel state.", "Check local State access and retry.")
	}
	r, op, err := samplingRecord(s, id)
	if err != nil {
		return trafficEndpoint{}, err
	}
	if options == nil {
		options, err = assembleRuntimeOptionsForBackend(root, r.Desired.Backend)
		if err != nil {
			return trafficEndpoint{}, sampleError(id, stlerr.CodeInspect, "sample_backend_unavailable", "Local tunnel observer unavailable.", "Inspect the selected backend using Local status.")
		}
	}
	runner := options.probeRunner
	if runner == nil {
		runner = linux.ExecRunner{}
	}
	iface, err := trafficInterface(r)
	if err != nil {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeInspect, "sample_interface_unverified", "Cannot identify the committed private interface.", "Check Local status and saved ownership; no traffic was generated.")
	}
	var activation backend.LocalActivation
	// QUIC's existing Engine inspector takes its own non-reentrant locks.
	// Inspect first, then require the same committed record under short leases.
	if r.Desired.Backend == domain.BackendWireGuardQUIC {
		d, _, err := trustedQUICObservation(ctx, r.Desired, *options)
		if err == nil && d.localActivation != nil && d.Interface == iface && d.IfIndex == d.localActivation.IfIndex && d.KernelWireGuardPresent && d.QUICHelperActive && d.WGIngressGuardActive {
			activation = *d.localActivation
		}
	}
	if root == state.DefaultRoot {
		release, err := maintenance.NewInstalledGate().Acquire(ctx)
		if err != nil {
			return trafficEndpoint{}, sampleError(id, stlerr.CodeState, "sample_maintenance_busy", "Local installation maintenance is busy or unavailable.", "Retry when maintenance is complete.")
		}
		defer release()
	}
	release, err := state.NewLockManager(root).Acquire(ctx, []domain.ResourceClaim{{Kind: "stl-link", Key: string(id)}})
	if err != nil {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeConflict, "sample_link_busy", "Could not obtain a stable local tunnel observation.", "Retry after the current tunnel operation finishes.")
	}
	defer release()
	fresh, err := store.Load(ctx)
	if err != nil {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeState, "sample_state_unavailable", "Cannot refresh the committed tunnel.", "Check local State access and retry.")
	}
	current, currentOp, err := samplingRecord(fresh, id)
	if err != nil {
		return trafficEndpoint{}, err
	}
	if !reflect.DeepEqual(r, current) || !reflect.DeepEqual(op, currentOp) {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeConflict, "sample_link_changed", "Tunnel changed before the sample was captured.", "Retry when the selected tunnel is stable.")
	}
	if r.Desired.Backend != domain.BackendWireGuardQUIC {
		activation = observeSavedLocalActivation(ctx, r, selectReadBackend(options, r.Desired.Backend))
	}
	if activation.State != "up" || activation.IfIndex <= 0 {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeInspect, "sample_interface_unverified", "The owned private interface is not verified as active.", "Check Local status and resolve the reported local condition before sampling.")
	}
	sample, err := capturePrivateTraffic(ctx, r.Desired, iface, runner)
	if err != nil || sample.IfIndex != activation.IfIndex || ctx.Err() != nil {
		return trafficEndpoint{}, sampleError(id, stlerr.CodeInspect, "sample_interface_unverified", "Cannot verify matching interface statistics and the private peer route.", "Check Local status; retry once the interface and route are stable.")
	}
	return trafficEndpoint{record: r, replacement: op, sample: sample}, nil
}

// Shared actual kernel read for both explicit passive and benchmark windows.
func capturePrivateTraffic(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (diagnostics.PrivateInterfaceSample, error) {
	s, err := diagnostics.ReadPrivateInterfaceSample(ctx, link, iface, runner)
	if err != nil {
		return s, err
	}
	// The optional tc tool must not consume the full endpoint budget.
	// Reuse the existing short observation budget independently of the
	// operator-selected interval; no cap on duration or measured traffic.
	child, cancel := context.WithTimeout(ctx, throughputObservationSnapshotBudget)
	defer cancel()
	s.Queues, err = diagnostics.ReadOptionalPrivateQueues(child, link, iface, runner, s)
	return s, err
}

func sampleInterrupted(id domain.LinkID) error {
	return sampleError(id, stlerr.CodeInspect, "sample_interrupted", "Traffic sampling was interrupted; no complete interval is available.", "Run the sample again when ready. No test traffic was generated.")
}

func sampleLinkTraffic(ctx context.Context, id domain.LinkID, duration time.Duration, options *runtimeOptions) (trafficSampleResult, error) {
	r := trafficSampleResult{SchemaVersion: jsonSchemaVersion, Operation: "link_status_sample", RequestedSeconds: duration.Seconds(), Connectivity: "not_measured"}
	before, err := captureTrafficEndpoint(ctx, id, options)
	if ctx.Err() != nil {
		return r, sampleInterrupted(id)
	}
	if err != nil {
		return r, err
	}
	r.Link = summarizeRecord(before.record)
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return r, sampleInterrupted(id)
	case <-timer.C:
	}
	after, err := captureTrafficEndpoint(ctx, id, options)
	if ctx.Err() != nil {
		return r, sampleInterrupted(id)
	}
	if err != nil {
		return r, err
	}
	if !reflect.DeepEqual(before.record, after.record) || !reflect.DeepEqual(before.replacement, after.replacement) {
		return r, sampleError(id, stlerr.CodeConflict, "sample_link_changed", "Saved tunnel or replacement phase changed during sampling.", "Retry after the current tunnel operation finishes; no mixed-generation rates are reported.")
	}
	r.Observation = diagnostics.ProjectPrivateInterfaceTraffic(before.sample, after.sample)
	if r.Observation.CounterStatus == "interface_identity_changed" {
		return r, sampleError(id, stlerr.CodeConflict, "sample_interface_changed", "The private interface or MTU changed during sampling.", "Repeat the sample on the current stable interface.")
	}
	return r, nil
}

func writeTrafficSample(out, errOut io.Writer, asJSON bool, r trafficSampleResult, err error) int {
	if err != nil {
		public := stlerr.WithGuidance(stlerr.Public(err))
		if asJSON {
			return readCommandPublicError(out, errOut, true, public)
		}
		menuNotice(out, "WARNING", "Traffic sample unavailable. No test traffic generated.")
		menuField(out, "Problem", public.Detail)
		menuField(out, "Reason", public.ReasonCode)
		menuSection(out, "Next check")
		menuProse(out, public.NextStep)
		if public.Code == stlerr.CodeInvalid {
			return 2
		}
		if public.Code == stlerr.CodeUnsupported {
			return 4
		}
		return 1
	}
	if asJSON {
		if json.NewEncoder(out).Encode(r) != nil {
			fmt.Fprintln(errOut, "Cannot encode traffic observation.")
			return 1
		}
		return 0
	}
	menuSection(out, "Traffic sample / local interface")
	menuField(out, "Link", string(r.Link.ID))
	writeInterfaceTraffic(out, r.Observation)
	return 0
}
