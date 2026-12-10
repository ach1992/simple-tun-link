package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

// Default probes require at most 28 seconds (18 MTU x 1s, 5 quality x
// 2s). Retain the original 35-second per-Link deadline, leaving 7 seconds
// for verified backend inspection/preflight and scheduling overhead. Both
// single-Link and all-Link diagnostics use this same per-Link bound.
const diagnoseOperationTimeout = diagnostics.DefaultDiagnosticProbeBudget + 7*time.Second

// linkDiagnoseCommand is explicitly active but read-only: it sends bounded
// ICMP echo packets to the selected peer Link Address; it never repairs,
// applies MTU, adds routes, or modifies any kernel or saved Link state.
func linkDiagnoseCommand(args []string, stdout, stderr io.Writer, options *runtimeOptions) int {
	if len(args) >= 2 && args[1] == "--all" {
		return linkDiagnoseAllCommand(args, stdout, stderr, options)
	}
	jsonOutput := slices.Contains(args, "--json")
	manualMTU, sampleInner, ok := parseDiagnoseOptions(args)
	if !ok {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_diagnose",
			"usage: stl link diagnose <link-id> [--mtu <bytes> | --sample-inner-mtu] [--json]")
	}
	id := domain.LinkID(args[1])
	if err := id.Validate(); err != nil {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_diagnose", "invalid Link ID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), diagnoseOperationTimeout)
	defer cancel()

	root := state.DefaultRoot
	if options != nil {
		root = options.stateRoot
	}
	if root == "" {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_diagnose", "local state root is unavailable")
	}
	snapshot, err := state.NewFileStore(root).Load(ctx)
	if err != nil {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_diagnose", "cannot read local desired-state snapshot")
	}
	record, exists := snapshot.Find(id)
	if !exists {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_diagnose", "Link ID is not present in local desired state")
	}
	if record.Paused {
		public := stlerr.New(stlerr.CodeConflict, "link_diagnose", string(id), string(record.Desired.Backend), "Link is intentionally paused; no peer probe attempted")
		public.ReasonCode = "link_paused"
		public.NextStep = "Inspect local status; explicitly resume before probing the peer."
		return readCommandPublicError(stdout, stderr, jsonOutput, public)
	}
	if sampleInner {
		switch record.Desired.Backend {
		case domain.BackendMASQUE, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC, domain.BackendSpoof:
		default:
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, "link_diagnose", "inner MTU sampling is for carriers without an established outer PMTU model; use ordinary diagnose for this backend")
		}
	}
	if record.Desired.Backend == domain.BackendSpoof && manualMTU != 0 {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, "link_diagnose",
			"Spoof outer-path PMTU is not established; omit --mtu for private IPv4 ICMP quality probes")
	}
	if record.Desired.Backend == domain.BackendMASQUE && manualMTU != 0 {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, "link_diagnose", "MASQUE carrier path MTU is not established; omit --mtu for five private IPv4 ICMP probes")
	}
	if record.Desired.Backend == domain.BackendWireGuardQUIC && manualMTU != 0 {
		public := stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(id), "wireguard-quic",
			"QUIC carrier PMTU and manual MTU probing are not verified; private five-ping is available without --mtu")
		public.ReasonCode = "quic_mtu_measurement_unavailable"
		public.NextStep = "Run stl link diagnose " + string(id) + " --json without --mtu; do not apply a guessed carrier PMTU."
		return readCommandPublicError(stdout, stderr, jsonOutput, public)
	}
	if record.Desired.Backend == domain.BackendWireGuardWSS && manualMTU != 0 {
		public := stlerr.New(stlerr.CodeUnsupported, "link_diagnose", string(id), "wireguard-wss",
			"WSS carrier PMTU and manual MTU probing are not verified; private five-ping is available without --mtu")
		public.ReasonCode = "wss_mtu_measurement_unavailable"
		public.NextStep = "Run stl link diagnose " + string(id) + " --json without --mtu for five private ICMP probes; do not apply a guessed carrier PMTU."
		return readCommandPublicError(stdout, stderr, jsonOutput, public)
	}

	if options == nil && record.Desired.Backend == domain.BackendSpoof {
		options, err = assembleRuntimeOptionsForBackend(root, domain.BackendSpoof)
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_diagnose", "Spoof diagnostic runtime unavailable")
		}
	}
	if options == nil && record.Desired.Backend == domain.BackendMASQUE {
		options, err = assembleRuntimeOptionsForBackend(root, domain.BackendMASQUE)
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_diagnose", "MASQUE diagnostic runtime unavailable")
		}
	}
	if options == nil {
		options, err = productionRuntimeOptions()
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_diagnose", "cannot initialize diagnostic backend")
		}
	}
	if record.Desired.Backend == domain.BackendIPsec && !hasOperationalIPsec(*options) {
		return ipsecUnregisteredError(stdout, stderr, jsonOutput, "link_diagnose", id, options)
	}
	measurement, err := inspectLinkDiagnostic(ctx, record.Desired, *options, manualMTU, sampleInner)
	if err != nil {
		if public := diagnostics.RoutePreflightError(err); ctx.Err() == nil && public != nil {
			public.Operation = "link_diagnose"
			return readCommandPublicError(stdout, stderr, jsonOutput, public)
		}
		if known := linux.FOUReceiveObservationError(err); ctx.Err() == nil && known != nil {
			public := stlerr.New(stlerr.CodeInspect, "link_diagnose", string(id), string(record.Desired.Backend), known.Detail)
			public.ReasonCode, public.NextStep = known.ReasonCode, known.NextStep
			return readCommandPublicError(stdout, stderr, jsonOutput, public)
		}
		code := stlerr.CodeOf(err)
		if record.Desired.Backend == domain.BackendSpoof {
			observation := stlerr.Public(err)
			switch observation.ReasonCode {
			case "spoof_local_helper_unverified", "spoof_bilateral_unconfirmed", "spoof_private_icmp_unverified":
				public := stlerr.New(stlerr.CodeInspect, "link_diagnose", string(id), "spoof", observation.Detail)
				public.ReasonCode, public.NextStep = observation.ReasonCode, observation.NextStep
				return readCommandPublicError(stdout, stderr, jsonOutput, public)
			}
		}
		if check, ok := diagnostics.IPsecStaleExecutableCheck(err); ok && record.Desired.Backend == domain.BackendIPsec && ctx.Err() == nil {
			public := stlerr.New(stlerr.CodeInspect, "link_diagnose", string(id), "ipsec", check.Summary)
			public.ReasonCode, public.NextStep = check.ReasonCode, check.NextStep
			return readCommandPublicError(stdout, stderr, jsonOutput, public)
		}
		if record.Desired.Backend == domain.BackendIPsec && stlerr.Public(err).ReasonCode == "ipsec_sa_not_established" {
			public := stlerr.New(stlerr.CodeInspect, "link_diagnose", string(id), "ipsec",
				"IPsec is configured but no matching security association exists; no ICMP probes were sent")
			public.ReasonCode = "ipsec_sa_not_established"
			public.NextStep = stlerr.Public(err).NextStep
			return readCommandPublicError(stdout, stderr, jsonOutput, public)
		}
		if stlerr.Public(err).ReasonCode == "kernel_module_not_loaded" {
			public := stlerr.New(code, "link_diagnose", "", "",
				"required kernel module is available on disk but not loaded; diagnostic inventory was not verified")
			public.ReasonCode = "kernel_module_not_loaded"
			public.NextStep = "Check kernel module policy and load only with authorization; rerun observational diagnosis."
			return readCommandPublicError(stdout, stderr, jsonOutput, public)
		}
		if isIPIPInventoryUnverified(err) && ctx.Err() == nil {
			return readCommandPublicError(stdout, stderr, jsonOutput, ipipInventoryReadPublicError("link_diagnose", id))
		}
		switch code {
		case stlerr.CodeInvalid:
			return readCommandError(stdout, stderr, jsonOutput, code, "link_diagnose", "invalid diagnostic configuration or MTU request")
		case stlerr.CodeUnsupported:
			return readCommandError(stdout, stderr, jsonOutput, code, "link_diagnose", "Link diagnosis unsupported on this host")
		default:
			if ctx.Err() == nil && errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
				public := stlerr.New(stlerr.CodeInspect, "link_diagnose", "", "", systemdunit.ErrDefinitionReloadUnverified.Error())
				public.NextStep = systemdunit.DefinitionReloadGuidance
				return readCommandPublicError(stdout, stderr, jsonOutput, public)
			}
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInspect, "link_diagnose", "Link diagnostic observation failed")
		}
	}
	report := measurement.report
	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(report); err != nil {
			fmt.Fprintln(stderr, "cannot encode diagnostic report")
			return 1
		}
		return 0
	}
	fmt.Fprintln(stdout, report.Summary())
	return 0
}

// The optional mtu value is deliberately inner IPv4 packet bytes (not
// iputils ping -s payload bytes). The common diagnostics algorithm performs
// final validation against the kernel-observed outer MTU and backend overhead.
func parseDiagnoseOptions(args []string) (int, bool, bool) {
	if len(args) < 2 || args[0] != "diagnose" {
		return 0, false, false
	}
	manual, seenMTU, seenJSON, sampleInner := 0, false, false, false
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--json":
			if seenJSON {
				return 0, false, false
			}
			seenJSON = true
		case "--sample-inner-mtu":
			if sampleInner || seenMTU {
				return 0, false, false
			}
			sampleInner = true
		case "--mtu":
			if seenMTU || sampleInner || i+1 >= len(args) {
				return 0, false, false
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < diagnostics.MinIPv4MTU || n > diagnostics.MaxIPv4MTU {
				return 0, false, false
			}
			manual, seenMTU = n, true
			i++
		default:
			return 0, false, false
		}
	}
	return manual, sampleInner, true
}
