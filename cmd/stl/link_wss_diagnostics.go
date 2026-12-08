package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type WSSLinkDiagnostics struct {
	SchemaVersion              int           `json:"schema_version"`
	LinkID                     domain.LinkID `json:"link_id"`
	Carrier                    string        `json:"carrier"`
	Role                       string        `json:"role"`
	PublicTLS                  bool          `json:"public_tls"`
	WSSHelperActive            bool          `json:"wss_helper_active"`
	WGIngressGuardActive       bool          `json:"wg_ingress_guard_active"`
	IfIndex                    int           `json:"ifindex,omitempty"`
	KernelWireGuardPresent     bool          `json:"kernel_wireguard_present"`
	WireGuardHandshakeObserved bool          `json:"wireguard_handshake_observed"`
	LastHandshakeUnix          *int64        `json:"last_handshake_unix,omitempty"`
	RXBytes                    *uint64       `json:"rx_bytes,omitempty"`
	TXBytes                    *uint64       `json:"tx_bytes,omitempty"`
	AuthenticationObservation  string        `json:"authentication_observation"`
	TrafficObservation         string        `json:"traffic_observation"`
}

func observeWSSLink(ctx context.Context, link domain.Link, selected core.Backend) (WSSLinkDiagnostics, error) {
	d := WSSLinkDiagnostics{SchemaVersion: 1, LinkID: link.ID, Carrier: "wss-tls", Role: link.WSS.Role, PublicTLS: link.WSS.PublicTLS,
		AuthenticationObservation: "not_observable_from_process_state", TrafficObservation: "not_tested_by_read_only_diagnostics"}
	observer, ok := selected.(interface {
		WSSDiagnostic(context.Context, domain.Link) (core.ManagedWGDiagnostic, error)
	})
	if !ok {
		return d, fmt.Errorf("managed WSS diagnostic adapter unavailable")
	}
	observed, err := observer.WSSDiagnostic(ctx, link)
	if err != nil {
		return d, err
	}
	d.IfIndex, d.KernelWireGuardPresent = observed.IfIndex, observed.KernelPresent
	d.WGIngressGuardActive, d.WSSHelperActive = observed.GuardActive, observed.HelperActive
	if !observed.KernelPresent {
		return d, fmt.Errorf("original WSS WireGuard identity unverified")
	}
	d.LastHandshakeUnix, d.RXBytes, d.TXBytes = observed.LatestHandshakeUnix, observed.RXBytes, observed.TXBytes
	d.WireGuardHandshakeObserved = d.LastHandshakeUnix != nil && *d.LastHandshakeUnix > 0
	if d.WireGuardHandshakeObserved {
		d.AuthenticationObservation = "kernel WireGuard peer authenticated; WSS TLS and bearer not individually attested"
	}
	if d.RXBytes != nil && d.TXBytes != nil && *d.RXBytes > 0 && *d.TXBytes > 0 {
		d.TrafficObservation = "kernel WireGuard RX/TX bytes observed; application traffic not tested by this command"
	}
	return d, nil
}

func linkWSSDiagnoseCommand(args []string, out, errOut io.Writer, opts *runtimeOptions) int {
	if !(len(args) == 2 || len(args) == 3 && args[2] == "--json") {
		return readCommandError(out, errOut, false, stlerr.CodeInvalid, "diagnose_wss",
			"usage: stl link diagnose-wss <link-id> [--json]")
	}
	isJSON := len(args) == 3
	id := domain.LinkID(args[1])
	if id.Validate() != nil {
		return readCommandError(out, errOut, isJSON, stlerr.CodeInvalid, "diagnose_wss", "invalid WSS Link ID")
	}
	if opts == nil {
		var err error
		opts, err = productionRuntimeOptions()
		if err != nil {
			return readCommandError(out, errOut, isJSON, stlerr.CodeState, "diagnose_wss", "runtime unavailable")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snapshot, err := state.NewFileStore(opts.stateRoot).Load(ctx)
	if err != nil {
		return readCommandError(out, errOut, isJSON, stlerr.CodeState, "diagnose_wss", "saved Link State unavailable")
	}
	record, ok := snapshot.Find(id)
	if ok && record.WSSSupersededBy != "" {
		blocked := stlerr.New(stlerr.CodeConflict, "diagnose_wss", string(id), "wireguard-wss",
			"original WSS Link has been explicitly superseded; do not treat it as active")
		blocked.ReasonCode = "wss_original_superseded"
		blocked.NextStep = "Verify replacement " + string(record.WSSSupersededBy) +
			" on both peers; inspect stl link plan-wss-replacement " + string(id) + " --json before original cleanup."
		return readCommandPublicError(out, errOut, isJSON, blocked)
	}
	if _, pending := snapshot.FindWSSCrashOperation(id); pending {
		public := stlerr.New(stlerr.CodeConflict, "diagnose_wss", string(id), "wireguard-wss",
			"the original WSS operation has an unresolved crash journal; live readiness cannot be attested")
		public.ReasonCode = "wss_crash_quarantined"
		public.NextStep = "Use stl link plan-wss-replacement " + string(id) + " --json for safe original reconciliation or a disjoint new Link. Do not discard the journal, original claims or credentials."
		return readCommandPublicError(out, errOut, isJSON, public)
	}
	if !ok || record.Desired.Backend != domain.BackendWireGuardWSS {
		return readCommandError(out, errOut, isJSON, stlerr.CodeInvalid, "diagnose_wss", "requested identity is not a saved WSS Link")
	}
	details, _, err := trustedWSSObservation(ctx, record.Desired, *opts)
	if err != nil {
		public := stlerr.New(stlerr.CodeInspect, "diagnose_wss", string(id), "wireguard-wss",
			"cannot establish trustworthy WSS host observations; original disappearance and peer health are unverified")
		public.ReasonCode = "wss_host_observation_unverified"
		public.NextStep = "Recheck local permissions, WSS helper, guard and peer diagnostics. If genuinely unrecoverable, inspect stl link plan-wss-replacement " + string(id) + " --json before creating a fresh independent Link. Do not assume the old WG was deleted."
		return readCommandPublicError(out, errOut, isJSON, public)
	}
	if isJSON {
		if err := json.NewEncoder(out).Encode(details); err != nil {
			return 1
		}
	} else {
		fmt.Fprintf(out, "WSS Link %s (%s)\n", id, details.Role)
		fmt.Fprintf(out, "Helper active: %t, scoped WG ingress guard active: %t, kernel WG present: %t\n",
			details.WSSHelperActive, details.WGIngressGuardActive, details.KernelWireGuardPresent)
		fmt.Fprintf(out, "Kernel WG handshake observed: %t", details.WireGuardHandshakeObserved)
		if details.LastHandshakeUnix != nil {
			fmt.Fprintf(out, ", last Unix timestamp: %d", *details.LastHandshakeUnix)
		} else {
			fmt.Fprint(out, ", timestamp unavailable")
		}
		fmt.Fprintln(out)
		fmt.Fprintln(out, "WireGuard counters:", (linux.InterfaceCounters{RXBytes: details.RXBytes, TXBytes: details.TXBytes}).ByteSummary())
		fmt.Fprintf(out, "Authentication evidence: %s; traffic evidence: %s\n",
			details.AuthenticationObservation, details.TrafficObservation)
		fmt.Fprintln(out, "Helper active does not prove WSS authentication or actual application delivery; run explicit connectivity tests.")
	}
	return 0
}
