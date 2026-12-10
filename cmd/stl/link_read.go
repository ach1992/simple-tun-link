package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	ipipbackend "github.com/ach1992/simple-tun-link/internal/backend/ipip"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	l2tpbackend "github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

const readOperationTimeout = 12 * time.Second

// Public read models are projections, not serialized desired state.
// Display names and other user-provided fields can contain secrets.
type linkSummary struct {
	ProviderIdentity         state.ProviderIdentity `json:"provider_identity,omitzero"`
	ThroughputRevision       string                 `json:"throughput_revision,omitempty"`
	ThroughputInterface      string                 `json:"throughput_interface,omitempty"`
	ID                       domain.LinkID          `json:"id"`
	Backend                  domain.Backend         `json:"backend"`
	Encapsulation            domain.Encapsulation   `json:"encapsulation"`
	LocalAddress             string                 `json:"local_address"`
	PeerAddress              string                 `json:"peer_address"`
	Disposition              string                 `json:"disposition,omitempty"`
	SupersededBy             domain.LinkID          `json:"superseded_by,omitempty"`
	DesiredLifecycle         string                 `json:"desired_lifecycle"`
	LocalActivationSupported bool                   `json:"local_activation_supported"`
}

func summarizeLink(link domain.Link) linkSummary {
	return linkSummary{
		ID: link.ID, Backend: link.Backend, Encapsulation: link.Encapsulation,
		LocalAddress: link.Addresses.Local.String(), PeerAddress: link.Addresses.Peer.String(),
		DesiredLifecycle: "active", LocalActivationSupported: link.Backend.SupportsLocalActivation(),
	}
}

func summarizeRecord(record state.LinkRecord) linkSummary {
	s := summarizeLink(record.Desired)
	s.ProviderIdentity = record.ProviderIdentity
	s.ThroughputRevision = throughputLinkRevision(record)
	s.ThroughputInterface, _ = trafficInterface(record)
	if record.Paused {
		s.DesiredLifecycle = "paused"
	}
	if record.WSSSupersededBy != "" {
		s.Disposition = "quarantined_old"
		s.SupersededBy = record.WSSSupersededBy
		s.DesiredLifecycle = "superseded"
	}
	return s
}

type replacementSummary struct {
	Original  domain.LinkID          `json:"original_id"`
	Successor domain.LinkID          `json:"successor_id"`
	Phase     state.ReplacementPhase `json:"phase"`
}

type linkListResponse struct {
	Replacements  []replacementSummary `json:"replacements,omitempty"`
	SchemaVersion int                  `json:"schema_version"`
	Links         []linkSummary        `json:"links"`
}

// InterfaceVerified requires live backend-specific local identity evidence.
// Optional counters remain independent of that evidence.
// It does not assert Link Address reachability or firewall effectiveness.
type linkStatusResponse struct {
	SavedObservationConsistency string                        `json:"saved_observation_consistency,omitempty"`
	Error                       *stlerr.Error                 `json:"error,omitempty"`
	SchemaVersion               int                           `json:"schema_version"`
	Link                        linkSummary                   `json:"link"`
	InterfaceVerified           bool                          `json:"interface_verified"`
	Connectivity                string                        `json:"connectivity"`
	LocalActivation             *backend.LocalActivation      `json:"local_activation,omitempty"`
	GREState                    *grebackend.DiagnosticState   `json:"gre_state,omitempty"`
	IPIPState                   *ipipbackend.DiagnosticState  `json:"ipip_state,omitempty"`
	L2TPv3State                 *l2tpbackend.DiagnosticState  `json:"l2tpv3_state,omitempty"`
	TXQueue                     *diagnostics.TXQueueStatus    `json:"tx_queue,omitempty"`
	MASQUEMTU                   *masqueMTUStatus              `json:"masque_mtu,omitempty"`
	MASQUEState                 *masqueLinkStatus             `json:"masque_state,omitempty"`
	SpoofState                  *spoofLinkStatus              `json:"spoof_state,omitempty"`
	WireGuardState              *wgbackend.DiagnosticState    `json:"wireguard_state,omitempty"`
	WSSState                    *WSSLinkDiagnostics           `json:"wss_state,omitempty"`
	QUICState                   *QUICLinkDiagnostics          `json:"quic_state,omitempty"`
	IPsecState                  *ipsecbackend.DiagnosticState `json:"ipsec_state,omitempty"`
}

// The startup MTU belongs to the helper/buffer generation, not the peer.
type masqueMTUStatus struct {
	Saved          domain.MTUPolicy `json:"saved"`
	StartupBytes   int              `json:"startup_bytes"`
	EffectiveBytes *int             `json:"effective_bytes"`
}

func projectMASQUEMTU(record state.LinkRecord, observed masquebackend.HostObservation, verified bool) *masqueMTUStatus {
	p := &masqueMTUStatus{Saved: record.Desired.MTU, StartupBytes: record.Desired.MASQUERuntimeMTU()}
	if verified && masquebackend.LocalActivationForClaims(record.Desired, record.OwnedResources, observed).State == "up" && observed.MTUBytes > 0 {
		v := observed.MTUBytes
		p.EffectiveBytes = &v
	}
	return p
}

func writeMASQUEMTUSummary(out io.Writer, p *masqueMTUStatus) {
	if p == nil {
		return
	}
	actual := "unknown"
	if p.EffectiveBytes != nil {
		actual = fmt.Sprint(*p.EffectiveBytes)
	}
	fmt.Fprintf(out, "MTU: %s; helper startup=%d bytes; observed=%s bytes (peer PMTU not measured)\n", humanMTUPolicy(p.Saved), p.StartupBytes, actual)
}

// An owned local interface and unit do NOT prove a live CONNECT-IP peer.
// Only nonsecret, Link-scoped inventory is exposed in the public status API.
type masqueLinkStatus struct {
	ServerTrust        string `json:"server_trust"`
	PeerAuthentication string `json:"peer_authentication"`
	UnitExists         bool   `json:"unit_exists"`
	UnitOwned          bool   `json:"unit_owned"`
	UnitActive         bool   `json:"unit_active"`
	InterfaceExists    bool   `json:"interface_exists"`
	InterfaceOwned     bool   `json:"interface_owned"`
	InterfaceIndex     int    `json:"interface_index"`
	LocalAddress       string `json:"local_address,omitempty"`
	PeerRoute          bool   `json:"peer_route"`
	RuntimeReady       bool   `json:"runtime_ready"`
}

// Spoof local readiness is strictly separate from authenticated bilateral
// underlay liveness and verified private application traffic.
type spoofLinkStatus struct {
	HelperExecutableGeneration string                  `json:"helper_executable_generation,omitempty"`
	UnitOwned                  bool                    `json:"unit_owned"`
	UnitActive                 bool                    `json:"unit_active"`
	InterfaceOwned             bool                    `json:"interface_owned"`
	PrivateRoute               bool                    `json:"private_route"`
	RuntimeReady               bool                    `json:"runtime_ready"`
	Runtime                    spoofhost.RuntimeStatus `json:"runtime"`
}

type linkReadErrorResponse struct {
	SchemaVersion int           `json:"schema_version"`
	Error         *stlerr.Error `json:"error"`
}

func readCommandError(stdout, stderr io.Writer, jsonOutput bool, code stlerr.Code, operation, detail string) int {
	return readCommandPublicError(stdout, stderr, jsonOutput,
		stlerr.New(code, operation, "", "", detail))
}

// readCommandPublicError preserves the versioned error envelope and exit
// semantics for ordinary errors and for errors with additional safe context.
func readCommandPublicError(stdout, stderr io.Writer, jsonOutput bool, public *stlerr.Error) int {
	return writeReadFailure(stdout, stderr, jsonOutput, public, nil)
}

// Preserve the existing top-level typed error/exit contract. A known saved
// native Link may additionally carry its partial local status, never success.
func writeReadFailure(stdout, stderr io.Writer, jsonOutput bool, public *stlerr.Error, status *linkStatusResponse) int {
	public = stlerr.WithGuidance(public)
	if jsonOutput {
		var payload any = linkReadErrorResponse{SchemaVersion: jsonSchemaVersion, Error: public}
		if status != nil {
			status.Error = public
			payload = status
		}
		if err := json.NewEncoder(stdout).Encode(payload); err != nil {
			fmt.Fprintln(stderr, "cannot encode error response")
			return 1
		}
	} else {
		fmt.Fprintln(stderr, public.Error())
		if status != nil && status.LocalActivation != nil {
			writeLocalActivationSummary(stderr, *status)
		}
		if status != nil && status.TXQueue != nil {
			fmt.Fprintln(stderr, "TX Queue:", status.TXQueue.Summary())
		}
		fmt.Fprintf(stderr, "Reason: %s\nNext: %s\n", public.ReasonCode, public.NextStep)
	}
	switch public.Code {
	case stlerr.CodeInvalid:
		return 2
	case stlerr.CodeUnsupported:
		return 4
	default:
		return 1
	}
}

func sameSelectedQUICRecovery(before, after state.Snapshot, id domain.LinkID) bool {
	oldOp, oldPending := before.FindQUICCrashOperation(id)
	newOp, newPending := after.FindQUICCrashOperation(id)
	oldRemoval, oldRemoved := before.FindRemovalReceipt(id)
	newRemoval, newRemoved := after.FindRemovalReceipt(id)
	oldAbandon, oldAbandoned := before.FindQUICAbandonmentReceipt(id)
	newAbandon, newAbandoned := after.FindQUICAbandonmentReceipt(id)
	oldReplacement, oldReplacing := before.FindReplacement(id)
	newReplacement, newReplacing := after.FindReplacement(id)
	return oldPending == newPending && reflect.DeepEqual(oldOp, newOp) &&
		oldRemoved == newRemoved && reflect.DeepEqual(oldRemoval, newRemoval) &&
		oldAbandoned == newAbandoned && reflect.DeepEqual(oldAbandon, newAbandon) &&
		oldReplacing == newReplacing && reflect.DeepEqual(oldReplacement, newReplacement)
}

func linkReadCommand(args []string, stdout, stderr io.Writer, options *runtimeOptions) (code int) {
	isStatus := args[0] == "status"
	if isStatus && slices.Contains(args, "--sample") {
		return linkTrafficCommand(args, stdout, stderr, options)
	}
	jsonOutput := len(args) > 0 && args[len(args)-1] == "--json"
	valid := (!isStatus && (len(args) == 1 || (len(args) == 2 && jsonOutput))) ||
		(isStatus && (len(args) == 2 || (len(args) == 3 && jsonOutput)))
	if !valid {
		if isStatus {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_status", "usage: stl link status <link-id> [--sample <duration>] [--json]")
		}
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_list", "usage: stl link list [--json]")
	}
	if isStatus {
		if err := domain.LinkID(args[1]).Validate(); err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_status", "invalid Link ID")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), readOperationTimeout)
	defer cancel()
	root := state.DefaultRoot
	if options != nil {
		root = options.stateRoot
	}
	if root == "" {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_read", "local state root is unavailable")
	}
	snapshot, err := state.NewFileStore(root).Load(ctx)
	if err != nil {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_read", "cannot read local desired-state snapshot")
	}
	if !isStatus {
		items := make([]linkSummary, 0, len(snapshot.Links))
		for _, item := range snapshot.Links {
			summary := summarizeRecord(item)
			items = append(items, summary)
		}
		var replacements []replacementSummary
		for _, op := range snapshot.Replacements {
			replacements = append(replacements, replacementSummary{Original: op.Original.Desired.ID, Successor: op.Successor.ID, Phase: op.Phase})
		}
		if jsonOutput {
			if err := json.NewEncoder(stdout).Encode(linkListResponse{SchemaVersion: jsonSchemaVersion, Links: items, Replacements: replacements}); err != nil {
				fmt.Fprintln(stderr, "cannot encode link list")
				return 1
			}
			return 0
		}
		fmt.Fprintln(stdout, "Configured Links (not a live connectivity check):")
		for _, item := range items {
			fmt.Fprintf(stdout, "%s  %s/%s  %s -> %s", item.ID, item.Backend, item.Encapsulation, item.LocalAddress, item.PeerAddress)
			if item.DesiredLifecycle == "paused" {
				fmt.Fprint(stdout, "  [paused; NOT auto-restored]")
			}
			if item.Disposition == "quarantined_old" {
				fmt.Fprintf(stdout, "  [quarantined_old -> %s; NOT auto-restored]", item.SupersededBy)
			}
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "%d configured link(s)\n", len(items))
		for _, op := range replacements {
			fmt.Fprintf(stdout, "Replacement %s -> %s (%s); inspect: stl link replace status %s\n", op.Original, op.Successor, op.Phase, op.Original)
		}
		return 0
	}
	id := domain.LinkID(args[1])
	record, ok := snapshot.Find(id)
	if !ok {
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_status", "Link ID is not present in local desired state")
	}
	// Native/status observers reuse the canonical maintenance and Link
	// lease; do not hold it across the QUIC Engine's non-reentrant inspector.
	// No additional native query, global Link serialization or peer probe.
	leased := false
	if jsonOutput && record.Desired.Backend != domain.BackendWireGuardQUIC {
		if root == state.DefaultRoot {
			release, err := maintenance.NewInstalledGate().Acquire(ctx)
			if err != nil {
				return readCommandError(stdout, stderr, true, stlerr.CodeState, "link_status", "local maintenance observation gate unavailable")
			}
			defer release()
		}
		release, err := state.NewLockManager(root).Acquire(ctx, []domain.ResourceClaim{app.LinkLockClaim(id)})
		if err != nil {
			return readCommandError(stdout, stderr, true, stlerr.CodeConflict, "link_status", "canonical Link observation lease unavailable")
		}
		defer release()
		fresh, err := state.NewFileStore(root).Load(ctx)
		if err != nil {
			return readCommandError(stdout, stderr, true, stlerr.CodeState, "link_status", "cannot refresh saved intent under observation lease")
		}
		current, present := fresh.Find(id)
		if !present || current.Desired.Backend != record.Desired.Backend {
			return readCommandError(stdout, stderr, true, stlerr.CodeConflict, "link_status", "selected Link changed before observation")
		}
		snapshot, record, leased = fresh, current, true
	}
	if jsonOutput {
		originalWriter := stdout
		var captured bytes.Buffer
		stdout = &captured
		defer func() {
			var response linkStatusResponse
			if json.Unmarshal(captured.Bytes(), &response) != nil || response.Link.ID != id {
				if _, err := originalWriter.Write(captured.Bytes()); err != nil {
					code = 1
				}
				return
			}
			response.SavedObservationConsistency = "unknown"
			if leased {
				response.SavedObservationConsistency = "canonical_link_lease"
				if json.NewEncoder(originalWriter).Encode(response) != nil {
					code = 1
				}
				return
			}
			// QUIC's existing inspector has its own canonical lease. Retain
			// exact selected record/recovery evidence across the outer read.
			latest, loadErr := state.NewFileStore(root).Load(ctx)
			if loadErr != nil {
				denied := stlerr.New(stlerr.CodeState, "link_status", string(id), string(record.Desired.Backend), "cannot revalidate saved Link after observation; no attachment is asserted")
				denied.ReasonCode = "saved_link_observation_unverified"
				code = readCommandPublicError(originalWriter, stderr, true, denied)
				return
			}
			after, exists := latest.Find(id)
			if !exists || !reflect.DeepEqual(after, record) ||
				!sameSelectedQUICRecovery(snapshot, latest, id) {
				denied := stlerr.New(stlerr.CodeConflict, "link_status", string(id), string(record.Desired.Backend), "saved Link changed during observation; no attachment is asserted")
				denied.ReasonCode = "saved_link_observation_changed"
				code = readCommandPublicError(originalWriter, stderr, true, denied)
				return
			}
			if record.ProviderIdentity != (state.ProviderIdentity{}) {
				response.SavedObservationConsistency = "same_saved_record_at_boundaries"
			}
			if json.NewEncoder(originalWriter).Encode(response) != nil {
				code = 1
			}
		}()
	}
	if record.WSSSupersededBy != "" {
		blocked := stlerr.New(stlerr.CodeConflict, "link_status", string(id), "wireguard-wss",
			"original WSS Link has been durably superseded; no active status is asserted")
		blocked.ReasonCode = "wss_original_superseded"
		blocked.NextStep = "Inspect stl link plan-wss-replacement " + string(id) + " --json and verify replacement " +
			string(record.WSSSupersededBy) + " on both peers. Do not treat this original as active or reuse its reserved resources."
		return readCommandPublicError(stdout, stderr, jsonOutput, blocked)
	}
	if blocked := app.QUICActivationRecoveryRequired(snapshot, id, "link_status"); blocked != nil {
		return readCommandPublicError(stdout, stderr, jsonOutput, blocked)
	}
	if blocked := app.WSSRecoveryRequired(snapshot, id, "link_status"); blocked != nil {
		return readCommandPublicError(stdout, stderr, jsonOutput, blocked)
	}
	if blocked := app.LocalHostRecoveryRequired(snapshot, id, "link_status"); blocked != nil {
		unknown := backend.LocalActivation{State: "unknown"}
		response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
			Connectivity: "not_measured", LocalActivation: &unknown}
		return writeReadFailure(stdout, stderr, jsonOutput, blocked, &response)
	}
	if record.Paused {
		if options == nil {
			options, err = assembleRuntimeOptionsForBackend(root, record.Desired.Backend)
		}
		observation := backend.LocalActivation{State: "unknown"}
		var quicQueue *uint32
		if record.Desired.Backend == domain.BackendWireGuardQUIC {
			if err == nil && options != nil {
				inspected, inspectErr := inspectQUICFromOptions(ctx, id, *options)
				if inspectErr == nil && inspected.LocalActivation != nil {
					observation = *inspected.LocalActivation
					quicQueue = inspected.ObservedTXQueue
				}
			}
		} else if err == nil && record.Desired.Backend != domain.BackendMASQUE {
			observation = observeSavedLocalActivation(ctx, record, selectReadBackend(options, record.Desired.Backend))
		}
		response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record), Connectivity: "not_measured", LocalActivation: &observation}
		if record.Desired.Backend == domain.BackendMASQUE {
			observed, inspectErr := inspectMASQUEHost(ctx, record.Desired, options)
			_, pending := snapshot.FindMASQUEOperation(id)
			if inspectErr == nil && !pending {
				observation = masquebackend.LocalActivationForClaims(record.Desired, record.OwnedResources, observed)
			}
			queue := projectMASQUEQueue(record, observed, inspectErr == nil && !pending)
			response.TXQueue = &queue
			response.MASQUEMTU = projectMASQUEMTU(record, observed, inspectErr == nil && !pending)
		} else if record.Desired.Backend == domain.BackendWireGuardQUIC {
			queue := diagnostics.ProjectTXQueue(record.Desired.TXQueue, quicQueue)
			response.TXQueue = &queue
		} else if record.Desired.Backend.UsesKernelTXQueue() {
			queue := projectKernelQueue(ctx, record, selectReadBackend(options, record.Desired.Backend), observation)
			response.TXQueue = &queue
		}
		if jsonOutput {
			if err := json.NewEncoder(stdout).Encode(response); err != nil {
				return 1
			}
		} else {
			writeLocalActivationSummary(stdout, response)
			writeMASQUEMTUSummary(stdout, response.MASQUEMTU)
			if response.TXQueue != nil {
				fmt.Fprintln(stdout, "TX Queue:", response.TXQueue.Summary())
			}
			if observation.State == "up" {
				fmt.Fprintln(stdout, "WARNING: local state differs from paused intent; inspect and explicitly pause again.")
			}
		}
		return 0
	}
	if options == nil && record.Desired.Backend == domain.BackendSpoof {
		options, err = assembleRuntimeOptionsForBackend(root, domain.BackendSpoof)
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_status", "Spoof read-only runtime unavailable")
		}
	}
	if options == nil && record.Desired.Backend == domain.BackendMASQUE {
		options, err = assembleRuntimeOptionsForBackend(root, domain.BackendMASQUE)
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_status", "MASQUE read-only runtime unavailable")
		}
	}
	if options == nil {
		options, err = productionRuntimeOptions()
		if err != nil {
			if record.Desired.Backend.SupportsLocalActivation() {
				return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, nil,
					stlerr.New(stlerr.CodeState, "link_status", "", "", "cannot initialize read-only backend inspection"))
			}
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeState, "link_status", "cannot initialize read-only backend inspection")
		}
	}
	if record.Desired.Backend == domain.BackendSpoof {
		var inspector interface {
			DiagnosticState(context.Context, domain.Link) (spoofbackend.HostObservation, error)
		}
		for _, impl := range options.backends {
			if impl != nil && impl.Kind() == domain.BackendSpoof {
				inspector, _ = impl.(interface {
					DiagnosticState(context.Context, domain.Link) (spoofbackend.HostObservation, error)
				})
				break
			}
		}
		if inspector == nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, "link_status", "managed Spoof inspector unavailable")
		}
		host, inspectErr := inspector.DiagnosticState(ctx, record.Desired)
		if inspectErr != nil {
			return readStatusInspectionError(ctx, stdout, stderr, jsonOutput, inspectErr)
		}
		// Read the generation-tagged report before the final live attachment
		// witness. Neither a reused PID nor a replacement during the report
		// read can promote old peer evidence.
		runtime := spoofhost.TrustedRuntimeStatus(root, id, host)
		selected := selectReadBackend(options, record.Desired.Backend)
		target := backend.LocalActivation{State: "unknown"}
		queue := diagnostics.ProjectTXQueue(record.Desired.TXQueue, nil)
		if observer, ok := selected.(interface {
			ObserveLocalActivationFrom(context.Context, domain.Link, []domain.ResourceClaim, spoofbackend.HostObservation) (backend.LocalActivation, error)
		}); ok {
			observe := func(c context.Context) (backend.LocalActivation, error) {
				seen, err := observer.ObserveLocalActivationFrom(c, record.Desired, record.OwnedResources, host)
				target = backend.LocalActivation{State: "unknown"}
				if err == nil {
					target = seen
				}
				return target, err
			}
			// The indexed queue read already brackets its readback with
			// the ownership witness. Reuse those observations for Status,
			// and compare both to the SAME initial helper invocation.
			if host.RuntimeReady && host.InterfaceIndex > 0 {
				expected := backend.LocalActivation{State: "up", IfIndex: host.InterfaceIndex}
				if value, err := kernelQueueIO().ObserveQueue(ctx, expected, observe); err == nil {
					queue = diagnostics.ProjectTXQueue(record.Desired.TXQueue, &value)
				}
			} else {
				_, _ = observe(ctx)
			}
		}
		// The report cannot attest connectivity for an unverified attachment.
		if target.State != "up" {
			runtime = spoofhost.TrustedRuntimeStatus(root, id, spoofbackend.HostObservation{})
		}
		connectivity := "not_confirmed"
		if runtime.State == "CONNECTED" && runtime.Authenticated && runtime.BilateralConfirmed {
			connectivity = "authenticated_bilateral"
		}
		projection := spoofLinkStatus{HelperExecutableGeneration: host.HelperExecutableGeneration, UnitOwned: host.UnitOwned,
			UnitActive: host.UnitActive, InterfaceOwned: host.InterfaceOwned,
			PrivateRoute: host.PeerRoute, RuntimeReady: host.RuntimeReady,
			Runtime: runtime}
		response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
			InterfaceVerified: target.State == "up", Connectivity: connectivity, SpoofState: &projection, LocalActivation: &target}
		response.TXQueue = &queue

		if jsonOutput {
			if json.NewEncoder(stdout).Encode(response) != nil {
				fmt.Fprintln(stderr, "cannot encode Spoof status")
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "Link %s: Spoof helper=%t, private route=%t, state=%s, authenticated bilateral=%t, private ICMP=%s, tx/rx=%d/%d private packets (application success not implied)\n",
				id, host.RuntimeReady, host.PeerRoute, runtime.State,
				connectivity == "authenticated_bilateral", runtime.PrivateL3Status, runtime.SentPrivatePackets, runtime.ReceivedPrivatePackets)
			fmt.Fprintln(stdout, "TX Queue:", queue.Summary())
		}
		return 0
	}
	if record.Desired.Backend == domain.BackendMASQUE {
		observed, inspectErr := inspectMASQUEHost(ctx, record.Desired, options)
		_, pending := snapshot.FindMASQUEOperation(id)
		queue := projectMASQUEQueue(record, observed, inspectErr == nil && !pending)
		if inspectErr != nil {
			unknown := backend.LocalActivation{State: "unknown"}
			response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record), Connectivity: "not_measured", LocalActivation: &unknown, TXQueue: &queue, MASQUEMTU: projectMASQUEMTU(record, observed, false)}
			public := statusInspectionPublicError(ctx, inspectErr)
			if stlerr.CodeOf(inspectErr) == stlerr.CodeUnsupported {
				public = stlerr.Public(inspectErr)
			}
			return writeReadFailure(stdout, stderr, jsonOutput, public, &response)
		}
		private := ""
		if observed.LocalAddress.IsValid() {
			private = observed.LocalAddress.String()
		}
		trust := "link_ca"
		if record.Desired.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem {
			trust = "system"
		}
		auth := "mtls"
		if record.Desired.MASQUE.PublicTLS {
			auth = "bearer"
		}
		projection := masqueLinkStatus{ServerTrust: trust, PeerAuthentication: auth, UnitExists: observed.UnitExists, UnitOwned: observed.UnitOwned,
			UnitActive: observed.UnitActive, InterfaceExists: observed.InterfaceExists,
			InterfaceOwned: observed.InterfaceOwned, InterfaceIndex: observed.InterfaceIndex,
			LocalAddress: private, PeerRoute: observed.PeerRoute, RuntimeReady: observed.RuntimeReady}
		activation := backend.LocalActivation{State: "unknown"}
		if !pending {
			activation = masquebackend.LocalActivationForClaims(record.Desired, record.OwnedResources, observed)
		}
		response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
			InterfaceVerified: activation.State == "up", Connectivity: "not_measured", MASQUEState: &projection, LocalActivation: &activation, TXQueue: &queue, MASQUEMTU: projectMASQUEMTU(record, observed, !pending)}
		if jsonOutput {
			if json.NewEncoder(stdout).Encode(response) != nil {
				fmt.Fprintln(stderr, "cannot encode MASQUE status")
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "Link %s: MASQUE locally ready=%t, owned unit=%t active=%t, owned TUN=%t, private route=%t (authenticated peer traffic not measured)\n",
				id, projection.RuntimeReady, projection.UnitOwned, projection.UnitActive, projection.InterfaceOwned, projection.PeerRoute)
			writeLocalActivationSummary(stdout, response)
			writeMASQUEMTUSummary(stdout, response.MASQUEMTU)
			fmt.Fprintln(stdout, "TX Queue:", queue.Summary())
			if activation.State == "absent" {
				fmt.Fprintln(stdout, "WARNING: local state differs from active intent; inspect and explicitly repair or resume.")
			}
		}
		return 0
	}
	if record.Desired.Backend == domain.BackendWireGuardQUIC {
		observed, runner, inspectErr := trustedQUICObservation(ctx, record.Desired, *options)
		if inspectErr != nil {
			return readQUICInspectionError(ctx, stdout, stderr, jsonOutput, inspectErr)
		}
		if observed.KernelWireGuardPresent {
			if attachment, inspectErr := diagnostics.ObservePrivateLinkAttachment(ctx, record.Desired, observed.Interface, runner); inspectErr != nil || attachment.IfIndex != observed.IfIndex {
				if inspectErr == nil {
					inspectErr = diagnostics.ErrSelectedPrivateLinkChanged
				}
				return readQUICInspectionError(ctx, stdout, stderr, jsonOutput, inspectErr)
			}
		}
		queue := diagnostics.ProjectTXQueue(record.Desired.TXQueue, observed.observedTXQueue)
		response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
			InterfaceVerified: observed.KernelWireGuardPresent, Connectivity: "not_measured", QUICState: &observed, LocalActivation: observed.localActivation, TXQueue: &queue}
		if jsonOutput {
			if json.NewEncoder(stdout).Encode(response) != nil {
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "Link %s: managed QUIC helper=%t guard=%t kernel=%t WG-handshake=%t, %s (connectivity not measured)\n",
				id, observed.QUICHelperActive, observed.WGIngressGuardActive, observed.KernelWireGuardPresent,
				observed.WireGuardHandshakeObserved, observed.counterSummary())
			writeLocalActivationSummary(stdout, response)
			fmt.Fprintln(stdout, "TX Queue:", queue.Summary())
		}
		return 0
	}
	// Managed WSS does not register as Native WireGuard. Its separately
	// attested helper/guard/kernel observer still belongs in the SAME
	// public status contract and the SAME terminal menu.
	if record.Desired.Backend == domain.BackendWireGuardWSS {
		observed, runner, err := trustedWSSObservation(ctx, record.Desired, *options)
		if err != nil {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selectReadBackend(options, record.Desired.Backend), statusInspectionPublicError(ctx, err))
		}
		iface, err := wgbackend.InterfaceName(id)
		if err != nil {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInspect, "link_status", "WSS interface identity unverified")
		}
		if attachment, err := diagnostics.ObservePrivateLinkAttachment(ctx, record.Desired, iface, runner); err != nil || attachment.IfIndex != observed.IfIndex {
			if err == nil {
				err = diagnostics.ErrSelectedPrivateLinkChanged
			}
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selectReadBackend(options, record.Desired.Backend), statusInspectionPublicError(ctx, err))
		}
		selected := selectReadBackend(options, record.Desired.Backend)
		activation := observeSavedLocalActivation(ctx, record, selected)
		queue := projectKernelQueue(ctx, record, selected, activation)
		response := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
			InterfaceVerified: observed.KernelWireGuardPresent, Connectivity: "not_measured", WSSState: &observed, LocalActivation: &activation, TXQueue: &queue}
		if jsonOutput {
			if err := json.NewEncoder(stdout).Encode(response); err != nil {
				fmt.Fprintln(stderr, "cannot encode WSS link status")
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "Link %s: managed WSS WireGuard interface %s verified; helper=%t guard=%t handshake=%t, %s (connectivity not measured)\n",
				id, iface, observed.WSSHelperActive, observed.WGIngressGuardActive, observed.WireGuardHandshakeObserved, (linux.InterfaceCounters{RXBytes: observed.RXBytes, TXBytes: observed.TXBytes}).ByteSummary())
			fmt.Fprintln(stdout, "TX Queue:", queue.Summary())
		}
		return 0
	}
	selected := selectReadBackend(options, record.Desired.Backend)
	if selected == nil {
		if record.Desired.Backend == domain.BackendIPsec {
			return ipsecUnregisteredError(stdout, stderr, jsonOutput, "link_status", id, options)
		}
		if record.Desired.Backend.SupportsLocalActivation() {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, nil,
				stlerr.New(stlerr.CodeUnsupported, "link_status", "", "", "live status is unavailable for this backend"))
		}
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, "link_status", "live status is unavailable for this backend")
	}
	response := linkStatusResponse{
		SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
		Connectivity: "not_measured",
	}
	var interfaceName, kindLabel string
	var rxPackets, txPackets uint64
	var packetPair bool
	counterUnit := "packets"
	switch record.Desired.Backend {
	case domain.BackendIPsec:
		inspector, ok := selected.(*ipsecbackend.OperationalBackend)
		if !ok {
			return ipsecUnregisteredError(stdout, stderr, jsonOutput, "link_status", id, options)
		}
		observed, err := inspector.DiagnosticState(ctx, record.Desired)
		if err != nil {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, statusInspectionPublicError(ctx, err))
		}
		expected, _ := ipsecbackend.NewProfile(record.Desired)
		if observed.Interface != expected.InterfaceName || observed.XFRMID != expected.InterfaceID ||
			observed.IfIndex <= 0 || !observed.ConnectionConfigured {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInspect, "link_status",
				"live IPsec interface or strongSwan identity is inconsistent")
		}
		response.IPsecState = &observed
		response.LocalActivation = &backend.LocalActivation{State: "up", IfIndex: observed.IfIndex}
		interfaceName, kindLabel = observed.Interface, "IPsec"
	case domain.BackendGRE:
		inspector, ok := selected.(interface {
			DiagnosticState(context.Context, domain.Link) (grebackend.DiagnosticState, error)
		})
		if !ok {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected,
				stlerr.New(stlerr.CodeUnsupported, "link_status", "", "", "backend has no live diagnostic adapter"))
		}
		observed, err := inspector.DiagnosticState(ctx, record.Desired)
		if err != nil {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, statusInspectionPublicError(ctx, err))
		}
		expectedName, nameErr := grebackend.InterfaceName(id)
		if nameErr != nil || observed.Interface != expectedName || observed.IfIndex <= 0 ||
			observed.Encapsulation != record.Desired.Encapsulation {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected,
				stlerr.New(stlerr.CodeInspect, "link_status", "", "", "backend returned inconsistent Link identity"))
		}
		response.GREState = &observed
		response.LocalActivation = &backend.LocalActivation{State: "up", IfIndex: observed.IfIndex}
		interfaceName, kindLabel = observed.Interface, "GRE"
		rxPackets, txPackets, packetPair = observed.PacketPair()
		if !packetPair {
			counterUnit = ""
		}
	case domain.BackendIPIP:
		inspector, ok := selected.(interface {
			DiagnosticState(context.Context, domain.Link) (ipipbackend.DiagnosticState, error)
		})
		if !ok {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected,
				stlerr.New(stlerr.CodeUnsupported, "link_status", "", "", "backend has no live diagnostic adapter"))
		}
		observed, err := inspector.DiagnosticState(ctx, record.Desired)
		if err != nil {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, statusInspectionPublicError(ctx, err))
		}
		expectedName, nameErr := ipipbackend.InterfaceName(id)
		if nameErr != nil || observed.Interface != expectedName || observed.IfIndex <= 0 ||
			observed.Encapsulation != record.Desired.Encapsulation {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected,
				stlerr.New(stlerr.CodeInspect, "link_status", "", "", "backend returned inconsistent Link identity"))
		}
		response.IPIPState = &observed
		response.LocalActivation = &backend.LocalActivation{State: "up", IfIndex: observed.IfIndex}
		interfaceName, kindLabel = observed.Interface, "IPIP"
		rxPackets, txPackets, packetPair = observed.PacketPair()
		if !packetPair {
			counterUnit = ""
		}
	case domain.BackendL2TPv3:
		inspector, ok := selected.(interface {
			DiagnosticState(context.Context, domain.Link) (l2tpbackend.DiagnosticState, error)
		})
		if !ok {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected,
				stlerr.New(stlerr.CodeUnsupported, "link_status", "", "", "backend has no live diagnostic adapter"))
		}
		observed, err := inspector.DiagnosticState(ctx, record.Desired)
		if err != nil {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, statusInspectionPublicError(ctx, err))
		}
		expectedName, nameErr := l2tpbackend.InterfaceName(id)
		if nameErr != nil || observed.Interface != expectedName || observed.IfIndex <= 0 ||
			observed.Encapsulation != record.Desired.Encapsulation {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected,
				stlerr.New(stlerr.CodeInspect, "link_status", "", "", "backend returned inconsistent Link identity"))
		}
		response.L2TPv3State = &observed
		response.LocalActivation = &backend.LocalActivation{State: "up", IfIndex: observed.IfIndex}
		interfaceName, kindLabel = observed.Interface, "L2TPv3"
		rxPackets, txPackets, packetPair = observed.PacketPair()
		if !packetPair {
			counterUnit = ""
		}
	case domain.BackendWireGuard:
		inspector, ok := selected.(interface {
			DiagnosticState(context.Context, domain.Link) (wgbackend.DiagnosticState, error)
		})
		if !ok {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, stlerr.New(stlerr.CodeUnsupported, "link_status", "", "", "WireGuard has no live diagnostic adapter"))
		}
		measured, readErr := inspector.DiagnosticState(ctx, record.Desired)
		if readErr != nil {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, statusInspectionPublicError(ctx, readErr))
		}
		expectedName, nameErr := wgbackend.InterfaceName(id)
		if nameErr != nil || measured.Interface != expectedName || measured.IfIndex <= 0 ||
			measured.LocalPublicKey != record.Desired.WireGuard.LocalPublicKey ||
			measured.PeerPublicKey != record.Desired.WireGuard.PeerPublicKey ||
			measured.ListenPort != record.Desired.WireGuard.ListenPort {
			return writeNativeStatusFailure(ctx, stdout, stderr, jsonOutput, record, selected, stlerr.New(stlerr.CodeInspect, "link_status", "", "", "WireGuard returned inconsistent Link identity"))
		}
		response.WireGuardState = &measured
		response.LocalActivation = &backend.LocalActivation{State: "up", IfIndex: measured.IfIndex}
		interfaceName, kindLabel = measured.Interface, "WireGuard"
		rxPackets, txPackets, packetPair = (linux.InterfaceCounters{RXBytes: measured.RXBytes, TXBytes: measured.TXBytes}).BytePair()
		counterUnit = "bytes"
		if !packetPair {
			counterUnit = ""
		}
	default:
		return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeUnsupported, "link_status", "live status is unavailable for this backend")
	}
	response.InterfaceVerified = true
	if record.Desired.Backend.UsesKernelTXQueue() && response.LocalActivation != nil {
		queue := projectKernelQueue(ctx, record, selected, *response.LocalActivation)
		response.TXQueue = &queue
	}
	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(response); err != nil {
			fmt.Fprintln(stderr, "cannot encode link status")
			return 1
		}
		return 0
	}
	if response.TXQueue != nil {
		defer fmt.Fprintln(stdout, "TX Queue:", response.TXQueue.Summary())
	}
	if response.IPsecState != nil {
		fmt.Fprintf(stdout, "Link %s: IPsec/%s XFRM interface %s verified; SA observed=%t, packet reachability not measured\n",
			id, record.Desired.Encapsulation, interfaceName, response.IPsecState.SecurityAssociationPresent)
		return 0
	}
	if counterUnit == "" {
		fmt.Fprintf(stdout, "Link %s: %s/%s interface verified on %s; connectivity not measured (counters not measured)\n", id, kindLabel, record.Desired.Encapsulation, interfaceName)
		return 0
	}
	fmt.Fprintf(stdout, "Link %s: %s/%s interface verified on %s; connectivity not measured (RX %d %s, TX %d %s)\n",
		id, kindLabel, record.Desired.Encapsulation, interfaceName, rxPackets, counterUnit, txPackets, counterUnit)
	return 0
}

func readStatusInspectionError(ctx context.Context, stdout, stderr io.Writer, jsonOutput bool, observed error) int {
	return readCommandPublicError(stdout, stderr, jsonOutput, statusInspectionPublicError(ctx, observed))
}

func statusInspectionPublicError(ctx context.Context, observed error) *stlerr.Error {
	if stlerr.Public(observed).ReasonCode == "kernel_module_not_loaded" && ctx.Err() == nil {
		public := stlerr.New(stlerr.CodeInspect, "link_status", "", "",
			"required kernel module is available on disk but not loaded; Link state was not verified")
		public.ReasonCode = "kernel_module_not_loaded"
		public.NextStep = "Check installed kernel module and host policy; load only with authorization, then retry status."
		return public
	}
	if ctx.Err() != nil || errors.Is(observed, context.Canceled) || errors.Is(observed, context.DeadlineExceeded) {
		return stlerr.WithGuidance(stlerr.New(stlerr.CodeInspect, "link_status", "", "", "live diagnostic inspection was interrupted"))
	}
	if check, ok := diagnostics.IPsecStaleExecutableCheck(observed); ok {
		public := stlerr.New(stlerr.CodeInspect, "link_status", "", string(domain.BackendIPsec), check.Summary)
		public.ReasonCode, public.NextStep = check.ReasonCode, check.NextStep
		return public
	}
	if known := linux.FOUReceiveObservationError(observed); known != nil {
		public := stlerr.New(stlerr.CodeInspect, "link_status", known.ObjectID, known.Backend, known.Detail)
		public.ReasonCode, public.NextStep = known.ReasonCode, known.NextStep
		return public
	}
	if isIPIPInventoryUnverified(observed) {
		return ipipInventoryReadPublicError("link_status", "")
	}
	if errors.Is(observed, systemdunit.ErrDefinitionReloadUnverified) {
		public := stlerr.New(stlerr.CodeInspect, "link_status", "", "", systemdunit.ErrDefinitionReloadUnverified.Error())
		public.NextStep = systemdunit.DefinitionReloadGuidance
		return public
	}
	return stlerr.New(stlerr.CodeInspect, "link_status", "", "", "live diagnostic state could not be verified")
}

func selectReadBackend(options *runtimeOptions, kind domain.Backend) backend.Backend {
	if options != nil {
		for _, item := range options.backends {
			if item != nil && item.Kind() == kind {
				return item
			}
		}
	}
	return nil
}

// Use the same committed-ownership witness for paused status and active-intent
// drift. Do not infer absence from failed inspection, or trust a bare name.
func observeSavedLocalActivation(ctx context.Context, record state.LinkRecord, selected backend.Backend) backend.LocalActivation {
	unknown := backend.LocalActivation{State: "unknown"}
	if ctx.Err() != nil || selected == nil || selected.Kind() != record.Desired.Backend {
		return unknown
	}
	observer, ok := selected.(backend.LocalActivationObserver)
	if !ok {
		return unknown
	}
	if record.Desired.Backend == domain.BackendWireGuardWSS {
		var err error
		ctx, err = backend.WithWSSOrigin(ctx, record.WSSOrigin)
		if err != nil {
			return unknown
		}
		if boot, readErr := hostidentity.CurrentKernelBootID(); readErr == nil &&
			record.WSSKernelBootSource == hostidentity.VerifiedHostBootSourceV1 && boot != record.WSSKernelBootID {
			ctx, err = backend.WithWSSColdBootExtinct(ctx, record.Desired.ID)
			if err != nil {
				return unknown
			}
		}
	}
	seen, err := observer.ObserveLocalActivation(ctx, record.Desired, record.OwnedResources)
	if err != nil || ctx.Err() != nil {
		return unknown
	}
	if (seen.State == "up" || seen.State == "down") && seen.IfIndex > 0 ||
		seen.State == "absent" && seen.IfIndex == 0 {
		return seen
	}
	return unknown
}

func writeLocalActivationSummary(out io.Writer, status linkStatusResponse) {
	fmt.Fprintf(out, "Link %s: desired %s; local interface state: %s. Peer traffic not tested.\n",
		status.Link.ID, status.Link.DesiredLifecycle, status.LocalActivation.State)
}

func writeNativeStatusFailure(ctx context.Context, stdout, stderr io.Writer, jsonOutput bool,
	record state.LinkRecord, selected backend.Backend, public *stlerr.Error) int {
	observed := observeSavedLocalActivation(ctx, record, selected)
	// Preserve specific inventory/module/interruption reasons. A positive
	// local witness can clarify generic verification failure without
	// promoting this incomplete diagnostic to operational health.
	if public.Code == stlerr.CodeInspect && public.ReasonCode == "" &&
		ctx.Err() == nil && (observed.State == "down" || observed.State == "absent") {
		public.ReasonCode = "local_activation_drift"
		public.NextStep = "Saved intent is active but the owned interface is down or absent. Inspect local prerequisites, then use Repair or explicit Resume to reconcile this Link. No peer traffic was tested."
	}
	status := linkStatusResponse{SchemaVersion: jsonSchemaVersion, Link: summarizeRecord(record),
		Connectivity: "not_measured", LocalActivation: &observed}
	if record.Desired.Backend.UsesKernelTXQueue() {
		// Primary diagnostic verification failed: report saved policy,
		// but do not promote a partial observation to effective readback.
		queue := diagnostics.ProjectTXQueue(record.Desired.TXQueue, nil)
		status.TXQueue = &queue
	}
	return writeReadFailure(stdout, stderr, jsonOutput, public, &status)
}
