package main

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type providerMode struct {
	SetupReviewVersion            int                  `json:"setup_review_version,omitempty"`
	SenderVerificationVersion     int                  `json:"sender_verification_version,omitempty"`
	Backend                       domain.Backend       `json:"backend"`
	Encapsulation                 domain.Encapsulation `json:"encapsulation"`
	Implementation                string               `json:"implementation"`
	UnderlayFamilies              []string             `json:"underlay_families"`
	LinkAddressFamilies           []string             `json:"link_address_families"`
	RoleSemantics                 string               `json:"role_semantics"`
	EnsureSchemas                 []int                `json:"ensure_schema_versions"`
	CreateCommand                 string               `json:"create_command"`
	CreateSchemas                 []int                `json:"create_schema_versions"`
	PairingFormat                 string               `json:"pairing_format"`
	PairingSchemas                []int                `json:"pairing_schema_versions"`
	RoutedPeerPrefixes            bool                 `json:"routed_peer_prefixes"`
	LocalActivation               bool                 `json:"local_activation"`
	LocalMTUEdit                  bool                 `json:"local_mtu_edit"`
	LocalTXQueueEdit              bool                 `json:"local_tx_queue_edit"`
	LocalPrerequisites            string               `json:"local_prerequisites"`
	PrerequisiteScope             string               `json:"prerequisite_scope,omitempty"`
	PrerequisiteReason            string               `json:"prerequisite_reason,omitempty"`
	PrerequisitePlanCommand       string               `json:"prerequisite_plan_command"`
	RuntimePreparationPlanCommand string               `json:"runtime_preparation_plan_command,omitempty"`
	RuntimePreparation            *runtimePreparation  `json:"runtime_preparation,omitempty"`
}

func providerModes() []providerMode {
	var modes []providerMode
	add := func(b domain.Backend, e domain.Encapsulation, cap func(*providerMode)) {
		m := providerMode{Backend: b, Encapsulation: e, Implementation: "supported",
			UnderlayFamilies: []string{"ipv4"}, LinkAddressFamilies: []string{"ipv4"},
			RoleSemantics: "symmetric", EnsureSchemas: []int{}, CreateSchemas: []int{},
			PairingSchemas: []int{}, LocalPrerequisites: "not_checked",
			LocalActivation: b.SupportsLocalActivation(), LocalMTUEdit: b.SupportsLocalMTUEdit(),
			LocalTXQueueEdit: b.SupportsLocalTXQueueEdit()}
		cap(&m)
		switch m.Backend {
		case domain.BackendIPsec, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC, domain.BackendMASQUE:
			m.SenderVerificationVersion = 1
		}
		m.PrerequisitePlanCommand = "stl link prerequisites --backend " + string(b) + " --encapsulation " + string(e) + " --json"
		if runtimePreparationKind(b) != "" {
			m.RuntimePreparationPlanCommand = "stl link prerequisites --backend " + string(b) + " --encapsulation " + string(e) + " --runtime --json"
		}
		modes = append(modes, m)
	}
	plain := func(m *providerMode) {
		m.EnsureSchemas = []int{1, 2}
		m.CreateCommand = "ensure"
		m.CreateSchemas = m.EnsureSchemas
		m.PairingFormat = "quick_link"
		m.PairingSchemas = []int{1, 2}
		if m.Backend == domain.BackendGRE && m.Encapsulation != domain.EncapNative {
			m.PairingSchemas = []int{2}
		}
		if m.Backend == domain.BackendIPIP && m.Encapsulation != domain.EncapNative {
			m.EnsureSchemas = append(m.EnsureSchemas, 7)
			m.CreateSchemas = m.EnsureSchemas
			m.PairingSchemas = append(m.PairingSchemas, 4)
		}
	}
	for _, b := range []domain.Backend{domain.BackendGRE, domain.BackendIPIP} {
		for _, e := range []domain.Encapsulation{domain.EncapNative, domain.EncapFOU, domain.EncapGUE} {
			add(b, e, plain)
		}
	}
	add(domain.BackendL2TPv3, domain.EncapNative, plain)
	add(domain.BackendWireGuard, domain.EncapUDP, func(m *providerMode) {
		m.CreateCommand = "create-wireguard"
		m.CreateSchemas = []int{1, 2, 3}
		m.PairingFormat = "quick_link"
		m.PairingSchemas = []int{pairing.WireGuardSchemaVersion, pairing.RoutedWireGuardSchemaVersion}
		m.RoutedPeerPrefixes = true
	})
	for _, e := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		add(domain.BackendIPsec, e, func(m *providerMode) {
			m.CreateCommand = "create-ipsec"
			m.CreateSchemas = []int{1, 2}
			m.PairingFormat = "quick_link"
			m.PairingSchemas = []int{2}
			m.RoleSemantics = "symmetric_configuration_explicit_connect"
		})
	}
	add(domain.BackendWireGuardWSS, domain.EncapUDP, func(m *providerMode) {
		m.CreateCommand = "create-wss"
		m.CreateSchemas = []int{1}
		m.EnsureSchemas = []int{3}
		m.PairingFormat = "protected_wss_json"
		m.PairingSchemas = []int{1}
		m.RoleSemantics = "dial_listen"
	})
	add(domain.BackendWireGuardQUIC, domain.EncapUDP, func(m *providerMode) {
		m.CreateCommand = "create-quic"
		m.CreateSchemas = []int{1, 2}
		m.EnsureSchemas = []int{4, 5}
		m.PairingFormat = "protected_quic_json"
		m.PairingSchemas = []int{1, 2}
		m.RoleSemantics = "dial_listen"
	})
	add(domain.BackendMASQUE, domain.EncapTLS, func(m *providerMode) {
		m.CreateCommand = "create-masque"
		m.CreateSchemas = []int{1}
		m.EnsureSchemas = []int{6}
		m.PairingFormat = "protected_masque_json"
		m.PairingSchemas = []int{1}
		m.RoleSemantics = "dial_listen"
		m.UnderlayFamilies = []string{"ipv4", "ipv6"}
	})
	for _, e := range []domain.Encapsulation{domain.EncapUDP, domain.EncapNative} {
		add(domain.BackendSpoof, e, func(m *providerMode) {
			m.SetupReviewVersion = 1
			m.CreateCommand = "create-spoof"
			m.PairingFormat = "protected_spoof_setup"
			m.PairingSchemas = []int{pairing.SpoofSetupVersion}
			m.RoleSemantics = "creator_recipient_setup_only"
		})
	}
	return modes
}

func linkCapabilitiesCommand(args []string, out, errOut io.Writer, options *runtimeOptions) int {
	asJSON := slices.Contains(args, "--json")
	local := len(args) == 2 && args[0] == "--local" && args[1] == "--json"
	if !local && !(len(args) == 1 && args[0] == "--json") {
		return readCommandError(out, errOut, asJSON, stlerr.CodeInvalid, "link_capabilities", "usage: stl link capabilities [--local] --json")
	}
	modes := providerModes()
	if local {
		report := menuCapabilitySnapshot(options)
		runtimeObservations := make(map[domain.Backend]runtimePreparation)
		for i := range modes {
			m := &modes[i]
			m.LocalPrerequisites = "unknown"
			if m.RuntimePreparationPlanCommand != "" {
				observation, ok := runtimeObservations[m.Backend]
				if !ok {
					ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
					source := ""
					if runtimePreparationKind(m.Backend) == "companion" {
						source = "online"
					}
					observation = observeRuntimePreparation(ctx, tunnelOption{backend: m.Backend, mode: m.Encapsulation}, selectedPackagePreview{}, source)
					cancel()
					runtimeObservations[m.Backend] = observation
				}
				m.RuntimePreparation = &observation
			}
			capability := plainBackendCapability(m.Backend, m.Encapsulation)
			switch m.Backend {
			case domain.BackendWireGuard:
				capability = linux.CapabilityWireGuard
			case domain.BackendIPsec:
				capability = linux.CapabilityIPsecXFRM
			case domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC, domain.BackendMASQUE, domain.BackendSpoof:
				m.PrerequisiteReason = "selected_runtime_prerequisites_not_observed"
				continue
			}
			m.PrerequisiteScope = "advisory_native_probe_only"
			if status, ok := report[capability]; ok {
				if status.Available {
					m.LocalPrerequisites = "observed_available"
				} else {
					m.PrerequisiteReason = status.ReasonCode
				}
			}
		}
	}
	response := struct {
		SchemaVersion               int            `json:"schema_version"`
		IntentSchemaVersion         int            `json:"intent_schema_version"`
		ResponseSchemaVersion       int            `json:"response_schema_version"`
		ConditionalOperations       []string       `json:"conditional_operations"`
		ExpectedAbsentOperations    []string       `json:"expected_absent_operations"`
		ReplacementExpectedPhase    bool           `json:"replacement_expected_phase"`
		ExpectedDependentOperations []string       `json:"expected_dependent_operations"`
		ThroughputDiscoveryCommand  string         `json:"throughput_discovery_command"`
		Modes                       []providerMode `json:"modes"`
	}{1, 1, jsonSchemaVersion, []string{"ensure", "repair", "remove", "pause", "resume", "restart", "set-mtu", "set-tx-queue"}, []string{"ensure", "create-wireguard"}, true, []string{"pause", "restart", "set-mtu", "set-tx-queue"}, "stl link throughput-capabilities --json", modes}
	if json.NewEncoder(out).Encode(response) != nil {
		return 1
	}
	return 0
}
