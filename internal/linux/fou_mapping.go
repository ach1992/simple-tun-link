package linux

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// FOUMapping is the exact observed Linux UDP receive mapping, shared by
// GRE/IPIP planning, effects, rollback, verification and diagnostics.
type FOUMapping struct {
	Port          uint16
	Encapsulation domain.Encapsulation
	IPProto       uint8
	Local         netip.Addr
	Peer          netip.Addr
	PeerPort      uint16
	Device        string
}

func ParseFOUMappings(raw []byte) ([]FOUMapping, error) {
	var rows []map[string]json.RawMessage
	if !strings.HasPrefix(strings.TrimSpace(string(raw)), "[") || json.Unmarshal(raw, &rows) != nil {
		return nil, fmt.Errorf("invalid FOU/GUE receive mapping inventory")
	}
	out := make([]FOUMapping, 0, len(rows))
	for _, row := range rows {
		var m FOUMapping
		if err := json.Unmarshal(row["port"], &m.Port); err != nil || m.Port == 0 {
			return nil, fmt.Errorf("invalid FOU/GUE receive port")
		}
		if _, isGUE := row["gue"]; isGUE {
			m.Encapsulation = domain.EncapGUE
		} else {
			m.Encapsulation = domain.EncapFOU
			if err := json.Unmarshal(row["ipproto"], &m.IPProto); err != nil || m.IPProto == 0 {
				return nil, fmt.Errorf("invalid FOU receive protocol")
			}
		}
		if value, ok := row["local"]; ok {
			var text string
			if err := json.Unmarshal(value, &text); err != nil {
				return nil, fmt.Errorf("invalid FOU/GUE local address")
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(text))
			if err != nil {
				return nil, fmt.Errorf("invalid FOU/GUE local address")
			}
			m.Local = addr
		}
		if value, ok := row["peer"]; ok {
			var text string
			if err := json.Unmarshal(value, &text); err != nil {
				return nil, fmt.Errorf("invalid FOU/GUE peer address")
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(text))
			if err != nil {
				return nil, fmt.Errorf("invalid FOU/GUE peer address")
			}
			m.Peer = addr
		}
		if value, ok := row["peer_port"]; ok {
			if err := json.Unmarshal(value, &m.PeerPort); err != nil {
				return nil, fmt.Errorf("invalid FOU/GUE peer port")
			}
		}
		if value, ok := row["dev"]; ok {
			if err := json.Unmarshal(value, &m.Device); err != nil || strings.TrimSpace(m.Device) == "" {
				return nil, fmt.Errorf("invalid FOU/GUE device")
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func (m FOUMapping) Equal(other FOUMapping) bool {
	return m.Port == other.Port && m.Encapsulation == other.Encapsulation && m.IPProto == other.IPProto &&
		m.Local == other.Local && m.Peer == other.Peer && m.PeerPort == other.PeerPort && m.Device == other.Device
}

func FOUMappingAtPort(mappings []FOUMapping, desired FOUMapping) (exact bool, collision bool) {
	for _, existing := range mappings {
		if existing.Port != desired.Port {
			continue
		}
		if existing.Equal(desired) {
			exact = true
		} else {
			collision = true
		}
	}
	return exact, collision
}

// After an owned MASQUE underlay TUN is recreated, iproute2 exposes the
// orphan receiver bound to its *vanished* ifindex as "dev ifNN" instead of the
// new interface name. Only the exact committed receive tuple may be rebound.
func StaleFOUMappingAtPort(mappings []FOUMapping, desired FOUMapping) (FOUMapping, bool, error) {
	var stale FOUMapping
	count := 0
	for _, found := range mappings {
		if found.Port != desired.Port {
			continue
		}
		count++
		if count != 1 || found.Encapsulation != desired.Encapsulation ||
			found.IPProto != desired.IPProto || found.Local != desired.Local ||
			found.Peer != desired.Peer || found.PeerPort != desired.PeerPort {
			return FOUMapping{}, false, nil
		}
		vacant, err := VacantFOUDevice(found.Device)
		if err != nil {
			return FOUMapping{}, false, err
		}
		if !vacant {
			return FOUMapping{}, false, nil
		}
		stale = found
	}
	return stale, count == 1, nil
}

// ErrFOUInventoryUnverified distinguishes an unavailable inventory from
// an observed empty inventory. It does not imply resource vacancy.
var ErrFOUInventoryUnverified = errors.New("FOU/GUE receive inventory unverified")

// DesiredFOUMapping derives the one expected local receiver from the same
// assigned underlay and carrier-specific port/protocol used by the lifecycle.
func DesiredFOUMapping(link domain.Link, route Route, port uint16, protocol uint8) (FOUMapping, bool) {
	if link.Encapsulation != domain.EncapFOU && link.Encapsulation != domain.EncapGUE {
		return FOUMapping{}, false
	}
	if port == 0 {
		return FOUMapping{}, false
	}
	m := FOUMapping{Port: port, Encapsulation: link.Encapsulation, Local: link.Underlay.Local,
		Peer: link.Underlay.Peer, PeerPort: port, Device: route.Device}
	if link.Encapsulation == domain.EncapFOU {
		m.IPProto = protocol
	}
	return m, true
}

func fouReceiveError(link domain.Link, code stlerr.Code, reason, detail string, cause error) *stlerr.Error {
	e := stlerr.Wrap(code, "receive_mapping", string(link.ID), string(link.Backend), detail, cause)
	e.ReasonCode = reason
	e.NextStep = "Inspect this Link's assigned local IPv4 and ip -json fou show; use explicit Repair to reconcile owned resources if needed. No peer traffic was measured."
	return e
}

// RequireFOUReceiveMapping is the common exact receive-tuple witness. A
// matching device or UDP port alone, or an inventory with a conflicting
// selected port, is not proof of the committed receiver.
func RequireFOUReceiveMapping(link domain.Link, mappings []FOUMapping, expected FOUMapping, code stlerr.Code) error {
	exact, collision := FOUMappingAtPort(mappings, expected)
	if collision {
		return fouReceiveError(link, code, "fou_receive_mapping_conflict", "FOU/GUE receive mapping conflicts with the requested local receiver", nil)
	}
	if !exact {
		return fouReceiveError(link, code, "fou_receive_mapping_missing", "FOU/GUE receive mapping is missing", nil)
	}
	return nil
}

// VerifyObservedFOUReceiveMapping is passive. The canonical underlay resolver
// independently proves the assigned local IPv4/device and permits offline
// restoration; it does not require a reachable peer or send packets.
func VerifyObservedFOUReceiveMapping(ctx context.Context, link domain.Link, routes interface {
	Resolve(context.Context, netip.Addr) (Route, error)
}, runner Runner, mappings []FOUMapping, port uint16, protocol uint8) error {
	if link.Encapsulation != domain.EncapFOU && link.Encapsulation != domain.EncapGUE {
		return nil
	}
	route, err := ResolveConfiguredUnderlay(ctx, routes, runner, link.Underlay.Local, link.Underlay.Peer)
	if err != nil {
		return fouReceiveError(link, stlerr.CodeInspect, "fou_receive_mapping_unverified", "FOU/GUE receive mapping underlay is unverified", err)
	}
	expected, managed := DesiredFOUMapping(link, route, port, protocol)
	if !managed {
		return fouReceiveError(link, stlerr.CodeInspect, "fou_receive_mapping_unverified", "FOU/GUE receive mapping intent is unverified", nil)
	}
	return RequireFOUReceiveMapping(link, mappings, expected, stlerr.CodeInspect)
}

// FOUInventoryDiagnosticError preserves module/interruption causes and
// classifies only the unavailable receiver inventory for public observation.
func FOUInventoryDiagnosticError(link domain.Link, err error) error {
	if errors.Is(err, ErrFOUInventoryUnverified) {
		return fouReceiveError(link, stlerr.CodeInspect, "fou_receive_mapping_unverified", "FOU/GUE receive mapping inventory is unverified", err)
	}
	return err
}

// FOUReceiveObservationError is the narrow, secret-safe reason projection
// shared by Status, Diagnose and all-Link health. Do not expose raw inventory.
func FOUReceiveObservationError(err error) *stlerr.Error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	e := stlerr.Public(err)
	if e.Code != stlerr.CodeInspect || (e.Backend != string(domain.BackendGRE) && e.Backend != string(domain.BackendIPIP)) {
		return nil
	}
	switch e.ReasonCode {
	case "fou_receive_mapping_missing", "fou_receive_mapping_conflict", "fou_receive_mapping_unverified":
		return e
	default:
		return nil
	}
}
