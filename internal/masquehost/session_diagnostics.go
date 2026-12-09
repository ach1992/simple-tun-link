package masquehost

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strconv"
	"strings"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

func sessionInvocationID(s string) bool {
	if len(s) != 32 || strings.Trim(s, "0") == "" {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func parseSessionJournal(raw []byte, link domain.Link, unit, invocation, boot string, pid int) ([]masquebackend.ObservedSessionEvent, error) {
	if len(raw) > 64<<10 || (len(raw) != 0 && raw[len(raw)-1] != '\n') {
		return nil, errors.New("MASQUE journal report incomplete or oversized")
	}
	boot = strings.ReplaceAll(boot, "-", "")
	var events []masquebackend.ObservedSessionEvent
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	for n := 0; scanner.Scan(); n++ {
		if n >= 64 {
			return nil, errors.New("MASQUE journal record bound exceeded")
		}
		var row struct {
			Unit       string          `json:"_SYSTEMD_UNIT"`
			Invocation string          `json:"_SYSTEMD_INVOCATION_ID"`
			Boot       string          `json:"_BOOT_ID"`
			Transport  string          `json:"_TRANSPORT"`
			PID        string          `json:"_PID"`
			Timestamp  string          `json:"__REALTIME_TIMESTAMP"`
			Message    json.RawMessage `json:"MESSAGE"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil ||
			row.Unit != unit || row.Invocation != invocation || row.Boot != boot || row.Transport != "stdout" ||
			(pid > 0 && row.PID != strconv.Itoa(pid)) {
			return nil, errors.New("MASQUE journal attribution unverified")
		}
		ts, err := strconv.ParseUint(row.Timestamp, 10, 64)
		if err != nil || ts == 0 {
			return nil, errors.New("MASQUE journal timestamp unverified")
		}
		var message string
		if json.Unmarshal(row.Message, &message) != nil {
			continue
		}
		var e masque.SessionEvent
		// Discard unstructured legacy logs and all foreign messages. Do not
		// include their potentially sensitive text in this public diagnostic.
		dec := json.NewDecoder(strings.NewReader(message))
		dec.DisallowUnknownFields()
		if dec.Decode(&e) != nil || !e.Valid() ||
			e.LinkID != link.ID || e.Role != link.MASQUE.Role || e.Transport != link.MASQUE.TransportName() {
			continue
		}
		var trailing any
		if dec.Decode(&trailing) != io.EOF {
			continue
		}
		events = append(events, masquebackend.ObservedSessionEvent{TimestampUSec: ts, SessionEvent: e})
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("MASQUE journal report incomplete")
	}
	return events, nil
}

// Numeric properties are observations, not default values. A loaded unit
// can still have a missing or invalid property on a particular systemd host.
func observeSessionCounters(out *masquebackend.SessionDiagnostics, props map[string]string) {
	out.RestartCount, out.ExitStatus = nil, nil
	if !out.UnitLoaded {
		return
	}
	observed := func(key string) *uint64 {
		value, err := strconv.ParseUint(props[key], 10, 64)
		if err != nil {
			return nil
		}
		return &value
	}
	out.RestartCount = observed("NRestarts")
	out.ExitStatus = observed("ExecMainStatus")
}

func (h *Host) DiagnoseSession(ctx context.Context, link domain.Link) (masquebackend.SessionDiagnostics, error) {
	out := masquebackend.SessionDiagnostics{
		SchemaVersion: 1, LinkID: link.ID, Role: link.MASQUE.Role, Transport: link.MASQUE.TransportName(),
		Unit: unitName(link.ID), LocalRuntimeState: "not_observed", JournalState: "not_observed", TrafficObservation: "not_tested_by_session_diagnostics",
	}
	if h == nil || ctx == nil || link.Validate() != nil || link.Backend != domain.BackendMASQUE {
		return out, errors.New("invalid MASQUE session diagnostic identity")
	}
	// Reuse lifecycle ownership checks. Neither a name match alone nor
	// historical log text authorizes management or proves remote traffic.
	props, err := h.unitProperties(ctx, link)
	if err != nil {
		return out, err
	}
	exists, owned, active, err := h.verifyUnitProperties(link, props)
	if errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
		return out, err
	}
	if err != nil || (exists && !owned) {
		return out, errors.New("original MASQUE unit identity unverified")
	}
	out.UnitLoaded, out.UnitActive = exists, active
	observeSessionCounters(&out, props)
	switch props["ActiveState"] {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance":
		out.UnitState = props["ActiveState"]
	default:
		out.UnitState = "unknown"
	}
	if !exists {
		out.JournalState = "no_current_invocation"
		return out, nil
	}
	if _, _, err := h.inspectMaterial(link); err != nil {
		return out, errors.New("original MASQUE protected material unverified")
	}
	if active {
		observed, err := h.Inspect(ctx, link)
		if errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
			return out, err
		}
		if err != nil || !observed.UnitOwned || !observed.UnitActive || observed.InvocationID != props["InvocationID"] {
			return out, errors.New("MASQUE original active invocation changed during session observation")
		}
		out.LocalRuntimeReady = observed.RuntimeReady
		switch {
		case out.LocalRuntimeReady:
			out.LocalRuntimeState = "verified_ready"
		default:
			out.LocalRuntimeState = "not_ready"
		}
		out.PID, _ = strconv.Atoi(props["MainPID"])
	}
	switch props["Result"] {
	case "success", "resources", "timeout", "exit-code", "signal", "core-dump", "watchdog", "start-limit-hit", "protocol", "oom-kill":
		out.UnitResult = props["Result"]
	default:
		out.UnitResult = "unknown"
	}
	if !sessionInvocationID(props["InvocationID"]) {
		out.JournalState = "no_current_invocation"
		return out, nil
	}
	out.InvocationID = props["InvocationID"]
	boot, err := hostidentity.CurrentKernelBootID()
	if err != nil {
		out.JournalState, out.JournalReason = "unavailable", "boot_identity_unverified"
		return out, nil
	}
	raw, err := h.run(ctx, "journalctl", "--system", "--no-pager", "--quiet", "--output=json", "--lines=64",
		"--output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_BOOT_ID,_TRANSPORT,_PID,__REALTIME_TIMESTAMP",
		"--boot="+strings.ReplaceAll(boot, "-", ""), "_SYSTEMD_UNIT="+out.Unit,
		"_SYSTEMD_INVOCATION_ID="+out.InvocationID, "_TRANSPORT=stdout")
	if err != nil {
		out.JournalState, out.JournalReason = "unavailable", "journal_read_failed"
		return out, nil
	}
	defer clear(raw)
	events, err := parseSessionJournal(raw, link, out.Unit, out.InvocationID, boot, out.PID)
	if err != nil {
		out.JournalState, out.JournalReason = "unavailable", "journal_attribution_unverified"
		return out, nil
	}
	after, err := h.unitProperties(ctx, link)
	if err != nil || !maps.Equal(props, after) {
		return out, errors.New("MASQUE service changed during observation")
	}
	_, owned, _, err = h.verifyUnitProperties(link, after)
	if err != nil || !owned {
		return out, errors.New("MASQUE service identity changed during observation")
	}
	if _, _, err := h.inspectMaterial(link); err != nil {
		return out, errors.New("MASQUE material changed during observation")
	}
	if newBoot, err := hostidentity.CurrentKernelBootID(); err != nil || newBoot != boot {
		return out, errors.New("MASQUE boot identity changed during observation")
	}
	out.JournalState, out.Events = "observed", events
	if len(events) == 0 {
		out.JournalState = "no_recognized_events"
	}
	return out, nil
}
