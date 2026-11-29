package masque

import (
	"context"
	"errors"

	carrier "github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

type ObservedSessionEvent struct {
	TimestampUSec uint64 `json:"timestamp_usec"`
	carrier.SessionEvent
}

// SessionDiagnostics describes the original local helper and bounded historical
// events for one systemd invocation. Private path traffic is measured elsewhere.
type SessionDiagnostics struct {
	SchemaVersion      int                    `json:"schema_version"`
	LinkID             domain.LinkID          `json:"link_id"`
	Transport          string                 `json:"transport"`
	Role               string                 `json:"role"`
	Unit               string                 `json:"unit"`
	UnitLoaded         bool                   `json:"unit_loaded"`
	UnitActive         bool                   `json:"unit_active"`
	LocalRuntimeReady  bool                   `json:"local_runtime_ready"`
	LocalRuntimeState  string                 `json:"local_runtime_state"`
	UnitState          string                 `json:"unit_state"`
	InvocationID       string                 `json:"invocation_id,omitempty"`
	PID                int                    `json:"pid,omitempty"`
	RestartCount       uint64                 `json:"restart_count"`
	UnitResult         string                 `json:"unit_result,omitempty"`
	ExitStatus         uint64                 `json:"exit_status"`
	JournalState       string                 `json:"journal_state"`
	JournalReason      string                 `json:"journal_reason,omitempty"`
	Events             []ObservedSessionEvent `json:"events,omitempty"`
	TrafficObservation string                 `json:"traffic_observation"`
}

func (b *Backend) DiagnoseSession(ctx context.Context, link domain.Link) (SessionDiagnostics, error) {
	if err := validateLink(link); err != nil {
		return SessionDiagnostics{}, err
	}
	host, ok := b.host.(interface {
		DiagnoseSession(context.Context, domain.Link) (SessionDiagnostics, error)
	})
	if !ok {
		return SessionDiagnostics{}, errors.New("MASQUE session observer unavailable")
	}
	return host.DiagnoseSession(ctx, link)
}
