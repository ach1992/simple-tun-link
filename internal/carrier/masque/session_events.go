package masque

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// SessionEvent records local observations, not proof of current connectivity.
// Only authored classifications (never raw errors, request headers or secrets)
// are included in the diagnostic event stream.
type SessionEvent struct {
	SchemaVersion int           `json:"stl_masque_session"`
	LinkID        domain.LinkID `json:"link_id"`
	Transport     string        `json:"transport"`
	Role          string        `json:"role"`
	Attempt       uint64        `json:"attempt"`
	Event         string        `json:"event"`
	ReasonCode    string        `json:"reason_code,omitempty"`
	RetryDelayMS  int64         `json:"retry_delay_ms,omitempty"`
}

func (e SessionEvent) Valid() bool {
	if e.SchemaVersion != 1 || e.LinkID.Validate() != nil || e.Attempt == 0 ||
		(e.Transport != domain.MASQUETransportH2 && e.Transport != domain.MASQUETransportH3) ||
		(e.Role != "dial" && e.Role != "listen") {
		return false
	}
	switch e.Event {
	case "attempt_started", "session_established":
		return e.ReasonCode == "" && e.RetryDelayMS == 0
	case "retry_scheduled":
		return e.Role == "dial" && e.ReasonCode == "" && e.RetryDelayMS > 0
	case "attempt_failed", "session_ended":
		if e.RetryDelayMS != 0 {
			return false
		}
		switch e.ReasonCode {
		case "context_ended", "timeout", "tls_verification_failed", "peer_rejected", "transport_closed", "session_error":
			return true
		}
	}
	return false
}

type sessionEvents struct {
	mu              sync.Mutex
	next            uint64
	id              domain.LinkID
	role, transport string
	write           func(SessionEvent)
}

func newSessionEvents(id domain.LinkID, role, transport string) *sessionEvents {
	if transport == "" {
		transport = domain.MASQUETransportH2
	}
	return &sessionEvents{id: id, role: role, transport: transport, write: func(e SessionEvent) {
		raw, err := json.Marshal(e)
		if err == nil {
			_, _ = os.Stderr.Write(append(raw, '\n'))
		}
	}}
}

func (s *sessionEvents) begin() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	s.emitLocked(s.next, "attempt_started", "", 0)
	return s.next
}

func (s *sessionEvents) emit(attempt uint64, event, reason string, delay time.Duration) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emitLocked(attempt, event, reason, delay)
}

func (s *sessionEvents) emitLocked(attempt uint64, event, reason string, delay time.Duration) {
	e := SessionEvent{SchemaVersion: 1, LinkID: s.id, Role: s.role, Transport: s.transport,
		Attempt: attempt, Event: event, ReasonCode: reason, RetryDelayMS: delay.Milliseconds()}
	if e.Valid() {
		s.write(e)
	}
}

type rejectedConnect struct{ message string }

func (e *rejectedConnect) Error() string { return e.message }

// Classify the initiating error, not a context inspected after worker teardown.
// Callers preserve the initiating result before cancelling or closing resources.
func sessionReason(err error) string {
	var cert *tls.CertificateVerificationError
	var rejection *rejectedConnect
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "context_ended"
	case errors.As(err, &cert):
		return "tls_verification_failed"
	case errors.As(err, &rejection):
		return "peer_rejected"
	case err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed):
		return "transport_closed"
	default:
		return "session_error"
	}
}

func (s *sessionEvents) finish(attempt uint64, established bool, err error) {
	event := "attempt_failed"
	if established {
		event = "session_ended"
	}
	s.emit(attempt, event, sessionReason(err), 0)
}
