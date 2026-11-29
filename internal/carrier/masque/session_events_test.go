package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestSessionEventsAttemptRetryAndHistoricalSession(t *testing.T) {
	s := newSessionEvents("lnk_0123456789abcdef0123456789abcdef", "dial", "")
	var events []SessionEvent
	s.write = func(e SessionEvent) { events = append(events, e) }
	first := s.begin()
	s.finish(first, false, &rejectedConnect{message: "untrusted details"})
	s.emit(first, "retry_scheduled", "", time.Second)
	second := s.begin()
	s.emit(second, "session_established", "", 0)
	s.finish(second, true, errors.New("arbitrary transport details"))
	if len(events) != 6 || events[1].ReasonCode != "peer_rejected" || events[2].RetryDelayMS != 1000 ||
		second != first+1 || events[4].Event != "session_established" || events[5].Event != "session_ended" || events[5].ReasonCode != "session_error" {
		t.Fatalf("session event sequence incorrect: %+v", events)
	}
	for _, e := range events {
		if !e.Valid() {
			t.Fatal("invalid event", e)
		}
	}
}

func TestSessionReasonUsesInitiatingError(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{canceled.Err(), "context_ended"},
		{expired.Err(), "timeout"},
		{fmt.Errorf("wrapped deadline: %w", context.DeadlineExceeded), "timeout"},
		{fmt.Errorf("wrapped cancellation: %w", context.Canceled), "context_ended"},
		{fmt.Errorf("read failed: %w", os.ErrDeadlineExceeded), "timeout"},
		{fmt.Errorf("closed: %w", net.ErrClosed), "transport_closed"},
		{io.EOF, "transport_closed"},
		{&rejectedConnect{message: "fixture"}, "peer_rejected"},
		{errors.New("local datapath failure"), "session_error"},
	} {
		if got := sessionReason(tc.err); got != tc.reason {
			t.Errorf("%v: %s, want %s", tc.err, got, tc.reason)
		}
	}
}
