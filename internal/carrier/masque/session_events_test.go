package masque

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSessionEventsAttemptRetryAndHistoricalSession(t *testing.T) {
	s := newSessionEvents("lnk_0123456789abcdef0123456789abcdef", "dial", "")
	var events []SessionEvent
	s.write = func(e SessionEvent) { events = append(events, e) }
	first := s.begin()
	s.finish(first, false, context.Background(), &rejectedConnect{message: "untrusted details"})
	s.emit(first, "retry_scheduled", "", time.Second)
	second := s.begin()
	s.emit(second, "session_established", "", 0)
	s.finish(second, true, context.Background(), errors.New("arbitrary transport details"))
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
