package linux

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestLinkCountersPreserveUnknownAndMeasuredZero(t *testing.T) {
	for _, tc := range []struct {
		name, stats string
		rx, tx      *uint64
	}{
		{"missing", "", nil, nil},
		{"null", `,"stats64":null`, nil, nil},
		{"empty", `,"stats64":{}`, nil, nil},
		{"measured zero", `,"stats64":{"rx":{"packets":0},"tx":{"packets":17}}`, new(uint64(0)), new(uint64(17))},
		{"partial malformed", `,"stats64":{"rx":{"packets":0},"tx":{"packets":"broken"}}`, new(uint64(0)), nil},
		{"invalid direction", `,"stats64":{"rx":false,"tx":{"packets":18446744073709551616}}`, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := ParseLinkCounters([]byte(`[{"ifindex":7,"ifname":"test0"`+tc.stats+`}]`), "test0", 7)
			if err != nil {
				t.Fatal(err)
			}
			same := func(a, b *uint64) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
			if !same(c.RXPackets, tc.rx) || !same(c.TXPackets, tc.tx) {
				t.Fatalf("unexpected counters %+v", c)
			}
			if _, _, ok := c.PacketPair(); ok != (tc.rx != nil && tc.tx != nil) {
				t.Fatal("invalid pair")
			}
			raw, _ := json.Marshal(c)
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(raw, &fields)
			if _, ok := fields["rx_packets"]; ok != (tc.rx != nil) {
				t.Fatalf("wrong RX presence: %s", raw)
			}
			if _, ok := fields["tx_packets"]; ok != (tc.tx != nil) {
				t.Fatalf("wrong TX presence: %s", raw)
			}
		})
	}
	for _, raw := range []string{`[]`, `[{"ifindex":8,"ifname":"test0"}]`, `[{"ifindex":7,"ifname":"other"}]`, `[{"ifname":"test0"}]`} {
		if _, err := ParseLinkCounters([]byte(raw), "test0", 7); err == nil {
			t.Fatalf("accepted incorrect identity %s", raw)
		}
	}
}

// A command-local timeout is optional only if the operation remains active
// and the required same-instance witness is independently re-established.
func TestOptionalCounterTimeoutAndRevalidation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	commandTimeout := &CommandError{Command: "ip", TimedOut: true, Canceled: true, cause: context.DeadlineExceeded}
	for _, tc := range []struct {
		name            string
		err             error
		wantInterrupted bool
	}{
		{"unavailable", errors.New("read unavailable"), false},
		{"local subprocess timeout", commandTimeout, false},
		{"unattributed deadline", context.DeadlineExceeded, true},
		{"canceled", context.Canceled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SupplementaryReadInterruption(ctx, tc.err); (got != nil) != tc.wantInterrupted {
				t.Fatalf("wrong interruption classification: %v", got)
			}
		})
	}
	cancel()
	if err := SupplementaryReadInterruption(ctx, commandTimeout); !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation lost: %v", err)
	}
}
