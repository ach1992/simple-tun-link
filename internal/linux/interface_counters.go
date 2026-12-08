package linux

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// InterfaceCounters are local kernel interface totals, not benchmark-only
// bytes, peer counters, or evidence of packet delivery. Missing fields are
// unknown, including on drivers that do not export a particular metric.
type InterfaceCounters struct {
	RXBytes   *uint64 `json:"rx_bytes,omitempty"`
	TXBytes   *uint64 `json:"tx_bytes,omitempty"`
	RXPackets *uint64 `json:"rx_packets,omitempty"`
	TXPackets *uint64 `json:"tx_packets,omitempty"`
	RXDropped *uint64 `json:"rx_dropped,omitempty"`
	TXDropped *uint64 `json:"tx_dropped,omitempty"`
	RXErrors  *uint64 `json:"rx_errors,omitempty"`
	TXErrors  *uint64 `json:"tx_errors,omitempty"`
}

// ParseInterfaceCounters preserves independently observed counters. Missing,
// null and malformed optional fields never become a fabricated zero.
func ParseInterfaceCounters(raw json.RawMessage) InterfaceCounters {
	var stats map[string]json.RawMessage
	if json.Unmarshal(raw, &stats) != nil {
		return InterfaceCounters{}
	}
	read := func(direction, field string) *uint64 {
		var fields map[string]json.RawMessage
		if json.Unmarshal(stats[direction], &fields) != nil {
			return nil
		}
		var n *uint64
		if json.Unmarshal(fields[field], &n) != nil {
			return nil
		}
		return n
	}
	return InterfaceCounters{
		RXBytes: read("rx", "bytes"), TXBytes: read("tx", "bytes"),
		RXPackets: read("rx", "packets"), TXPackets: read("tx", "packets"),
		RXDropped: read("rx", "dropped"), TXDropped: read("tx", "dropped"),
		RXErrors: read("rx", "errors"), TXErrors: read("tx", "errors"),
	}
}

// ParseLinkCounters binds the optional counters to the already inspected
// kernel interface. A missing or different identity cannot attest the Link.
func ParseLinkCounters(raw []byte, name string, ifindex int) (InterfaceCounters, error) {
	var rows []struct {
		IfIndex int             `json:"ifindex"`
		IfName  string          `json:"ifname"`
		Stats   json.RawMessage `json:"stats64"`
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || name == "" || ifindex <= 0 ||
		rows[0].IfName != name || rows[0].IfIndex != ifindex {
		return InterfaceCounters{}, fmt.Errorf("interface counter identity unverified")
	}
	return ParseInterfaceCounters(rows[0].Stats), nil
}

func (c InterfaceCounters) PacketPair() (uint64, uint64, bool) {
	if c.RXPackets == nil || c.TXPackets == nil {
		return 0, 0, false
	}
	return *c.RXPackets, *c.TXPackets, true
}

func (c InterfaceCounters) PacketSummary() string {
	rx, tx, ok := c.PacketPair()
	if !ok {
		return "packet counters not measured"
	}
	return fmt.Sprintf("RX %d packets / TX %d packets", rx, tx)
}

// SupplementaryReadInterruption separates operation cancellation from
// an individually timed-out optional subprocess while the caller remains
// active. Other explicit interruptions are not treated as missing telemetry.
// Required verification must still succeed under the original context.
func SupplementaryReadInterruption(ctx context.Context, err error) error {
	if interrupted := ctx.Err(); interrupted != nil {
		return interrupted
	}
	var command *CommandError
	if errors.As(err, &command) && command.TimedOut && errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

// ObserveLinkCounters separates optional acquisition from required identity.
// On an unavailable command, retain the verified identity only after the
// caller's canonical verifier independently confirms the same instance.
// A successful but contradictory inventory is never treated as unavailable.
func ObserveLinkCounters(ctx context.Context, runner Runner, binary, statsFlag, name string, ifindex int, revalidate func() error) (InterfaceCounters, error) {
	result, err := runner.Run(ctx, binary, statsFlag, "-json", "link", "show", "dev", name)
	if interrupted := SupplementaryReadInterruption(ctx, err); interrupted != nil {
		return InterfaceCounters{}, interrupted
	}
	if err == nil {
		return ParseLinkCounters(result.Stdout, name, ifindex)
	}
	if err := revalidate(); err != nil {
		return InterfaceCounters{}, err
	}
	return InterfaceCounters{}, ctx.Err()
}

// BytePair and ByteSummary are shared by native and managed WireGuard
// projections. Neither an incomplete pair nor a failed observation is zero.
func (c InterfaceCounters) BytePair() (uint64, uint64, bool) {
	if c.RXBytes == nil || c.TXBytes == nil {
		return 0, 0, false
	}
	return *c.RXBytes, *c.TXBytes, true
}
func (c InterfaceCounters) ByteSummary() string {
	rx, tx, ok := c.BytePair()
	if !ok {
		return "byte counters not measured"
	}
	return fmt.Sprintf("RX %d bytes / TX %d bytes", rx, tx)
}
