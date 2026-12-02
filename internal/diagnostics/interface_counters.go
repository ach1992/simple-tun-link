package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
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

type interfaceCounterDirection struct {
	Bytes   *uint64 `json:"bytes"`
	Packets *uint64 `json:"packets"`
	Dropped *uint64 `json:"dropped"`
	Errors  *uint64 `json:"errors"`
}

// PrivateInterfaceSample is a process-local observation of an already
// backend-verified interface. Keep identity separate from public counters.
type PrivateInterfaceSample struct {
	IfIndex        int
	MTU            int
	Alias          string
	TXQueuePackets *uint32
	Queues         QueueSnapshot
	Counters       InterfaceCounters
	// Bracket the kernel statistics read, excluding the subsequent route
	// check. The exact instant inside this window is not exported by ip.
	// time.Time preserves the process-local monotonic clock.
	CaptureStart time.Time
	CaptureEnd   time.Time
}

func ReadPrivateInterfaceSample(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (PrivateInterfaceSample, error) {
	if err := validateLinuxProbeOptions(link, LinuxProbeOptions{Runner: runner, Interface: iface}); err != nil {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface sample inputs invalid")
	}
	if err := ctx.Err(); err != nil {
		return PrivateInterfaceSample{}, err
	}
	start := time.Now()
	r, err := runner.Run(ctx, "ip", "-4", "-json", "-statistics", "address", "show", "dev", iface)
	end := time.Now()
	if err != nil {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface statistics unavailable")
	}
	var rows []struct {
		linuxProbeInterfaceJSON
		TXQueue json.RawMessage `json:"txqlen"`
		Stats   *struct {
			RX interfaceCounterDirection `json:"rx"`
			TX interfaceCounterDirection `json:"tx"`
		} `json:"stats64"`
	}
	if json.Unmarshal(r.Stdout, &rows) != nil || len(rows) != 1 {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface statistics invalid")
	}
	row := rows[0]
	if !matchesPrivateInterface(row.linuxProbeInterfaceJSON, link, iface) {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface identity unverified")
	}
	route, err := (linux.RouteResolver{Runner: runner}).ResolveFrom(ctx, link.Addresses.Peer.Addr(), link.Addresses.Local.Addr())
	if err != nil || route.Device != iface || route.Source != link.Addresses.Local.Addr() || route.Gateway.IsValid() || ctx.Err() != nil {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface route unverified")
	}
	s := PrivateInterfaceSample{IfIndex: row.IfIndex, MTU: row.MTU, Alias: row.IfAlias, CaptureStart: start, CaptureEnd: end}
	// Queue inventory is optional; missing or malformed ancillary evidence
	// must not erase otherwise verified statistics or turn unknown into zero.
	var queue *uint32
	if json.Unmarshal(row.TXQueue, &queue) == nil {
		s.TXQueuePackets = queue
	}
	if row.Stats != nil {
		a, b := row.Stats.RX, row.Stats.TX
		s.Counters = InterfaceCounters{
			RXBytes: a.Bytes, TXBytes: b.Bytes, RXPackets: a.Packets, TXPackets: b.Packets,
			RXDropped: a.Dropped, TXDropped: b.Dropped, RXErrors: a.Errors, TXErrors: b.Errors,
		}
	}
	return s, nil
}

func matchesPrivateInterface(row linuxProbeInterfaceJSON, link domain.Link, iface string) bool {
	if row.IfName != iface || row.IfIndex <= 0 || row.MTU < MinIPv4MTU || row.MTU > MaxIPv4MTU {
		return false
	}
	up := false
	for _, f := range row.Flags {
		if f == "UP" {
			up = true
			break
		}
	}
	if !up {
		return false
	}
	for _, a := range row.AddrInfo {
		if a.Family == "inet" && a.Local == link.Addresses.Local.Addr().String() && a.PrefixLen == link.Addresses.Local.Bits() {
			return true
		}
	}
	return false
}

// InterfaceRates are average local interface activity over the observation
// interval, not receiver goodput, capacity or per-session transport metrics.
// Nil means unmeasured; a present zero is a real zero delta.
type InterfaceRates struct {
	RXBitsPerSecond    *float64 `json:"rx_bits_per_second,omitempty"`
	TXBitsPerSecond    *float64 `json:"tx_bits_per_second,omitempty"`
	RXPacketsPerSecond *float64 `json:"rx_packets_per_second,omitempty"`
	TXPacketsPerSecond *float64 `json:"tx_packets_per_second,omitempty"`
}

// PrivateInterfaceInterval is a shared, process-local projection of two
// sequential samples. It preserves the timing bounds instead of pretending
// that a command return timestamp is the exact kernel sampling instant.
// Elapsed is the midpoint-to-midpoint duration (monotonic when available);
// EarliestElapsed and LatestElapsed bound the actual interval.
type PrivateInterfaceInterval struct {
	CounterDeltas                           InterfaceCounters
	CounterStatus                           string
	Rates                                   InterfaceRates
	RateStatus                              string
	Start, End                              time.Time
	Elapsed, EarliestElapsed, LatestElapsed time.Duration
}

// ComparePrivateInterfaceSamples uses the same identity/reset decision for
// benchmark and passive observation. Timing uncertainty must not erase a
// valid counter delta or manufacture an average rate.
func ComparePrivateInterfaceSamples(before, after PrivateInterfaceSample) PrivateInterfaceInterval {
	deltas, status := comparePrivateInterfaceCounters(before, after)
	out := PrivateInterfaceInterval{CounterDeltas: deltas, CounterStatus: status, RateStatus: status}
	if status == "interface_identity_changed" {
		return out
	}
	if before.CaptureStart.IsZero() || before.CaptureEnd.IsZero() ||
		after.CaptureStart.IsZero() || after.CaptureEnd.IsZero() ||
		before.CaptureEnd.Before(before.CaptureStart) ||
		after.CaptureEnd.Before(after.CaptureStart) ||
		!after.CaptureStart.After(before.CaptureEnd) {
		if status != "interface_counters_reset" {
			out.RateStatus = "invalid_sample_interval"
		}
		return out
	}
	out.Start = before.CaptureStart.Add(before.CaptureEnd.Sub(before.CaptureStart) / 2)
	out.End = after.CaptureStart.Add(after.CaptureEnd.Sub(after.CaptureStart) / 2)
	out.Elapsed = out.End.Sub(out.Start)
	out.EarliestElapsed = after.CaptureStart.Sub(before.CaptureEnd)
	out.LatestElapsed = after.CaptureEnd.Sub(before.CaptureStart)
	if out.Elapsed <= 0 {
		if status != "interface_counters_reset" {
			out.RateStatus = "invalid_sample_interval"
		}
		return out
	}
	if status == "interface_counters_reset" {
		return out
	}
	available := 0
	fields := []struct {
		delta  *uint64
		target **float64
		scale  float64
	}{
		{deltas.RXBytes, &out.Rates.RXBitsPerSecond, 8},
		{deltas.TXBytes, &out.Rates.TXBitsPerSecond, 8},
		{deltas.RXPackets, &out.Rates.RXPacketsPerSecond, 1},
		{deltas.TXPackets, &out.Rates.TXPacketsPerSecond, 1},
	}
	for _, f := range fields {
		if f.delta != nil {
			// Convert before multiplying to avoid uint64 overflow.
			value := float64(*f.delta) * f.scale / out.Elapsed.Seconds()
			*f.target = &value
			available++
		}
	}
	switch available {
	case 0:
		out.RateStatus = "interface_rate_counters_unavailable"
	case len(fields):
		out.RateStatus = "measured"
	default:
		out.RateStatus = "partial"
	}
	return out
}

// Reject an observed replacement, changed MTU, or counter reset. Missing
// counters stay absent individually. Equal counters yield measured zero.
func comparePrivateInterfaceCounters(before, after PrivateInterfaceSample) (InterfaceCounters, string) {
	if before.IfIndex <= 0 || before.IfIndex != after.IfIndex || before.Alias != after.Alias || before.MTU != after.MTU {
		return InterfaceCounters{}, "interface_identity_changed"
	}
	a, b := before.Counters, after.Counters
	var out InterfaceCounters
	fields := []struct {
		before, after *uint64
		target        **uint64
	}{
		{a.RXBytes, b.RXBytes, &out.RXBytes}, {a.TXBytes, b.TXBytes, &out.TXBytes},
		{a.RXPackets, b.RXPackets, &out.RXPackets}, {a.TXPackets, b.TXPackets, &out.TXPackets},
		{a.RXDropped, b.RXDropped, &out.RXDropped}, {a.TXDropped, b.TXDropped, &out.TXDropped},
		{a.RXErrors, b.RXErrors, &out.RXErrors}, {a.TXErrors, b.TXErrors, &out.TXErrors},
	}
	available := 0
	for _, f := range fields {
		if f.before == nil || f.after == nil {
			continue
		}
		if *f.after < *f.before {
			return InterfaceCounters{}, "interface_counters_reset"
		}
		d := *f.after - *f.before
		*f.target = &d
		available++
	}
	if available == 0 {
		return InterfaceCounters{}, "interface_counters_unavailable"
	}
	if available != len(fields) {
		return out, "partial"
	}
	return out, "measured"
}
