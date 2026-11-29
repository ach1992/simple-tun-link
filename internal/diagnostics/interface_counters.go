package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"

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
	IfIndex  int
	MTU      int
	Alias    string
	Counters InterfaceCounters
}

func ReadPrivateInterfaceSample(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (PrivateInterfaceSample, error) {
	if err := validateLinuxProbeOptions(link, LinuxProbeOptions{Runner: runner, Interface: iface}); err != nil {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface sample inputs invalid")
	}
	if err := ctx.Err(); err != nil {
		return PrivateInterfaceSample{}, err
	}
	r, err := runner.Run(ctx, "ip", "-4", "-json", "-statistics", "address", "show", "dev", iface)
	if err != nil {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface statistics unavailable")
	}
	var rows []struct {
		linuxProbeInterfaceJSON
		Alias string `json:"ifalias"`
		Stats *struct {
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
	route, err := (linux.RouteResolver{Runner: runner}).Resolve(ctx, link.Addresses.Peer.Addr())
	if err != nil || route.Device != iface || route.Source != link.Addresses.Local.Addr() || route.Gateway.IsValid() || ctx.Err() != nil {
		return PrivateInterfaceSample{}, fmt.Errorf("private interface route unverified")
	}
	s := PrivateInterfaceSample{IfIndex: row.IfIndex, MTU: row.MTU, Alias: row.Alias}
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

// ComparePrivateInterfaceSamples rejects an observed replacement, changed
// MTU, or counter reset. Missing counters stay absent individually. Equal
// counters yield an actual measured zero, not an inferred one.
func ComparePrivateInterfaceSamples(before, after PrivateInterfaceSample) (InterfaceCounters, string) {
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
