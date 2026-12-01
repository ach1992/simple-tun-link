package main

import (
	"fmt"
	"io"
	"time"

	"github.com/ach1992/simple-tun-link/internal/diagnostics"
)

func trafficCount(n *uint64) string {
	if n == nil {
		return "unknown"
	}
	return fmt.Sprintf("%d", *n)
}
func trafficRate(n *float64) string {
	if n == nil {
		return "unknown"
	}
	for _, u := range []struct {
		scale float64
		unit  string
	}{{1e9, "Gbit/s"}, {1e6, "Mbit/s"}, {1e3, "kbit/s"}} {
		if *n >= u.scale {
			return fmt.Sprintf("%.2f %s", *n/u.scale, u.unit)
		}
	}
	return fmt.Sprintf("%.2f bit/s", *n)
}
func packetRate(n *float64) string {
	if n == nil {
		return "unknown"
	}
	return fmt.Sprintf("%.2f packets/s", *n)
}
func trafficPair(rx, tx *uint64, unit string) string {
	return fmt.Sprintf("RX %s / TX %s %s", trafficCount(rx), trafficCount(tx), unit)
}
func trafficDrops(out io.Writer, label string, rx, tx *uint64, unit string) {
	kind := "OK"
	switch {
	case rx != nil && *rx > 0 || tx != nil && *tx > 0:
		kind = "WARNING"
	case rx == nil || tx == nil:
		kind = "UNKNOWN"
	}
	menuHealthLine(out, label, kind, trafficPair(rx, tx, unit))
}

// The same human view serves TUI, passive CLI and explicit benchmark load
// observation. Semantic labels survive redirected output and NO_COLOR.
func writeInterfaceTraffic(out io.Writer, r diagnostics.InterfaceTraffic) {
	menuProse(out, "Local interface activity only; not a measurement of peer delivery or tunnel capacity.")
	if r.ElapsedSeconds != nil && r.EndUTC != nil {
		menuField(out, "Sample interval", fmt.Sprintf("%.3f s", *r.ElapsedSeconds))
		menuField(out, "Observed at", r.EndUTC.Format(time.RFC3339))
	}
	switch r.CounterStatus {
	case "measured":
		menuHealthLine(out, "Counters", "OK", "Verified local counter changes")
	case "partial":
		menuHealthLine(out, "Counters", "WARNING", "Some kernel counters are unavailable")
	case "interface_counters_reset":
		menuNotice(out, "WARNING", "Counters reset during sampling. Interval changes and rates are unknown; current totals are separate.")
	default:
		menuHealthLine(out, "Counters", "UNKNOWN", "No verified interval counters")
	}
	var rates diagnostics.InterfaceRates
	if r.Rates != nil {
		rates = *r.Rates
	}
	menuSection(out, "Average traffic")
	menuField(out, "Receive (RX)", trafficRate(rates.RXBitsPerSecond)+"; "+packetRate(rates.RXPacketsPerSecond))
	menuField(out, "Transmit (TX)", trafficRate(rates.TXBitsPerSecond)+"; "+packetRate(rates.TXPacketsPerSecond))
	if r.RateStatus == "invalid_sample_interval" {
		menuNotice(out, "WARNING", "Sampling times overlap or are invalid. Repeat with a longer interval for a meaningful rate.")
	}
	if r.Deltas != nil {
		menuSection(out, "Changes during sample")
		menuField(out, "Bytes", trafficPair(r.Deltas.RXBytes, r.Deltas.TXBytes, "bytes"))
		menuField(out, "Packets", trafficPair(r.Deltas.RXPackets, r.Deltas.TXPackets, "packets"))
		trafficDrops(out, "Interface drops", r.Deltas.RXDropped, r.Deltas.TXDropped, "packets")
		trafficDrops(out, "Interface errors", r.Deltas.RXErrors, r.Deltas.TXErrors, "packets")
	}
	if r.Totals != nil {
		menuSection(out, "Cumulative counters")
		menuField(out, "Bytes", trafficPair(r.Totals.RXBytes, r.Totals.TXBytes, "bytes"))
		menuField(out, "Packets", trafficPair(r.Totals.RXPackets, r.Totals.TXPackets, "packets"))
		menuField(out, "Drops", trafficPair(r.Totals.RXDropped, r.Totals.TXDropped, "packets"))
		menuField(out, "Errors", trafficPair(r.Totals.RXErrors, r.Totals.TXErrors, "packets"))
	}
	menuSection(out, "Interface and queues")
	if r.MTU != nil {
		menuField(out, "MTU", fmt.Sprintf("%d bytes", *r.MTU))
	}
	queue := "unknown"
	if r.TXQueuePackets != nil {
		queue = fmt.Sprintf("%d packets", *r.TXQueuePackets)
	}
	menuField(out, "TX queue length", queue+" (observed limit, not backlog)")
	if r.Qdisc.Status != "observed" {
		menuHealthLine(out, "Qdisc statistics", "UNKNOWN", "Unavailable from local tc/kernel")
	} else if len(r.Qdisc.Queues) == 0 {
		menuField(out, "Qdisc statistics", "No queues returned by the kernel")
	} else {
		if r.Qdisc.ObservedAt != nil {
			menuField(out, "Queue observed at", r.Qdisc.ObservedAt.Format(time.RFC3339))
		}
		for _, q := range r.Qdisc.Queues {
			where := q.Parent
			if q.Root {
				where = "root"
			}
			if where == "" {
				where = "unspecified parent"
			}
			menuField(out, "Qdisc", q.Kind+" "+q.Handle+" ("+where+")")
			menuField(out, "Backlog", trafficCount(q.BacklogBytes)+" bytes / "+trafficCount(q.QueuedPackets)+" packets")
			menuField(out, "Cumulative drops", trafficCount(q.Drops))
			if q.DropDeltaStatus == "reset" {
				menuHealthLine(out, "Qdisc drop change", "UNKNOWN", "Counter reset")
			} else if q.DropDelta != nil {
				kind := "OK"
				if *q.DropDelta > 0 {
					kind = "WARNING"
				}
				menuHealthLine(out, "Qdisc drop change", kind, trafficCount(q.DropDelta))
			} else {
				menuHealthLine(out, "Qdisc drop change", "UNKNOWN", "No comparable queue counter")
			}
			if q.Overlimits != nil || q.Requeues != nil {
				menuField(out, "Overlimits / requeues", trafficCount(q.Overlimits)+" / "+trafficCount(q.Requeues))
			}
		}
		menuProse(out, "Queue counters are per qdisc, not added together. Backlog is a point-in-time gauge; matching qdisc identifiers do not prove uninterrupted queue lifetime.")
	}
	if len(r.Findings) > 0 {
		menuSection(out, "Next check")
		for _, finding := range r.Findings {
			menuProse(out, finding.Detail+" "+finding.NextStep)
		}
	}
}
