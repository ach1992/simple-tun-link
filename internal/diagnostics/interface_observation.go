package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// Queue counters describe each observed qdisc, not a sum over the hierarchy.
// Backlog and qlen are instantaneous gauges, drops are cumulative counters.
type QueueCounters struct {
	Drops         *uint64 `json:"drops,omitempty"`
	BacklogBytes  *uint64 `json:"backlog_bytes,omitempty"`
	QueuedPackets *uint64 `json:"queued_packets,omitempty"`
	Overlimits    *uint64 `json:"overlimits,omitempty"`
	Requeues      *uint64 `json:"requeues,omitempty"`
}
type QueueObservation struct {
	Kind   string `json:"kind"`
	Handle string `json:"handle"`
	Parent string `json:"parent,omitempty"`
	Root   bool   `json:"root"`
	QueueCounters
	DropDelta       *uint64 `json:"drop_delta,omitempty"`
	DropDeltaStatus string  `json:"drop_delta_status,omitempty"`
}
type QueueSnapshot struct {
	Status             string             `json:"status"`
	PreviousObservedAt *time.Time         `json:"previous_observed_at,omitempty"`
	ObservedAt         *time.Time         `json:"observed_at,omitempty"`
	Queues             []QueueObservation `json:"queues,omitempty"`
}

type queueIdentity struct {
	Kind, Handle, Parent string
	Root                 bool
}

func (q QueueObservation) identity() queueIdentity {
	return queueIdentity{q.Kind, q.Handle, q.Parent, q.Root}
}

var qdiscKind = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
var qdiscHandle = regexp.MustCompile(`^[0-9a-fA-F]+:[0-9a-fA-F]*$`)

// ReadOptionalPrivateQueues does not load modules or change qdisc settings.
// A missing tool/driver or invalid ancillary evidence does not erase the
// independent counter sample. Recheck private identity after a successful
// inventory read so a different interface is not attributed to this sample.
func ReadOptionalPrivateQueues(ctx context.Context, link domain.Link, iface string, runner linux.Runner, sample PrivateInterfaceSample) (QueueSnapshot, error) {
	unavailable := QueueSnapshot{Status: "unavailable"}
	raw, err := runner.Run(ctx, "tc", "-s", "-j", "qdisc", "show", "dev", iface)
	if err != nil || ctx.Err() != nil {
		return unavailable, nil
	}
	at := time.Now().UTC()
	var rows []struct {
		Kind       string  `json:"kind"`
		Handle     string  `json:"handle"`
		Parent     string  `json:"parent"`
		Root       bool    `json:"root"`
		Drops      *uint64 `json:"drops"`
		Backlog    *uint64 `json:"backlog"`
		QLen       *uint64 `json:"qlen"`
		Overlimits *uint64 `json:"overlimits"`
		Requeues   *uint64 `json:"requeues"`
	}
	if json.Unmarshal(raw.Stdout, &rows) != nil || rows == nil {
		return unavailable, nil
	}
	seen := make(map[queueIdentity]bool, len(rows))
	out := QueueSnapshot{Status: "observed", ObservedAt: &at}
	for _, row := range rows {
		// Kernel names/handles only; never expose arbitrary tc options.
		if !qdiscKind.MatchString(row.Kind) || !qdiscHandle.MatchString(row.Handle) ||
			(row.Parent != "" && !qdiscHandle.MatchString(row.Parent)) {
			return unavailable, nil
		}
		key := queueIdentity{row.Kind, row.Handle, row.Parent, row.Root}
		if seen[key] {
			return unavailable, nil
		}
		seen[key] = true
		out.Queues = append(out.Queues, QueueObservation{Kind: row.Kind, Handle: row.Handle, Parent: row.Parent, Root: row.Root,
			QueueCounters: QueueCounters{Drops: row.Drops, BacklogBytes: row.Backlog, QueuedPackets: row.QLen, Overlimits: row.Overlimits, Requeues: row.Requeues}})
	}
	current, err := verifyPrivateLinkInterface(ctx, link, iface, runner)
	// A successful interface read can establish a mismatch even if the
	// subsequent route query fails. A failed inventory alone cannot.
	if errors.Is(err, errPrivateInterfaceConflict) ||
		(current.IfIndex > 0 && current.IfIndex != sample.IfIndex) ||
		(current.IfName != "" && current.IfName != iface) ||
		(current.MTU > 0 && current.MTU != sample.MTU) ||
		((privateInterfaceInventoryComplete(current) || current.IfAlias != "") && current.IfAlias != sample.Alias) {
		return unavailable, fmt.Errorf("private interface changed during queue observation")
	}
	if err != nil || ctx.Err() != nil {
		return unavailable, nil
	}
	return out, nil
}

// Compare only matching reported qdisc identities. Linux tc exposes
// no creation generation; an unseen replacement with identical identifiers
// cannot be excluded. Never sum parent/child totals or gauges.
func compareQueueSnapshots(before, after QueueSnapshot) QueueSnapshot {
	out := after
	out.Queues = append([]QueueObservation(nil), after.Queues...)
	if after.Status != "observed" {
		return out
	}
	if before.Status == "observed" {
		out.PreviousObservedAt = before.ObservedAt
	}
	oldQueues := make(map[queueIdentity]QueueObservation, len(before.Queues))
	if before.Status == "observed" {
		for _, q := range before.Queues {
			oldQueues[q.identity()] = q
		}
	}
	for i := range out.Queues {
		q := &out.Queues[i]
		q.DropDeltaStatus = "unavailable"
		old, ok := oldQueues[q.identity()]
		if !ok || old.Drops == nil || q.Drops == nil {
			continue
		}
		if *q.Drops < *old.Drops {
			q.DropDeltaStatus = "reset"
			continue
		}
		d := *q.Drops - *old.Drops
		q.DropDelta = &d
		q.DropDeltaStatus = "observed"
	}
	return out
}

type TrafficFinding struct {
	Reason   string `json:"reason_code"`
	Detail   string `json:"detail"`
	NextStep string `json:"next_step"`
}

// InterfaceTraffic is the common public projection for passive intervals and
// optional benchmark observation. Counter timing is separate from queue
// readback timing and from the benchmark's client/sender/receiver clocks.
type InterfaceTraffic struct {
	Scope                  string                   `json:"scope"`
	CounterStatus          string                   `json:"counter_status"`
	RateStatus             string                   `json:"rate_status"`
	StartUTC               *time.Time               `json:"start_utc,omitempty"`
	EndUTC                 *time.Time               `json:"end_utc,omitempty"`
	ElapsedSeconds         *float64                 `json:"elapsed_seconds,omitempty"`
	EarliestElapsedSeconds *float64                 `json:"earliest_elapsed_seconds,omitempty"`
	LatestElapsedSeconds   *float64                 `json:"latest_elapsed_seconds,omitempty"`
	MTU                    *int                     `json:"effective_mtu,omitempty"`
	TXQueuePackets         *uint32                  `json:"tx_queue_packets,omitempty"`
	Totals                 *linux.InterfaceCounters `json:"totals,omitempty"`
	Deltas                 *linux.InterfaceCounters `json:"deltas,omitempty"`
	Rates                  *InterfaceRates          `json:"rates,omitempty"`
	Qdisc                  QueueSnapshot            `json:"qdisc"`
	Findings               []TrafficFinding         `json:"findings,omitempty"`
}

func ProjectPrivateInterfaceTraffic(before, after PrivateInterfaceSample) InterfaceTraffic {
	interval := ComparePrivateInterfaceSamples(before, after)
	out := InterfaceTraffic{Scope: "local_private_interface", CounterStatus: interval.CounterStatus, RateStatus: interval.RateStatus, Qdisc: QueueSnapshot{Status: "unavailable"}}
	if interval.CounterStatus == "interface_identity_changed" {
		return out
	}
	out.MTU = &after.MTU
	out.TXQueuePackets = after.TXQueuePackets
	out.Totals = &after.Counters
	if after.Queues.Status != "" {
		if interval.CounterStatus == "interface_counters_reset" {
			out.Qdisc = compareQueueSnapshots(QueueSnapshot{}, after.Queues)
		} else {
			out.Qdisc = compareQueueSnapshots(before.Queues, after.Queues)
		}
	}
	if interval.CounterStatus == "measured" || interval.CounterStatus == "partial" {
		out.Deltas = &interval.CounterDeltas
	}
	if interval.RateStatus == "measured" || interval.RateStatus == "partial" {
		out.Rates = &interval.Rates
	}
	if interval.Elapsed > 0 {
		start, end := interval.Start.UTC(), interval.End.UTC()
		elapsed, earliest, latest := interval.Elapsed.Seconds(), interval.EarliestElapsed.Seconds(), interval.LatestElapsed.Seconds()
		out.StartUTC, out.EndUTC = &start, &end
		out.ElapsedSeconds, out.EarliestElapsedSeconds, out.LatestElapsedSeconds = &elapsed, &earliest, &latest
	}
	out.Findings = trafficFindings(out)
	return out
}

func trafficFindings(r InterfaceTraffic) []TrafficFinding {
	var out []TrafficFinding
	add := func(reason, detail, next string) {
		out = append(out, TrafficFinding{Reason: reason, Detail: detail, NextStep: next})
	}
	switch r.CounterStatus {
	case "interface_counters_reset":
		add("interface_counters_reset", "Local counters reset; interval rates are unavailable.", "Repeat sampling on the stable interface.")
	case "interface_counters_unavailable":
		add("interface_counters_unavailable", "The kernel did not provide comparable local counters.", "Check local interface statistics and retry; unavailable values are not zero.")
	}
	if r.RateStatus == "invalid_sample_interval" {
		add("invalid_sample_interval", "The observed read windows do not establish an interval rate.", "Repeat with a longer interval.")
	}
	if d := r.Deltas; d != nil {
		for _, n := range []*uint64{d.RXDropped, d.TXDropped, d.RXErrors, d.TXErrors} {
			if n != nil && *n > 0 {
				add("local_interface_drop_or_error_increase", "Local interface drops or errors increased during the sample.", "Compare qdisc backlog and drops under the same workload. Local counters alone do not identify the cause.")
				break
			}
		}
	}
	for _, q := range r.Qdisc.Queues {
		if q.DropDelta != nil && *q.DropDelta > 0 {
			add("qdisc_drop_increase", "A matching observed qdisc reported an increase in its drop counter.", "Inspect that queue's backlog and compare under the same workload; do not sum hierarchy counters.")
			break
		}
	}
	return out
}
