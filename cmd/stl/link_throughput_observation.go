package main

import (
	"context"
	"fmt"
	"time"

	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

const throughputObservationSnapshotBudget = 2 * time.Second

// The sampling window is the iperf client invocation, not a claim that
// every probe was taken at steady-state offered load. Kernel deltas include
// all traffic on this Link, including the explicit probes.
type throughputLoadObservation struct {
	Window              string                         `json:"window"`
	ClientWindowSeconds float64                        `json:"client_window_seconds"`
	PreflightQuality    diagnostics.QualityResult      `json:"preflight_quality"`
	Quality             *diagnostics.QualityResult     `json:"quality,omitempty"`
	EffectiveMTU        *int                           `json:"effective_link_mtu,omitempty"`
	CounterStatus       string                         `json:"counter_status"`
	CounterDeltas       *diagnostics.InterfaceCounters `json:"local_interface_counter_deltas,omitempty"`
	Traffic             *diagnostics.InterfaceTraffic  `json:"local_interface_traffic,omitempty"`
	Reason              string                         `json:"reason,omitempty"`
}

type throughputObserver struct {
	link      domain.Link
	iface     string
	runner    linux.Runner
	before    diagnostics.PrivateInterfaceSample
	hasBefore bool
	report    throughputLoadObservation
	start     time.Time
	stop      context.CancelFunc
	done      chan diagnostics.QualityResult
}

func loadInterfaceSnapshot(ctx context.Context, link domain.Link, iface string, runner linux.Runner) (diagnostics.PrivateInterfaceSample, error) {
	child, cancel := context.WithTimeout(ctx, throughputObservationSnapshotBudget)
	defer cancel()
	return capturePrivateTraffic(child, link, iface, runner)
}

func prepareThroughputObserver(ctx context.Context, link domain.Link, iface string, expectedIfIndex int, runner linux.Runner, quality diagnostics.QualityResult) *throughputObserver {
	o := &throughputObserver{link: link, iface: iface, runner: runner,
		report: throughputLoadObservation{Window: "iperf_client_invocation", PreflightQuality: quality, CounterStatus: "unavailable"}}
	// Do not turn an unverified/reused name into attributed load evidence.
	// Benchmark admission and receiver measurement remain independent.
	if expectedIfIndex <= 0 {
		o.report.Reason = "interface_before_unverified"
		return o
	}
	var err error
	o.before, err = loadInterfaceSnapshot(ctx, link, iface, runner)
	o.hasBefore = err == nil && o.before.IfIndex == expectedIfIndex
	if !o.hasBefore {
		o.report.Reason = "interface_before_unverified"
	}
	return o
}

func (o *throughputObserver) begin(ctx context.Context) {
	o.start = time.Now()
	if !o.hasBefore {
		return
	}
	p, err := diagnostics.NewLinuxDFProber(o.link, diagnostics.LinuxProbeOptions{Runner: o.runner, Interface: o.iface})
	if err != nil {
		o.report.Reason = "probe_adapter_unavailable"
		return
	}
	child, stop := context.WithCancel(ctx)
	o.stop = stop
	o.done = make(chan diagnostics.QualityResult, 1)
	go func() { o.done <- diagnostics.MeasureQualityDuring(child, o.link, o.before.MTU, p) }()
}

func (o *throughputObserver) end() {
	o.report.ClientWindowSeconds = time.Since(o.start).Seconds()
	if o.stop != nil {
		o.stop()
		q := <-o.done
		o.report.Quality = &q
	}
}

func (o *throughputObserver) finish(ctx context.Context) *throughputLoadObservation {
	if !o.hasBefore {
		return &o.report
	}
	after, err := loadInterfaceSnapshot(ctx, o.link, o.iface, o.runner)
	if err != nil {
		// Without matching final identity, do not attribute interval
		// samples to a potentially replaced interface.
		o.report.Quality = nil
		o.report.Reason = "interface_after_unverified"
		return &o.report
	}
	traffic := diagnostics.ProjectPrivateInterfaceTraffic(o.before, after)
	status := traffic.CounterStatus
	switch status {
	case "interface_identity_changed":
		o.report.Quality = nil
		o.report.Reason = status
		return &o.report
	case "measured", "partial":
		o.report.CounterStatus = status
		o.report.CounterDeltas = traffic.Deltas
	default:
		o.report.Reason = status
	}
	o.report.EffectiveMTU = &after.MTU
	o.report.Traffic = &traffic
	return &o.report
}

func (o throughputLoadObservation) summary() string {
	s := fmt.Sprintf("Client-window observation %.2fs; local interface counters %s", o.ClientWindowSeconds, o.CounterStatus)
	if o.Traffic == nil && o.EffectiveMTU != nil {
		s += fmt.Sprintf("; effective MTU %d", *o.EffectiveMTU)
	}
	if o.Quality != nil {
		q := o.Quality
		s += fmt.Sprintf("; completed echoes %d/%d", q.PacketsReceived, q.PacketsSent)
		if q.P50RTTMs != nil {
			s += fmt.Sprintf("; sampled RTT p50 %.3f ms", *q.P50RTTMs)
		}
		if q.P95RTTMs != nil {
			s += fmt.Sprintf("; sampled RTT p95 %.3f ms", *q.P95RTTMs)
		}
		if q.PacketLossPct != nil {
			s += fmt.Sprintf("; sampled ICMP loss %.1f%%", *q.PacketLossPct)
		}
		if q.Reason != "" {
			s += "; quality reason=" + string(q.Reason)
		}
	}
	if d := o.CounterDeltas; o.Traffic == nil && d != nil {
		if d.RXDropped != nil {
			s += fmt.Sprintf("; RX drops +%d", *d.RXDropped)
		}
		if d.TXDropped != nil {
			s += fmt.Sprintf("; TX drops +%d", *d.TXDropped)
		}
	}
	if o.Reason != "" {
		s += "; reason=" + o.Reason
	}
	return s + "."
}
