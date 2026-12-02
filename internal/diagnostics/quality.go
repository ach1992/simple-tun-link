package diagnostics

import (
	"context"
	"slices"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const (
	DefaultQualitySamples = 5
	MaxQualitySamples     = 10
	normalProbePacketSize = 84 // IPv4 20 + ICMP 8 + default ICMP echo data 56.
	// iputils ping -W 1 needs additional process-exit time to report an
	// unanswered echo. A quality sample must not turn that packet loss into
	// probe_error merely because the ping process outlived its reply window.
	qualityProbeAttemptTimeout = 2 * time.Second
)

type QualityStatus string

const (
	QualityMeasured    QualityStatus = "measured"
	QualityUnavailable QualityStatus = "unavailable"
	QualityPartial     QualityStatus = "partial"
)

type QualityReason string

const (
	QualityReasonNone         QualityReason = ""
	QualityReasonNoProbe      QualityReason = "probe_adapter_unavailable"
	QualityReasonUnsupported  QualityReason = "probe_unsupported"
	QualityReasonNetworkError QualityReason = "probe_network_error"
	QualityReasonProbeError   QualityReason = "probe_error"
	QualityReasonTooLarge     QualityReason = "small_packet_too_large"
	QualityReasonWindowEnded  QualityReason = "observation_window_ended"
)

// NetworkProbeSummary and NetworkProbeNextStep are shared operator guidance
// for an explicit local/network ICMP error, distinct from a missing probe
// facility or a silently unanswered echo.
const NetworkProbeSummary = "ICMP reported a local or network error; reachability measurement is incomplete."
const NetworkProbeNextStep = "Check the selected Link route, local address and interface, peer setup and carrier/handshake; this error alone does not prove all traffic is down."

// QualityResult is intentionally secret-free and distinguishes "no valid RTT"
// from a legitimate zero-millisecond measurement by using nullable metrics.
//
// JitterMs is the mean absolute difference between consecutive SUCCESSFUL
// RTTs, resetting after a failed probe. It is a short diagnostic variation
// estimate, not RFC 3550 RTP jitter.
type QualityResult struct {
	Status          QualityStatus `json:"status"`
	ProbeCalls      int           `json:"probe_calls"`
	PacketsSent     int           `json:"packets_sent"`
	PacketsReceived int           `json:"packets_received"`
	PacketLossPct   *float64      `json:"packet_loss_pct"`
	Reachable       bool          `json:"reachable"`
	MinRTTMs        *float64      `json:"min_rtt_ms"`
	AvgRTTMs        *float64      `json:"avg_rtt_ms"`
	MaxRTTMs        *float64      `json:"max_rtt_ms"`
	P50RTTMs        *float64      `json:"p50_rtt_ms,omitempty"`
	P95RTTMs        *float64      `json:"p95_rtt_ms,omitempty"`
	JitterMs        *float64      `json:"jitter_ms"`
	Reason          QualityReason `json:"reason,omitempty"`
}

// MeasureQuality takes a small number of observational per-Link probes using
// a normal-sized inner IPv4 packet (up to the known selected Link MTU).
// Unsupported/error outcomes do not masquerade as 100% packet loss;
// ordinary ProbeTimeout means an actual attempted probe without a reply.
func MeasureQuality(ctx context.Context, link domain.Link, selectedMTU, count int, prober DFProber) (QualityResult, error) {
	if ctx == nil {
		return QualityResult{}, stlerr.New(stlerr.CodeInvalid, "diagnostics_quality", "", "", "context is required")
	}
	if err := ctx.Err(); err != nil {
		return QualityResult{}, err
	}
	if err := link.Validate(); err != nil {
		return QualityResult{}, stlerr.Wrap(stlerr.CodeInvalid, "diagnostics_quality", "", "", "invalid Link", err)
	}
	if selectedMTU < MinIPv4MTU || selectedMTU > MaxIPv4MTU {
		return QualityResult{}, stlerr.New(stlerr.CodeInvalid, "diagnostics_quality", string(link.ID), string(link.Backend), "invalid Link MTU for quality probing")
	}
	if count == 0 {
		count = DefaultQualitySamples
	}
	if count < 1 || count > MaxQualitySamples {
		return QualityResult{}, stlerr.New(stlerr.CodeInvalid, "diagnostics_quality", string(link.ID), string(link.Backend), "quality sample count exceeds diagnostic limit")
	}
	out := QualityResult{Status: QualityUnavailable}
	if prober == nil {
		out.Reason = QualityReasonNoProbe
		return out, nil
	}
	packetSize := min(normalProbePacketSize, selectedMTU)
	series := qualitySeries{out: out}
	for i := 0; i < count; i++ {
		if err := ctx.Err(); err != nil {
			return QualityResult{}, err
		}
		sample, failed := qualityAttempt(ctx, link, packetSize, prober)
		if err := ctx.Err(); err != nil {
			return QualityResult{}, err
		}
		if !series.record(sample, failed) {
			break
		}
	}
	return series.result(), nil
}

// qualitySeries is shared by short diagnosis and the explicitly requested
// concurrent benchmark observer. Only completed, attributable probes count.
type qualitySeries struct {
	out                      QualityResult
	rtts                     []time.Duration
	sum, jitterSum, previous time.Duration
	hasPrevious              bool
	jitterPairs              int
}

func qualityAttempt(ctx context.Context, link domain.Link, size int, prober DFProber) (ProbeSample, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, qualityProbeAttemptTimeout)
	defer cancel()
	sample, err := prober.Probe(probeCtx, link, size)
	return sample, err != nil || probeCtx.Err() != nil
}

func (s *qualitySeries) record(sample ProbeSample, failed bool) bool {
	s.out.ProbeCalls++
	reason := QualityReasonNone
	switch {
	case failed:
		reason = QualityReasonProbeError
	case sample.Outcome == ProbeNetworkError:
		reason = QualityReasonNetworkError
	case sample.Outcome == ProbeUnsupported:
		reason = QualityReasonUnsupported
	case sample.Outcome == ProbeTooLarge:
		reason = QualityReasonTooLarge
	case sample.Outcome != ProbeReply && sample.Outcome != ProbeTimeout:
		reason = QualityReasonProbeError
	case sample.Outcome == ProbeReply && (sample.RTT < 0 || sample.RTT > qualityProbeAttemptTimeout):
		reason = QualityReasonProbeError
	}
	if reason != QualityReasonNone {
		s.out.Reason = reason
		if s.out.PacketsSent != 0 {
			s.out.Status = QualityPartial
		}
		return false
	}
	s.out.PacketsSent++
	if sample.Outcome == ProbeTimeout {
		s.hasPrevious = false
		return true
	}
	s.out.PacketsReceived++
	s.rtts = append(s.rtts, sample.RTT)
	s.sum += sample.RTT
	if s.hasPrevious {
		delta := sample.RTT - s.previous
		if delta < 0 {
			delta = -delta
		}
		s.jitterSum += delta
		s.jitterPairs++
	}
	s.previous, s.hasPrevious = sample.RTT, true
	return true
}

func (s *qualitySeries) result() QualityResult {
	out := s.out
	if out.PacketsSent > 0 {
		if out.Status != QualityPartial {
			out.Status = QualityMeasured
		}
		loss := float64(out.PacketsSent-out.PacketsReceived) * 100 / float64(out.PacketsSent)
		out.PacketLossPct = &loss
	}
	if len(s.rtts) > 0 {
		out.Reachable = true
		slices.Sort(s.rtts)
		n := len(s.rtts)
		low, high := durationMilliseconds(s.rtts[0]), durationMilliseconds(s.rtts[n-1])
		avg := durationMilliseconds(s.sum) / float64(n)
		// Nearest rank; disclose sample count rather than pretending a
		// small sample gives a stable tail percentile.
		p50, p95 := durationMilliseconds(s.rtts[(n*50+99)/100-1]), durationMilliseconds(s.rtts[(n*95+99)/100-1])
		out.MinRTTMs, out.MaxRTTMs, out.AvgRTTMs = &low, &high, &avg
		out.P50RTTMs, out.P95RTTMs = &p50, &p95
	}
	if s.jitterPairs != 0 {
		jitter := durationMilliseconds(s.jitterSum) / float64(s.jitterPairs)
		out.JitterMs = &jitter
	}
	return out
}

// MeasureQualityDuring samples until the caller closes the observation
// window. Each completed sample uses the existing DF probe and accounting.
// Cancellation of an in-flight sample is not a lost packet. Probe starts
// are separated by at least one second; no backlog or background service.
func MeasureQualityDuring(ctx context.Context, link domain.Link, mtu int, prober DFProber) QualityResult {
	series := qualitySeries{out: QualityResult{Status: QualityUnavailable}}
	if prober == nil || mtu < MinIPv4MTU || mtu > MaxIPv4MTU || link.Validate() != nil {
		series.out.Reason = QualityReasonNoProbe
		return series.result()
	}
	for ctx.Err() == nil {
		start := time.Now()
		sample, failed := qualityAttempt(ctx, link, min(normalProbePacketSize, mtu), prober)
		if ctx.Err() != nil {
			break
		}
		if !series.record(sample, failed) {
			return series.result()
		}
		wait := time.NewTimer(max(0, time.Second-time.Since(start)))
		select {
		case <-ctx.Done():
			wait.Stop()
		case <-wait.C:
		}
	}
	if series.out.PacketsSent == 0 {
		series.out.Reason = QualityReasonWindowEnded
	}
	return series.result()
}

func durationMilliseconds(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}
