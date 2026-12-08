package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/linux"
)

func TestQualityDuringRetainsCompletedSamplesOnCancellation(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	p := &thresholdProber{onSize: func(size, n int) (ProbeSample, error) {
		if n == 1 {
			return ProbeSample{Outcome: ProbeReply, RTT: 12 * time.Millisecond}, nil
		}
		stop()
		return ProbeSample{Outcome: ProbeTimeout}, nil
	}}
	q := MeasureQualityDuring(ctx, diagnosticLink(), 1400, p)
	if q.Status != QualityMeasured || q.ProbeCalls != 1 || q.PacketsSent != 1 || q.PacketsReceived != 1 ||
		q.PacketLossPct == nil || *q.PacketLossPct != 0 || q.P95RTTMs == nil || *q.P95RTTMs != 12 {
		t.Fatalf("canceled sample treated as completed: %+v", q)
	}
}

func TestQualityDuringNoCompletedSamplesRemainUnknown(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	p := &thresholdProber{onSize: func(size, n int) (ProbeSample, error) {
		stop()
		return ProbeSample{}, errors.New("test cancellation")
	}}
	q := MeasureQualityDuring(ctx, diagnosticLink(), 1400, p)
	if q.Status != QualityUnavailable || q.PacketLossPct != nil || q.PacketsSent != 0 || q.P95RTTMs != nil || q.Reason != QualityReasonWindowEnded {
		t.Fatalf("canceled sample produced fake measurement: %+v", q)
	}
}

func TestQualityNearestRankWithLoss(t *testing.T) {
	series := qualitySeries{out: QualityResult{Status: QualityUnavailable}}
	for i := 1; i <= 20; i++ {
		series.record(ProbeSample{Outcome: ProbeReply, RTT: time.Duration(i) * time.Millisecond}, false)
	}
	series.record(ProbeSample{Outcome: ProbeTimeout}, false)
	q := series.result()
	if *q.P50RTTMs != 10 || *q.P95RTTMs != 19 || *q.AvgRTTMs != 10.5 || *q.JitterMs != 1 || q.PacketsSent != 21 {
		t.Fatalf("nearest-rank metrics wrong: %+v", q)
	}
}

type statsRunner struct{ stats, route string }

func (r statsRunner) Run(_ context.Context, name string, args ...string) (linux.CommandResult, error) {
	switch strings.Join(append([]string{name}, args...), " ") {
	case "ip -4 -json -statistics address show dev stltest0":
		return linux.CommandResult{Stdout: []byte(r.stats)}, nil
	case "ip -4 -json route get 10.80.20.1 from 10.80.20.0":
		return linux.CommandResult{Stdout: []byte(r.route)}, nil
	default:
		return linux.CommandResult{}, errors.New("unexpected command")
	}
}

func TestInterfaceDeltasDoNotFabricateMissingCountersOrReset(t *testing.T) {
	link := diagnosticLink()
	row := func(index, mtu int, alias, stats string) string {
		return fmt.Sprintf(`[{"ifindex":%d,"ifname":"stltest0","ifalias":%q,"mtu":%d,"flags":["UP"],"addr_info":[{"family":"inet","local":"10.80.20.0","prefixlen":31}],"stats64":%s}]`, index, alias, mtu, stats)
	}
	r := statsRunner{stats: row(7, 1400, "original", `{"rx":{"bytes":100,"packets":10,"dropped":0},"tx":{"bytes":200,"packets":20,"dropped":3}}`),
		route: `[{"dev":"stltest0","from":"10.80.20.0"}]`}
	before, err := ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r)
	if err != nil {
		t.Fatal(err)
	}
	r.stats = row(7, 1400, "original", `{"rx":{"bytes":400,"packets":30,"dropped":0},"tx":{"bytes":500,"packets":45,"dropped":8}}`)
	after, err := ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r)
	if err != nil {
		t.Fatal(err)
	}
	interval := ComparePrivateInterfaceSamples(before, after)
	d, status := interval.CounterDeltas, interval.CounterStatus
	if status != "partial" || *d.RXBytes != 300 || *d.TXPackets != 25 || *d.RXDropped != 0 || *d.TXDropped != 5 || d.RXErrors != nil {
		t.Fatalf("bad counter delta %s %+v", status, d)
	}
	b, _ := json.Marshal(d)
	if strings.Contains(string(b), "rx_errors") || !strings.Contains(string(b), `"rx_dropped":0`) {
		t.Fatalf("unknown vs measured zero misrepresented %s", b)
	}
	for _, v := range []struct {
		sample PrivateInterfaceSample
		reason string
	}{
		{PrivateInterfaceSample{IfIndex: 8, MTU: 1400, Alias: "original"}, "interface_identity_changed"},
		{PrivateInterfaceSample{IfIndex: 7, MTU: 1500, Alias: "original"}, "interface_identity_changed"},
		{PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "replacement"}, "interface_identity_changed"},
		{PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "original", Counters: linux.InterfaceCounters{RXBytes: new(uint64)}}, "interface_counters_reset"},
		{PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "original"}, "interface_counters_unavailable"},
	} {
		interval := ComparePrivateInterfaceSamples(before, v.sample)
		got, reason := interval.CounterDeltas, interval.CounterStatus
		if reason != v.reason || got != (linux.InterfaceCounters{}) {
			t.Fatalf("invalid delta reported: %s %+v", reason, got)
		}
	}
	r.route = `[{"dev":"stltest0","from":"10.80.20.0","gateway":"10.80.20.3"}]`
	if _, err = ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r); err == nil {
		t.Fatal("gateway route accepted")
	}
}

func TestInterfaceIntervalUsesObservationTimeAndPreservesUnknown(t *testing.T) {
	now := time.Now()
	counter := func(n uint64) *uint64 { return &n }
	before := PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "owner", CaptureStart: now, CaptureEnd: now.Add(100 * time.Millisecond),
		Counters: linux.InterfaceCounters{RXBytes: counter(100), TXBytes: counter(200), RXPackets: counter(10), TXPackets: counter(5), RXDropped: counter(0)}}
	after := before
	after.CaptureStart = now.Add(2 * time.Second)
	after.CaptureEnd = now.Add(2100 * time.Millisecond)
	after.Counters = linux.InterfaceCounters{RXBytes: counter(1100), TXBytes: counter(200), RXPackets: counter(30), RXDropped: counter(0)}
	r := ComparePrivateInterfaceSamples(before, after)
	if r.Elapsed != 2*time.Second || r.EarliestElapsed != 1900*time.Millisecond || r.LatestElapsed != 2100*time.Millisecond ||
		r.CounterStatus != "partial" || r.RateStatus != "partial" || r.Rates.RXBitsPerSecond == nil || *r.Rates.RXBitsPerSecond != 4000 ||
		r.Rates.TXBitsPerSecond == nil || *r.Rates.TXBitsPerSecond != 0 || r.Rates.RXPacketsPerSecond == nil || *r.Rates.RXPacketsPerSecond != 10 ||
		r.Rates.TXPacketsPerSecond != nil || r.CounterDeltas.RXDropped == nil || *r.CounterDeltas.RXDropped != 0 {
		t.Fatalf("invalid sample interval: %+v", r)
	}
	after.Counters.TXPackets = counter(25)
	r = ComparePrivateInterfaceSamples(before, after)
	if r.RateStatus != "measured" || r.CounterStatus != "partial" || r.Rates.TXPacketsPerSecond == nil || *r.Rates.TXPacketsPerSecond != 10 {
		t.Fatal("available byte/packet rates depend incorrectly on unavailable error counters")
	}
	after.CaptureStart = before.CaptureEnd.Add(-time.Millisecond)
	r = ComparePrivateInterfaceSamples(before, after)
	if r.RateStatus != "invalid_sample_interval" || r.Rates != (InterfaceRates{}) || r.CounterDeltas.RXBytes == nil {
		t.Fatal("overlapping captures fabricated rates or discarded valid deltas")
	}
	after.CaptureStart = now.Add(2 * time.Second)
	after.Counters.RXBytes = counter(99)
	r = ComparePrivateInterfaceSamples(before, after)
	if r.CounterStatus != "interface_counters_reset" || r.RateStatus != "interface_counters_reset" || r.Rates != (InterfaceRates{}) || r.CounterDeltas != (linux.InterfaceCounters{}) {
		t.Fatal("counter reset fabricated measurement")
	}
	after.IfIndex++
	r = ComparePrivateInterfaceSamples(before, after)
	if r.CounterStatus != "interface_identity_changed" || r.Rates != (InterfaceRates{}) {
		t.Fatal("changed interface fabricated measurement")
	}
}

func TestPrivateInterfaceCaptureWindowAndTXQueue(t *testing.T) {
	link := diagnosticLink()
	r := statsRunner{stats: `[{"ifindex":7,"ifname":"stltest0","ifalias":"owner","mtu":1400,"txqlen":0,"flags":["UP"],"addr_info":[{"family":"inet","local":"10.80.20.0","prefixlen":31}],"stats64":{"rx":{"bytes":0},"tx":{"bytes":1}}}]`,
		route: `[{"dev":"stltest0","from":"10.80.20.0"}]`}
	start := time.Now()
	s, err := ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r)
	if err != nil || s.CaptureStart.Before(start) || s.CaptureEnd.Before(s.CaptureStart) || s.CaptureEnd.After(time.Now()) || s.TXQueuePackets == nil || *s.TXQueuePackets != 0 {
		t.Fatalf("capture window or measured zero queue invalid: %+v %v", s, err)
	}
	for _, optional := range []string{"", `"txqlen":null,`, `"txqlen":-1,`, `"txqlen":"unknown",`} {
		without := r
		without.stats = strings.Replace(r.stats, `"txqlen":0,`, optional, 1)
		s, err = ReadPrivateInterfaceSample(context.Background(), link, "stltest0", without)
		if err != nil || s.TXQueuePackets != nil || s.Counters.RXBytes == nil || *s.Counters.RXBytes != 0 {
			t.Fatal("invalid optional queue corrupted valid counters or became zero")
		}
	}
}
