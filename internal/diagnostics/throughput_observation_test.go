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
	case "ip -4 -json route get 10.80.20.1":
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
		route: `[{"dev":"stltest0","prefsrc":"10.80.20.0"}]`}
	before, err := ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r)
	if err != nil {
		t.Fatal(err)
	}
	r.stats = row(7, 1400, "original", `{"rx":{"bytes":400,"packets":30,"dropped":0},"tx":{"bytes":500,"packets":45,"dropped":8}}`)
	after, err := ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r)
	if err != nil {
		t.Fatal(err)
	}
	d, status := ComparePrivateInterfaceSamples(before, after)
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
		{PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "original", Counters: InterfaceCounters{RXBytes: new(uint64)}}, "interface_counters_reset"},
		{PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "original"}, "interface_counters_unavailable"},
	} {
		got, reason := ComparePrivateInterfaceSamples(before, v.sample)
		if reason != v.reason || got != (InterfaceCounters{}) {
			t.Fatalf("invalid delta reported: %s %+v", reason, got)
		}
	}
	r.route = `[{"dev":"stltest0","prefsrc":"10.80.20.0","gateway":"10.80.20.3"}]`
	if _, err = ReadPrivateInterfaceSample(context.Background(), link, "stltest0", r); err == nil {
		t.Fatal("gateway route accepted")
	}
}
