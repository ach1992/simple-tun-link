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

type queueTestRunner struct {
	statsRunner
	queues          string
	index           int
	queueErr        error
	identityErr     error
	identityJSON    string
	identityTimeout bool
	routeErr        error
}

func (r queueTestRunner) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	switch cmd {
	case "tc -s -j qdisc show dev stltest0":
		return linux.CommandResult{Stdout: []byte(r.queues)}, r.queueErr
	case "ip -4 -json route get 10.80.20.1 from 10.80.20.0":
		if r.routeErr != nil {
			return linux.CommandResult{}, r.routeErr
		}
	case "ip -4 -json address show dev stltest0":
		if r.identityTimeout {
			<-ctx.Done()
			return linux.CommandResult{}, ctx.Err()
		}
		if r.identityErr != nil {
			return linux.CommandResult{}, r.identityErr
		}
		if r.identityJSON != "" {
			return linux.CommandResult{Stdout: []byte(r.identityJSON)}, nil
		}
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":"stltest0","ifalias":"owner","mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":"10.80.20.0","prefixlen":31}]}]`, r.index))}, nil
	}
	return r.statsRunner.Run(ctx, name, args...)
}

func TestQueueObservationDoesNotSumHierarchyOrExposeOptions(t *testing.T) {
	ctx := context.Background()
	link := diagnosticLink()
	r := queueTestRunner{index: 7, statsRunner: statsRunner{route: `[{"dev":"stltest0","from":"10.80.20.0"}]`}}
	s := PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "owner"}
	r.queues = `[{"kind":"htb","handle":"1:","root":true,"drops":9,"backlog":300,"qlen":2,"options":{"secret":"DO_NOT_EXPOSE"}},{"kind":"fq_codel","handle":"10:","parent":"1:1","drops":5,"backlog":300,"qlen":2},{"kind":"pfifo","handle":"20:","parent":"1:2","drops":0}]`
	before, err := ReadOptionalPrivateQueues(ctx, link, "stltest0", r, s)
	if err != nil || before.Status != "observed" || len(before.Queues) != 3 {
		t.Fatalf("missing qdisc evidence: %+v %v", before, err)
	}
	r.queues = `[{"kind":"fq_codel","handle":"10:","parent":"1:1","drops":8,"backlog":0,"qlen":0},{"kind":"htb","handle":"1:","root":true,"drops":12,"backlog":0,"qlen":0},{"kind":"pfifo","handle":"20:","parent":"1:3","drops":1}]`
	after, err := ReadOptionalPrivateQueues(ctx, link, "stltest0", r, s)
	if err != nil {
		t.Fatal(err)
	}
	d := compareQueueSnapshots(before, after)
	if len(d.Queues) != 3 || d.PreviousObservedAt == nil || d.Queues[0].DropDelta == nil || *d.Queues[0].DropDelta != 3 ||
		d.Queues[1].DropDelta == nil || *d.Queues[1].DropDelta != 3 || d.Queues[2].DropDelta != nil ||
		d.Queues[0].QueuedPackets == nil || *d.Queues[0].QueuedPackets != 0 || d.Queues[2].QueuedPackets != nil {
		t.Fatalf("hierarchy/identity/unknown incorrect: %+v", d)
	}
	raw, _ := json.Marshal(before)
	if strings.Contains(string(raw), "DO_NOT_EXPOSE") || strings.Contains(string(raw), "options") {
		t.Fatal("raw qdisc options exposed")
	}
	r.queues = `[{"kind":"htb","handle":"1:","root":true,"drops":1}]`
	reset, err := ReadOptionalPrivateQueues(ctx, link, "stltest0", r, s)
	if err != nil {
		t.Fatal(err)
	}
	q := compareQueueSnapshots(before, reset).Queues[0]
	if q.DropDelta != nil || q.DropDeltaStatus != "reset" {
		t.Fatal("reset reported as delta")
	}
	r.index = 8
	if _, err := ReadOptionalPrivateQueues(ctx, link, "stltest0", r, s); err == nil {
		t.Fatal("queue attributed to replaced interface")
	}
	r.index = 7
	for _, bad := range []string{`null`, `[{"kind":"fq\u001b[31m","handle":"1:"}]`, `[{"kind":"htb","handle":"1:"},{"kind":"htb","handle":"1:"}]`} {
		r.queues = bad
		if q, err := ReadOptionalPrivateQueues(ctx, link, "stltest0", r, s); err != nil || q.Status != "unavailable" {
			t.Fatal("invalid optional queue accepted")
		}
	}
	r.queueErr = errors.New("private command failure")
	if q, err := ReadOptionalPrivateQueues(ctx, link, "stltest0", r, s); err != nil || q.Status != "unavailable" {
		t.Fatal("optional failure invalidated independent counters")
	}
}

func TestOptionalQueueVerificationDistinguishesUnavailableFromConflict(t *testing.T) {
	base := queueTestRunner{index: 7, queues: `[{"kind":"fq_codel","handle":"1:","root":true,"drops":2}]`, statsRunner: statsRunner{route: `[{"dev":"stltest0","from":"10.80.20.0"}]`}}
	sample := PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "owner"}
	valid := `[{"ifindex":7,"ifname":"stltest0","ifalias":"owner","mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":"10.80.20.0","prefixlen":31}]}]`
	for _, tc := range []struct {
		name     string
		alter    func(*queueTestRunner)
		conflict bool
	}{
		{"inventory_error", func(r *queueTestRunner) { r.identityErr = errors.New("inventory failed") }, false},
		{"inventory_timeout", func(r *queueTestRunner) { r.identityTimeout = true }, false},
		{"malformed_inventory", func(r *queueTestRunner) { r.identityJSON = "{" }, false},
		{"incomplete_inventory", func(r *queueTestRunner) { r.identityJSON = `[{"ifname":"stltest0"}]` }, false},
		{"incomplete_inventory_with_changed_index", func(r *queueTestRunner) { r.identityJSON = `[{"ifname":"stltest0","ifindex":8}]` }, true},
		{"route_error", func(r *queueTestRunner) { r.routeErr = errors.New("route read failed") }, false},
		{"index", func(r *queueTestRunner) { r.index = 8 }, true},
		{"index_even_when_route_unavailable", func(r *queueTestRunner) { r.index = 8; r.routeErr = errors.New("route read failed") }, true},
		{"alias", func(r *queueTestRunner) { r.identityJSON = strings.Replace(valid, `"owner"`, `"foreign"`, 1) }, true},
		{"mtu", func(r *queueTestRunner) { r.identityJSON = strings.Replace(valid, `1400`, `1300`, 1) }, true},
		{"address", func(r *queueTestRunner) { r.identityJSON = strings.Replace(valid, `10.80.20.0`, `10.80.20.4`, 1) }, true},
		{"down", func(r *queueTestRunner) { r.identityJSON = strings.Replace(valid, `["UP"]`, `[]`, 1) }, true},
		{"route", func(r *queueTestRunner) { r.route = `[{"dev":"foreign0","from":"10.80.20.0"}]` }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.alter(&r)
			ctx := t.Context()
			if r.identityTimeout {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			q, err := ReadOptionalPrivateQueues(ctx, diagnosticLink(), "stltest0", r, sample)
			if q.Status != "unavailable" || len(q.Queues) != 0 || (err != nil) != tc.conflict {
				t.Fatalf("unexpected ancillary disposition: %+v %v", q, err)
			}
		})
	}
}

func TestTrafficProjectionRetainsTimingAndFindings(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	now := time.Now()
	before := PrivateInterfaceSample{IfIndex: 7, MTU: 1400, Alias: "owner", CaptureStart: now, CaptureEnd: now.Add(time.Millisecond), Counters: linux.InterfaceCounters{RXBytes: u(1000), TXDropped: u(0)}}
	after := before
	after.CaptureStart = now.Add(time.Second)
	after.CaptureEnd = now.Add(time.Second + time.Millisecond)
	after.Counters = linux.InterfaceCounters{RXBytes: u(2000), TXDropped: u(5)}
	r := ProjectPrivateInterfaceTraffic(before, after)
	if r.Rates == nil || r.Rates.RXBitsPerSecond == nil || *r.Rates.RXBitsPerSecond != 8000 || r.Rates.TXBitsPerSecond != nil ||
		r.ElapsedSeconds == nil || *r.ElapsedSeconds != 1 || r.Deltas == nil || *r.Deltas.TXDropped != 5 || len(r.Findings) != 1 || r.Findings[0].Reason != "local_interface_drop_or_error_increase" {
		t.Fatalf("unexpected traffic projection %+v", r)
	}
	after.Counters.RXBytes = u(10)
	r = ProjectPrivateInterfaceTraffic(before, after)
	if r.Deltas != nil || r.Rates != nil || r.Totals == nil || r.EndUTC == nil || len(r.Findings) != 1 || r.Findings[0].Reason != "interface_counters_reset" {
		t.Fatalf("reset lost current evidence or fabricated rates %+v", r)
	}
	after.IfIndex++
	r = ProjectPrivateInterfaceTraffic(before, after)
	if r.Totals != nil || r.Rates != nil || r.MTU != nil || r.CounterStatus != "interface_identity_changed" {
		t.Fatal("foreign sample projected")
	}
}
