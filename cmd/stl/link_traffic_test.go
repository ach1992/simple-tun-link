package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type trafficTestBackend struct {
	*readGREDiagnosticBackend
}

func (b *trafficTestBackend) ObserveLocalActivation(_ context.Context, l domain.Link, claims []domain.ResourceClaim) (backend.LocalActivation, error) {
	if b.err != nil {
		return backend.LocalActivation{}, b.err
	}
	if err := linux.RequireOwned(l.ID, domain.ResourceClaim{Kind: domain.ResourceInterface, Key: b.state.Interface}, claims); err != nil {
		return backend.LocalActivation{}, err
	}
	return backend.LocalActivation{State: "up", IfIndex: b.state.IfIndex}, nil
}

type passiveTrafficRunner struct {
	link      domain.Link
	iface     string
	mode      string
	snapshots int
	qdiscs    int
	probes    int
	captured  chan struct{}
}

func (r *passiveTrafficRunner) Run(_ context.Context, name string, args ...string) (linux.CommandResult, error) {
	cmd := name + " " + strings.Join(args, " ")
	index := 77
	stats := ""
	if r.mode == "replaced" && r.snapshots >= 2 {
		index++
	}
	switch cmd {
	case "ip -4 -json -statistics address show dev " + r.iface:
		r.snapshots++
		if r.mode == "unavailable" {
			return linux.CommandResult{}, errors.New("secret private command error")
		}
		if r.mode == "replaced" && r.snapshots >= 2 {
			index = 78
		}
		n := r.snapshots * 100
		if r.mode == "repeat" {
			// Distinct deltas in consecutive windows expose a reused baseline
			// or stale result, independently of real elapsed-time jitter.
			n = r.snapshots * r.snapshots * 100
		}
		if r.mode == "zero" {
			n = 100
		}
		if r.mode == "reset" && r.snapshots >= 2 {
			n = 1
		}
		stats = fmt.Sprintf(`,"stats64":{"rx":{"bytes":%d,"packets":%d,"dropped":0,"errors":0},"tx":{"bytes":%d,"packets":%d,"dropped":%d,"errors":0}},"txqlen":0`, n, n, 2*n, n, n/100)
		if r.mode == "partial" {
			stats = fmt.Sprintf(`,"stats64":{"rx":{"bytes":%d,"packets":%d,"dropped":0},"tx":{"packets":%d,"dropped":0}}`, n, n, n)
		}
	case "ip -4 -json address show dev " + r.iface:
		// Additional queue identity check, not a counter sample.
		if r.mode == "ancillary_error" {
			return linux.CommandResult{}, errors.New("private command error")
		}
		if r.mode == "ancillary_conflict" {
			index++
		}
	case "ip -4 -json route get " + r.link.Addresses.Peer.Addr().String() + " from " + r.link.Addresses.Local.Addr().String():
		if r.mode == "bad_route" {
			return linux.CommandResult{Stdout: []byte(`[{"dev":"foreign0","from":"192.0.2.1"}]`)}, nil
		}
		if r.captured != nil && r.qdiscs == 1 {
			select {
			case r.captured <- struct{}{}:
			default:
			}
		}
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"dev":%q,"from":%q}]`, r.iface, r.link.Addresses.Local.Addr().String()))}, nil
	case "tc -s -j qdisc show dev " + r.iface:
		r.qdiscs++
		if r.mode == "no_tc" {
			return linux.CommandResult{}, errors.New("tool unavailable")
		}
		return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"kind":"fq_codel","handle":"1:","root":true,"drops":%d,"backlog":0,"qlen":0}]`, r.qdiscs))}, nil
	default:
		r.probes++
		return linux.CommandResult{}, errors.New("unexpected command")
	}
	return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"ifalias":"original","mtu":1400,"flags":["UP"],"addr_info":[{"family":"inet","local":%q,"prefixlen":%d}]%s}]`, index, r.iface, r.link.Addresses.Local.Addr().String(), r.link.Addresses.Local.Bits(), stats))}, nil
}
func trafficFixture(t *testing.T, mode string) (domain.Link, *runtimeOptions, *passiveTrafficRunner, *state.FileStore) {
	t.Helper()
	root, link, inspector, read := fixtureDiagnose(t)
	store := state.NewFileStore(root)
	if err := store.Update(t.Context(), func(s *state.Snapshot) error {
		record, _ := s.Find(link.ID)
		record.OwnedResources = []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: read.name}}
		s.Upsert(record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := &passiveTrafficRunner{link: link, iface: read.name, mode: mode}
	opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{&trafficTestBackend{inspector}}, probeRunner: r}
	return link, opts, r, store
}
func TestTrafficSampleCLIAndJSON(t *testing.T) {
	for _, mode := range []string{"measured", "zero", "partial", "reset", "no_tc", "replaced", "unavailable", "bad_route", "ancillary_error", "ancillary_conflict"} {
		t.Run(mode, func(t *testing.T) {
			link, opts, runner, store := trafficFixture(t, mode)
			before, err := store.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			code, raw, errText := callThroughput([]string{"link", "status", string(link.ID), "--sample", "12ms", "--json"}, opts)
			if errText != "" || strings.Contains(raw, "DO_NOT_EXPOSE") || strings.Contains(raw, "private command error") || strings.Contains(raw, "\x1b[") {
				t.Fatalf("unsafe machine output: %d %s %s", code, raw, errText)
			}
			var r trafficSampleResult
			if err := json.Unmarshal([]byte(raw), &r); err != nil {
				t.Fatal(err)
			}
			if mode == "replaced" || mode == "unavailable" || mode == "bad_route" || mode == "ancillary_conflict" {
				var failure linkReadErrorResponse
				if code == 0 || json.Unmarshal([]byte(raw), &failure) != nil || failure.Error == nil || failure.Error.ReasonCode != "sample_interface_unverified" || strings.Contains(raw, "traffic_observation") {
					t.Fatalf("unverified stats exposed: %d %s", code, raw)
				}
			} else {
				if code != 0 || r.Link.ID != link.ID || r.SchemaVersion != 1 || r.Connectivity != "not_measured" || r.Observation.Scope != "local_private_interface" || r.Observation.ElapsedSeconds == nil || *r.Observation.ElapsedSeconds < .012 {
					t.Fatalf("missing sample: %d %s", code, raw)
				}
				o := r.Observation
				switch mode {
				case "measured", "zero", "no_tc", "ancillary_error":
					if o.Rates == nil || o.Rates.RXBitsPerSecond == nil || o.Rates.TXBitsPerSecond == nil || o.Deltas == nil || o.Totals == nil || o.TXQueuePackets == nil || *o.TXQueuePackets != 0 {
						t.Fatal("missing measured fields")
					}
					if mode == "zero" && (*o.Rates.RXBitsPerSecond != 0 || *o.Rates.TXBitsPerSecond != 0) {
						t.Fatal("zero traffic fabricated")
					}
					if mode == "measured" && (o.Qdisc.Status != "observed" || len(o.Qdisc.Queues) != 1 || o.Qdisc.Queues[0].DropDelta == nil || *o.Qdisc.Queues[0].DropDelta != 1 || len(o.Findings) != 2) {
						t.Fatalf("queue/diagnosis missing: %+v", o)
					}
					if (mode == "no_tc" || mode == "ancillary_error") && o.Qdisc.Status != "unavailable" {
						t.Fatal("missing tc reported as zero queue")
					}
				case "partial":
					if o.RateStatus != "partial" || o.Rates == nil || o.Rates.TXBitsPerSecond != nil || o.Totals.TXErrors != nil || o.TXQueuePackets != nil {
						t.Fatal("unknown fields fabricated")
					}
				case "reset":
					if o.CounterStatus != "interface_counters_reset" || o.Rates != nil || o.Deltas != nil || o.Totals == nil {
						t.Fatal("counter reset misreported")
					}
				}
			}
			after, err := store.Load(t.Context())
			if err != nil || !reflect.DeepEqual(before, after) || runner.probes != 0 {
				t.Fatal("passive observation changed State or emitted a probe")
			}
		})
	}
}

func TestTrafficSampleOrdinaryStatusInvalidDurationAndPaused(t *testing.T) {
	link, opts, r, store := trafficFixture(t, "measured")
	id := string(link.ID)
	code, raw, _ := callThroughput([]string{"link", "status", id, "--json"}, opts)
	if code != 0 || strings.Contains(raw, "traffic_observation") || r.snapshots != 0 || r.qdiscs != 0 {
		t.Fatal("ordinary status started sampling")
	}
	for _, args := range [][]string{{"--sample", "0s", "--json"}, {"--sample", "bad", "--json"}, {"--sample", "--json"}, {"--sample", "2s", "--sample", "3s", "--json"}} {
		code, out, _ := callThroughput(append([]string{"link", "status", id}, args...), opts)
		if code != 2 || !json.Valid([]byte(out)) || r.snapshots != 0 {
			t.Fatalf("invalid sample args accepted: %d %s", code, out)
		}
	}
	if err := store.Update(t.Context(), func(s *state.Snapshot) error {
		record, _ := s.Find(link.ID)
		record.Paused = true
		s.Upsert(record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	code, raw, _ = callThroughput([]string{"link", "status", id, "--sample", "1s", "--json"}, opts)
	var e linkReadErrorResponse
	if code != 1 || json.Unmarshal([]byte(raw), &e) != nil || e.Error == nil || e.Error.ReasonCode != "link_paused" || r.snapshots != 0 {
		t.Fatal("paused sample not rejected with honest reason")
	}
	code, out, errText := callThroughput([]string{"link", "status", id, "--sample", "1s"}, opts)
	if code != 1 || out != "" || !strings.Contains(errText, "intentionally paused") || !strings.Contains(errText, "NEXT CHECK") {
		t.Fatalf("bad human failure: %d %s %s", code, out, errText)
	}
}

func TestTrafficSampleAllowsLifecycleBetweenEndpointsAndRejectsChangedIntent(t *testing.T) {
	link, opts, r, store := trafficFixture(t, "measured")
	r.captured = make(chan struct{}, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := sampleLinkTraffic(ctx, link.ID, time.Second, opts); done <- err }()
	select {
	case <-r.captured:
	case <-ctx.Done():
		t.Fatal("first sample not captured")
	}
	lockCtx, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	release, err := state.NewLockManager(opts.stateRoot).Acquire(lockCtx, []domain.ResourceClaim{{Kind: "stl-link", Key: string(link.ID)}})
	if err != nil {
		t.Fatal("passive wait held lifecycle lock")
	}
	if err := store.Update(lockCtx, func(s *state.Snapshot) error {
		record, _ := s.Find(link.ID)
		record.Desired.DisplayName = "changed-private-name"
		s.Upsert(record)
		return nil
	}); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	err = <-done
	if err == nil || stlerr.Public(err).ReasonCode != "sample_link_changed" {
		t.Fatalf("changed Link accepted: %v", err)
	}
}

func TestTrafficSampleCancellation(t *testing.T) {
	link, opts, r, _ := trafficFixture(t, "measured")
	r.captured = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := sampleLinkTraffic(ctx, link.ID, time.Hour, opts); done <- err }()
	select {
	case <-r.captured:
	case <-time.After(2 * time.Second):
		t.Fatal("no capture")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || stlerr.Public(err).ReasonCode != "sample_interrupted" {
			t.Fatal("cancelled sample did not report interruption")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt the wait")
	}
}

func TestTrafficSampleInteractivePTY(t *testing.T) {
	for _, v := range []struct {
		name  string
		width uint16
		color bool
	}{{"color", 90, true}, {"narrow_no_color", 45, false}} {
		t.Run(v.name, func(t *testing.T) {
			link, opts, r, store := trafficFixture(t, "repeat")
			before, err := store.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("TERM", "xterm-256color")
			t.Setenv("CLICOLOR", "1")
			t.Setenv("STL_NO_CLEAR", "1")
			if v.color {
				old, had := os.LookupEnv("NO_COLOR")
				_ = os.Unsetenv("NO_COLOR")
				t.Cleanup(func() {
					if had {
						_ = os.Setenv("NO_COLOR", old)
					} else {
						_ = os.Unsetenv("NO_COLOR")
					}
				})
			} else {
				t.Setenv("NO_COLOR", "1")
			}
			tty, done := startManageTTY(t, opts, v.width)
			tty.expect("Choose a task:")
			tty.send("3")
			tty.expect("Choose tunnel number:")
			tty.send("1")
			tty.expect("Live traffic")
			tty.expect("Choose an action:")
			tty.send("15")
			tty.expect("Sample duration [3s]")
			tty.send("0s")
			tty.expect("positive duration")
			tty.expect("Sample duration [3s]")
			tty.send("12ms")
			tty.expect("AVERAGE TRAFFIC")
			tty.expect("Receive (RX)")
			tty.expect("Transmit (TX)")
			tty.expect("CHANGES DURING SAMPLE")
			tty.expect("RX 300 / TX 600 bytes")
			tty.expect("Interface drops")
			tty.expect("CUMULATIVE COUNTERS")
			tty.expect("RX 400 / TX 800 bytes")
			tty.expect("TX queue length")
			tty.expect("Qdisc drop change")
			tty.expect("NEXT CHECK")
			tty.expect("Sample traffic")
			tty.expect("S = sample, Enter = back:")
			tty.send("s")
			tty.expect("Sample duration [3s]")
			tty.send("20ms")
			tty.expect("AVERAGE TRAFFIC")
			tty.expect("Receive (RX)")
			tty.expect("Transmit (TX)")
			tty.expect("CHANGES DURING SAMPLE")
			tty.expect("RX 700 / TX 1400 bytes")
			tty.expect("CUMULATIVE COUNTERS")
			tty.expect("RX 1600 / TX 3200 bytes")
			tty.expect("Sample traffic")
			tty.expect("S = sample, Enter = back:")
			// Cancelling a further duration must not read another snapshot.
			tty.send("s")
			tty.expect("Sample duration [3s]")
			tty.send("0")
			tty.expect("Sample traffic")
			tty.expect("S = sample, Enter = back:")
			tty.send("")
			tty.expect("Choose an action:")
			tty.send("0")
			tty.expect("Choose a task:")
			tty.send("8")
			manageTTYDone(t, done, 0)
			if v.color && (!strings.Contains(tty.all, "\x1b["+menuGreen+"m[OK]") || !strings.Contains(tty.all, "\x1b["+menuYellow+"m[WARNING]")) {
				t.Fatalf("semantic color absent: %q", sanitizedMenuTestTranscript(tty.all))
			}
			if !v.color && strings.Contains(tty.all, "\x1b[") {
				t.Fatal("NO_COLOR emitted ANSI")
			}
			after, err := store.Load(t.Context())
			if err != nil || !reflect.DeepEqual(before, after) || r.probes != 0 || strings.Contains(tty.all, link.DisplayName) {
				t.Fatal("interactive sample mutated State, probed peer, or leaked display name")
			}
			if r.snapshots != 4 || r.qdiscs != 4 || strings.Count(tty.all, "AVERAGE TRAFFIC") != 2 {
				t.Fatalf("expected two complete independent windows and no third sample: snapshots=%d queues=%d results=%d",
					r.snapshots, r.qdiscs, strings.Count(tty.all, "AVERAGE TRAFFIC"))
			}
		})
	}
}

func TestTrafficSampleInteractiveCancelPTY(t *testing.T) {
	_, opts, r, store := trafficFixture(t, "measured")
	before, err := store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r.captured = make(chan struct{}, 1)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("STL_NO_CLEAR", "1")
	tty, done := startManageTTY(t, opts, 45)
	tty.expect("Choose a task:")
	tty.send("3")
	tty.expect("Choose tunnel number:")
	tty.send("1")
	tty.expect("Choose an action:")
	tty.send("15")
	tty.expect("Sample duration [3s]")
	tty.send("0")
	tty.expect("Choose an action:")
	tty.send("15")
	tty.expect("Sample duration [3s]")
	tty.send("1h")
	select {
	case <-r.captured:
	case <-time.After(2 * time.Second):
		t.Fatal("sample did not begin")
	}
	// The test attaches a PTY without changing the process's controlling
	// terminal; deliver the real SIGINT that Ctrl+C generates in an
	// attached interactive shell, only after NotifyContext is installed.
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	tty.expect("sample_interrupted")
	tty.expect("S = sample, Enter = back:")
	tty.send("")
	tty.expect("Choose an action:")
	tty.send("0")
	tty.expect("Choose a task:")
	tty.send("8")
	manageTTYDone(t, done, 0)
	after, err := store.Load(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) || r.probes != 0 || strings.Contains(tty.all, "AVERAGE TRAFFIC") {
		t.Fatal("cancelled sample fabricated rates or changed state")
	}
}

func TestTrafficSampleInteractiveFailurePTY(t *testing.T) {
	_, opts, r, store := trafficFixture(t, "replaced")
	before, err := store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("STL_NO_CLEAR", "1")
	tty, done := startManageTTY(t, opts, 60)
	tty.expect("Choose a task:")
	tty.send("3")
	tty.expect("Choose tunnel number:")
	tty.send("1")
	tty.expect("Choose an action:")
	tty.send("1")
	tty.expect("Sample traffic")
	tty.expect("S = sample, Enter = back:")
	tty.send("s")
	tty.expect("Sample duration [3s]")
	tty.send("12ms")
	tty.expect("Traffic sample unavailable")
	tty.expect("sample_interface_unverified")
	tty.expect("NEXT CHECK")
	tty.expect("Sample traffic")
	tty.expect("S = sample, Enter = back:")
	tty.send("")
	tty.expect("Choose an action:")
	tty.send("0")
	tty.expect("Choose a task:")
	tty.send("8")
	manageTTYDone(t, done, 0)
	after, err := store.Load(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) || r.probes != 0 || strings.Contains(tty.all, "AVERAGE TRAFFIC") {
		t.Fatal("failed sample invented rates or changed state")
	}
}
