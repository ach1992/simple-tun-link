//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Called only from the existing isolated GRE/MASQUE acceptance fixtures.
// The test generates traffic independently; the status command never probes.
type trafficCaptureSignal struct {
	linux.Runner
	once     sync.Once
	captured chan struct{}
}

func (r *trafficCaptureSignal) Run(ctx context.Context, name string, args ...string) (linux.CommandResult, error) {
	result, err := r.Runner.Run(ctx, name, args...)
	if err == nil && name == "ip" && strings.HasPrefix(strings.Join(args, " "), "-4 -json -statistics address show dev ") {
		r.once.Do(func() { close(r.captured) })
	}
	return result, err
}

func qualifyPassiveTraffic(t *testing.T, opts *runtimeOptions, id domain.LinkID, produce func(context.Context) error) trafficSampleResult {
	t.Helper()
	store := state.NewFileStore(opts.stateRoot)
	before, err := store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := &trafficCaptureSignal{Runner: linux.ExecRunner{}, captured: make(chan struct{})}
	copyOpts := *opts
	copyOpts.probeRunner = r
	type result struct {
		code           int
		stdout, stderr string
	}
	done := make(chan result, 1)
	go func() {
		var out, errs bytes.Buffer
		code := runWithRuntime([]string{"link", "status", string(id), "--sample", "2s", "--json"}, &out, &errs, &copyOpts)
		done <- result{code, out.String(), errs.String()}
	}()
	select {
	case <-r.captured:
	case res := <-done:
		t.Fatalf("sample failed before capture: %+v", res)
	case <-time.After(15 * time.Second):
		t.Fatal("initial real capture timed out")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := produce(ctx); err != nil {
		t.Fatalf("independent fixture traffic: %v", err)
	}
	var res result
	select {
	case res = <-done:
	case <-time.After(16 * time.Second):
		t.Fatal("real sample did not finish")
	}
	var sample trafficSampleResult
	if res.code != 0 || res.stderr != "" || json.Unmarshal([]byte(res.stdout), &sample) != nil {
		t.Fatalf("sample CLI: %+v", res)
	}
	o := sample.Observation
	if sample.Link.ID != id || sample.Connectivity != "not_measured" ||
		o.Deltas == nil || o.Deltas.RXBytes == nil || *o.Deltas.RXBytes == 0 ||
		o.Deltas.TXBytes == nil || *o.Deltas.TXBytes == 0 ||
		o.Rates == nil || o.Rates.RXBitsPerSecond == nil || *o.Rates.RXBitsPerSecond <= 0 ||
		o.Rates.TXBitsPerSecond == nil || *o.Rates.TXBitsPerSecond <= 0 ||
		o.ElapsedSeconds == nil || *o.ElapsedSeconds < 2 ||
		o.Qdisc.Status != "observed" || len(o.Qdisc.Queues) == 0 {
		t.Fatalf("real passive observations incomplete: %s", res.stdout)
	}
	after, err := store.Load(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("passive sample changed saved state")
	}
	t.Logf("STL_PASSIVE_TRAFFIC=PASS rx_bytes=%d tx_bytes=%d elapsed_s=%.3f", *o.Deltas.RXBytes, *o.Deltas.TXBytes, *o.ElapsedSeconds)
	return sample
}
