package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestMASQUETXQueueCLI(t *testing.T) {
	f := newMenuMASQUEFixture(t, false)
	id := string(f.id)
	ctx := context.Background()
	run := func(args ...string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := runWithRuntime(append([]string{"link"}, args...), &out, &errOut, f.options)
		return code, out.String() + errOut.String()
	}
	load := func() state.Snapshot {
		t.Helper()
		s, err := f.store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	original := load()
	priorHost := f.host.observed
	for _, args := range [][]string{
		{"set-tx-queue", id, "12", "--json"},
		{"set-tx-queue", id, "-1", "--confirm", id, "--json"},
		{"set-tx-queue", id, "4294967296", "--confirm", id, "--json"},
		{"set-tx-queue", id, "10", "--confirm", string(f.unrelatedID), "--json"},
		{"set-tx-queue", id, "10", "--preview", "--allow-dependent", "--json"},
		{"set-tx-queue", id, "10", "--confirm", id, "--json", "--json"},
	} {
		if code, raw := run(args...); code != 2 {
			t.Fatalf("invalid command admitted: %v %d %s", args, code, raw)
		}
	}
	if code, _ := run("set-tx-queue", string(f.unrelatedID), "10", "--preview", "--json"); code != 4 {
		t.Fatal("unqualified adapter admitted")
	}
	pcode, praw := run("set-tx-queue", id, "4294967295", "--preview", "--json")
	var p txQueuePreview
	if pcode != 0 || json.Unmarshal([]byte(praw), &p) != nil || p.Current.Saved.Managed || p.Requested.Packets != ^uint32(0) || p.Impact != "may_recreate" || p.Current.EffectivePackets == nil {
		t.Fatalf("read-only preview: %d %s", pcode, praw)
	}
	if !reflect.DeepEqual(original, load()) || f.host.observed != priorHost {
		t.Fatal("preview or invalid input mutated original")
	}
	edit := func(raw, stateName string, changed, intentChanged bool) {
		t.Helper()
		code, body := run("set-tx-queue", id, raw, "--confirm", id, "--json")
		var result lifecycleResultResponse
		policy, err := parseTXQueuePolicy(raw)
		if err != nil || code != 0 || json.Unmarshal([]byte(body), &result) != nil || result.TXQueuePolicy == nil || *result.TXQueuePolicy != policy || result.DesiredChanged == nil || *result.DesiredChanged != intentChanged || result.Changed != changed || result.DesiredLifecycle != stateName {
			t.Fatalf("edit: %d %s", code, body)
		}
		record, _ := load().Find(f.id)
		if record.Desired.TXQueue != policy {
			t.Fatal("edit did not persist requested local policy")
		}
	}
	status := func(want string, known bool, value uint32) {
		t.Helper()
		code, body := run("status", id, "--json")
		var s linkStatusResponse
		if code != 0 || json.Unmarshal([]byte(body), &s) != nil || s.TXQueue == nil || s.TXQueue.State != want || (s.TXQueue.EffectivePackets != nil) != known || known && *s.TXQueue.EffectivePackets != value || s.Connectivity != "not_measured" {
			t.Fatalf("status: %d %s", code, body)
		}
	}
	edit("0", "active", true, true)
	status("matched", true, 0)
	edit("0", "active", false, false)
	f.host.observed.TXQueuePackets = 15
	status("drift", true, 15)
	f.host.observed.TXQueueKnown = false
	status("unknown", false, 0)
	edit("0", "active", true, false)
	status("matched", true, 0)
	if code, raw := run("pause", id, "--confirm", id, "--json"); code != 0 {
		t.Fatal(raw)
	}
	edit("123", "paused", false, true)
	status("unknown", false, 0)
	if code, raw := run("resume", id, "--confirm", id, "--json"); code != 0 {
		t.Fatal(raw)
	}
	status("matched", true, 123)
	edit("unmanaged", "active", true, true)
	status("unmanaged", true, 0)
	after := load()
	o, _ := original.Find(f.id)
	a, _ := after.Find(f.id)
	b, _ := original.Find(f.unrelatedID)
	c, _ := after.Find(f.unrelatedID)
	if a.Desired != o.Desired || !slices.Equal(a.OwnedResources, o.OwnedResources) || !reflect.DeepEqual(b, c) || f.retirement.calls != 0 {
		t.Fatal("queue edit disturbed original material or unrelated Link")
	}
}

func TestMASQUETXQueuePreviewDependentAdmission(t *testing.T) {
	f := newMenuMASQUEFixture(t, false)
	ctx := context.Background()
	if err := f.store.Update(ctx, func(s *state.Snapshot) error {
		parent, _ := s.Find(f.id)
		child, _ := s.Find(f.unrelatedID)
		child.Desired.Underlay.Local = parent.Desired.Addresses.Local.Addr()
		s.Upsert(child)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	id := string(f.id)
	run := func(args ...string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := runWithRuntime(append([]string{"link", "set-tx-queue", id, "120"}, args...), &out, &errOut, f.options)
		return code, out.String() + errOut.String()
	}
	code, raw := run("--preview", "--json")
	var p txQueuePreview
	if code != 0 || json.Unmarshal([]byte(raw), &p) != nil || !slices.Equal(p.DependentLinks, []domain.LinkID{f.unrelatedID}) {
		t.Fatalf("missing dependent preview: %d %s", code, raw)
	}
	before := f.host.observed
	if code, raw = run("--confirm", id, "--json"); code == 0 || f.host.observed != before {
		t.Fatalf("unacknowledged disruption: %d %s", code, raw)
	}
	if code, raw = run("--confirm", id, "--allow-dependent", "--json"); code != 0 {
		t.Fatalf("confirmed disruption: %d %s", code, raw)
	}
}
