package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Verify the actual machine-facing error, not just Engine's internal code.
func TestProviderGuardCLIExactNoEffect(t *testing.T) {
	root := t.TempDir()
	b := newLifecycleFake()
	link, raw := makeLifecycleDesired(t, "a", "10.70.20.0/31")
	sibling, siblingRaw := makeLifecycleDesired(t, "b", "10.70.21.0/31")
	call := func(input string, args ...string) lifecycleResultResponse {
		t.Helper()
		code, out, stderr := runLifecycleTest(t, root, b, append(append([]string{"link"}, args...), "--json"), input)
		var got lifecycleResultResponse
		if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &got) != nil ||
			got.ProviderIdentity == (state.ProviderIdentity{}) || got.ProviderIdentity.Validate() != nil {
			t.Fatalf("unexpected successful lifecycle response: %d %s %s", code, out, stderr)
		}
		return got
	}
	first := call(raw, "ensure", "--stdin", "--expected-absent")
	call(siblingRaw, "ensure", "--stdin", "--expected-absent")
	id := string(link.ID)
	guard := []string{"--expected-revision", first.ProviderIdentity.Revision, "--expected-incarnation", first.ProviderIdentity.Incarnation}
	paused := call("", append([]string{"pause", id, "--confirm", id}, guard...)...)
	if paused.ProviderIdentity.Incarnation != first.ProviderIdentity.Incarnation || paused.ProviderIdentity.Revision == first.ProviderIdentity.Revision {
		t.Fatal("pause did not publish fresh saved revision")
	}
	store := state.NewFileStore(root)
	before, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	applies := len(b.applies)
	for _, tc := range []struct {
		args  []string
		input string
	}{
		{[]string{"ensure", "--stdin"}, raw},
		{[]string{"repair", id, "--confirm", id}, ""},
		{[]string{"remove", id, "--confirm", id}, ""},
		{[]string{"pause", id, "--confirm", id}, ""},
		{[]string{"resume", id, "--confirm", id}, ""},
		{[]string{"restart", id, "--confirm", id}, ""},
		{[]string{"set-mtu", id, "1300", "--confirm", id}, ""},
		{[]string{"set-tx-queue", id, "257", "--confirm", id}, ""},
	} {
		args := append(append([]string{"link"}, tc.args...), guard...)
		code, out, stderr := runLifecycleTest(t, root, b, append(args, "--json"), tc.input)
		var failure lifecycleFailureResponse
		if code != 1 || stderr != "" || json.Unmarshal([]byte(out), &failure) != nil ||
			failure.Error == nil || failure.Error.Code != stlerr.CodeConflict ||
			failure.Error.ReasonCode != "saved_link_precondition_failed" || failure.Error.ObjectID != id ||
			failure.Error.Evidence == nil || *failure.Error.Evidence != *preflightEvidence() ||
			failure.PartialResult != nil || strings.Contains(out, "DO_NOT_EXPOSE") {
			t.Fatalf("%s failed machine precondition contract: %d %s %s", tc.args[0], code, out, stderr)
		}
	}
	after, err := store.Load(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) || len(b.applies) != applies || !b.down[link.ID] || !b.present[sibling.ID] {
		t.Fatal("stale machine requests changed local or sibling state")
	}
	resumed := call("", "resume", id, "--confirm", id, "--expected-incarnation", first.ProviderIdentity.Incarnation)
	if resumed.ProviderIdentity.Incarnation != first.ProviderIdentity.Incarnation || resumed.ProviderIdentity.Revision == paused.ProviderIdentity.Revision || resumed.ProviderIdentity.Revision == first.ProviderIdentity.Revision {
		t.Fatal("A-B-A reused revision or changed incarnation")
	}
	// The exact machine dependent-set check has to remain meaningful when
	// the caller has allowed disruption but has not confirmed a new child.
	child, _ := makeLifecycleDesired(t, "c", "10.70.22.0/31")
	child.Underlay.Local = link.Addresses.Local.Addr()
	if err := store.Update(context.Background(), func(s *state.Snapshot) error {
		s.Upsert(state.LinkRecord{Desired: child})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err = store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	applies = len(b.applies)
	args := []string{"link", "pause", id, "--confirm", id, "--expected-dependents", "none", "--allow-dependent"}
	code, out, stderr := runLifecycleTest(t, root, b, append(args, "--json"), "")
	var failure lifecycleFailureResponse
	evidence := *preflightEvidence()
	// The dependent-set guard runs after read-only backend planning,
	// unlike the earlier committed identity precondition.
	evidence.Stage = "plan"
	if code != 1 || stderr != "" || json.Unmarshal([]byte(out), &failure) != nil || failure.Error == nil ||
		failure.Error.Code != stlerr.CodeConflict || failure.Error.ObjectID != id ||
		failure.Error.ReasonCode != "saved_link_preview_changed" || !reflect.DeepEqual(failure.DependentLinks, []domain.LinkID{child.ID}) ||
		failure.Error.Evidence == nil || *failure.Error.Evidence != evidence || failure.PartialResult != nil ||
		len(b.applies) != applies {
		t.Fatalf("changed dependent set did not reject before effect: %d %s %s", code, out, stderr)
	}
	if !strings.Contains(failure.Error.NextStep, "stl link intent "+id+" --json") ||
		!strings.Contains(failure.Error.NextStep, "known_dependent_links") ||
		strings.Contains(failure.Error.NextStep, "My tunnels") {
		t.Fatalf("changed dependent set requires interactive navigation: %s", failure.Error.NextStep)
	}
	code, out, stderr = runLifecycleTest(t, root, b, []string{"link", "intent", id, "--json"}, "")
	var intent linkIntentResponse
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &intent) != nil || intent.Link == nil ||
		intent.Link.ProviderIdentity != resumed.ProviderIdentity ||
		!reflect.DeepEqual(intent.KnownDependents, failure.DependentLinks) {
		t.Fatalf("machine recovery could not refresh exact saved identity and dependents: %d %s %s", code, out, stderr)
	}
	code, out, stderr = runLifecycleTest(t, root, b, args, "")
	if code != 1 || out != "" || !strings.Contains(stderr, "Return to My tunnels and review the latest saved settings before confirming again.") {
		t.Fatalf("existing human preview guidance changed: %d %s %s", code, out, stderr)
	}
	after, err = store.Load(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) || len(b.applies) != applies || b.down[link.ID] || !b.present[sibling.ID] {
		t.Fatal("changed dependent set or read-only recovery altered State or host")
	}
}

// A missing saved record during runtime selection must reach the same
// locked provider guard as an existing record. No backend is authorized
// by the initial absent lookup, even if a concurrent Link later appears.
func TestProviderGuardMissingSavedRuntime(t *testing.T) {
	root := t.TempDir()
	b := newLifecycleFake()
	link, raw := makeLifecycleDesired(t, "d", "10.71.20.0/31")
	code, out, stderr := runLifecycleTest(t, root, b, []string{"link", "ensure", "--stdin", "--json"}, raw)
	var original lifecycleResultResponse
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &original) != nil {
		t.Fatal("cannot create test Link")
	}
	id := string(link.ID)
	code, out, stderr = runLifecycleTest(t, root, b, []string{"link", "remove", id, "--confirm", id, "--json"}, "")
	if code != 0 || stderr != "" {
		t.Fatal("cannot remove test Link", out, stderr)
	}
	guard := &app.SavedPrecondition{LinkID: link.ID, Incarnation: original.ProviderIdentity.Incarnation, Revision: original.ProviderIdentity.Revision}
	if _, err := savedRuntimeOptionsForState(root, link.ID); !errors.Is(err, state.ErrNotFound) {
		t.Fatal("ordinary missing runtime behavior changed", err)
	}
	opts, err := savedRuntimeOptionsForState(root, link.ID, guard)
	if err != nil || len(opts.backends) != 0 {
		t.Fatal("guarded missing runtime selected a mutation backend", err)
	}
	store := state.NewFileStore(root)
	before, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"repair", "remove", "pause", "resume", "restart", "set-mtu", "set-tx-queue"} {
		args := []string{op, id}
		switch op {
		case "set-mtu":
			args = append(args, "1300")
		case "set-tx-queue":
			args = append(args, "257")
		}
		args = append(args, "--confirm", id, "--expected-revision", guard.Revision, "--expected-incarnation", guard.Incarnation, "--json")
		var stdout, stderr bytes.Buffer
		code := linkLifecycleCommand(args, strings.NewReader(""), &stdout, &stderr, opts)
		var failure lifecycleFailureResponse
		if code != 1 || stderr.Len() != 0 || json.Unmarshal(stdout.Bytes(), &failure) != nil || failure.Error == nil ||
			failure.Error.ReasonCode != "saved_link_precondition_failed" || failure.Error.ObjectID != id ||
			failure.Error.Evidence == nil || *failure.Error.Evidence != *preflightEvidence() || failure.PartialResult != nil {
			t.Fatalf("%s missing record guard lost: %d %s %s", op, code, stdout.String(), stderr.String())
		}
	}
	after, err := store.Load(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("missing record guard changed State")
	}
	// Re-create after the first absence observation. The stale runtime
	// carries no backend; canonical state still rejects the old identity.
	code, out, stderr = runLifecycleTest(t, root, b, []string{"link", "ensure", "--stdin", "--json"}, raw)
	if code != 0 || stderr != "" {
		t.Fatal("cannot recreate fixture", out, stderr)
	}
	before, err = store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderrBuffer bytes.Buffer
	code = linkLifecycleCommand([]string{"remove", id, "--confirm", id, "--expected-incarnation", guard.Incarnation, "--json"}, nil, &stdout, &stderrBuffer, opts)
	var failure lifecycleFailureResponse
	if code != 1 || json.Unmarshal(stdout.Bytes(), &failure) != nil || failure.Error == nil || failure.Error.ReasonCode != "saved_link_precondition_failed" {
		t.Fatal("missing runtime race did not recheck identity", stdout.String())
	}
	after, err = store.Load(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) || !b.present[link.ID] {
		t.Fatal("recreated Link changed")
	}
}
