package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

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
	applies = len(b.applies)
	code, out, stderr := runLifecycleTest(t, root, b, []string{"link", "pause", id, "--confirm", id,
		"--expected-dependents", "none", "--allow-dependent", "--json"}, "")
	var failure lifecycleFailureResponse
	if code != 1 || stderr != "" || json.Unmarshal([]byte(out), &failure) != nil || failure.Error == nil ||
		failure.Error.ReasonCode != "saved_link_preview_changed" || !reflect.DeepEqual(failure.DependentLinks, []domain.LinkID{child.ID}) ||
		failure.Error.Evidence == nil || failure.Error.Evidence.HostMutation != "not_attempted" || len(b.applies) != applies {
		t.Fatalf("changed dependent set did not reject before effect: %d %s %s", code, out, stderr)
	}
}
