package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestSavedLifecycleCLISelectsOnlyCommittedLink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	b := newLifecycleFake()
	a, raw := makeLifecycleDesired(t, "a", "10.70.90.0/31")
	id := string(a.ID)
	repair := []string{"link", "repair", id, "--confirm", id, "--json"}
	code, output, _ := runLifecycleTest(t, root, b, repair, "")
	var failure lifecycleFailureResponse
	if code == 0 || json.Unmarshal([]byte(output), &failure) != nil || failure.Error == nil ||
		failure.Error.ReasonCode != "saved_link_not_committed" || len(b.applies) != 0 {
		t.Fatalf("missing repair: %d %s", code, output)
	}
	if code, _, errText := runLifecycleTest(t, root, b, []string{"link", "ensure", "--stdin", "--json"}, raw); code != 0 {
		t.Fatal(errText)
	}
	delete(b.present, a.ID)
	code, output, _ = runLifecycleTest(t, root, b, []string{"link", "repair", id, "--json"}, "")
	if code != 2 || b.present[a.ID] {
		t.Fatalf("unconfirmed repair ran: %d %s", code, output)
	}
	code, output, _ = runLifecycleTest(t, root, b, repair, "")
	var result lifecycleResultResponse
	if code != 0 || json.Unmarshal([]byte(output), &result) != nil || result.Operation != "link_repair" ||
		!result.Changed || result.DesiredChanged != nil || !b.present[a.ID] {
		t.Fatalf("repair: %d %s", code, output)
	}
	for _, rawMTU := range []string{"0", "nonsense", "65536"} {
		code, _, _ = runLifecycleTest(t, root, b, []string{"link", "set-mtu", id, rawMTU, "--confirm", id, "--json"}, "")
		if code != 2 {
			t.Fatalf("invalid MTU admitted: %s", rawMTU)
		}
	}
	code, output, _ = runLifecycleTest(t, root, b, []string{"link", "set-mtu", id, "unmanaged", "--confirm", id, "--json"}, "")
	result = lifecycleResultResponse{}
	if code != 0 || json.Unmarshal([]byte(output), &result) != nil || result.Operation != "link_set_mtu" ||
		result.Changed || result.DesiredChanged == nil || !*result.DesiredChanged || len(b.applies) != 2 {
		t.Fatalf("MTU opt-out: %d %s", code, output)
	}
	s, err := state.NewFileStore(root).Load(context.Background())
	record, exists := s.Find(a.ID)
	a.MTU = domain.MTUPolicy{Mode: domain.MTUUnmanagedExplicit}
	if err != nil || !exists || record.Desired != a {
		t.Fatalf("MTU changed other intent or did not persist: %v", err)
	}
}
