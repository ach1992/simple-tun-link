package l2tpv3

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func activationRequest(l domain.Link, owned []domain.ResourceClaim, action string) core.Request {
	r := core.Request{Link: l, Prior: &l, OwnedResources: owned, Operation: core.OperationEnsure}
	switch action {
	case "pause":
		r.Operation = core.OperationPause
	case "resume":
		r.ResumePaused = true
	case "restart":
		r.RestartLocal = true
	case "remove":
		r.Operation = core.OperationRemove
	}
	return r
}

func assertActivation(t *testing.T, b *Backend, l domain.Link, owned []domain.ResourceClaim, state string, ix int) {
	t.Helper()
	got, err := b.ObserveLocalActivation(context.Background(), l, owned)
	if err != nil || got.State != state || got.IfIndex != ix {
		t.Fatalf("activation: %+v %v; want %s/%d", got, err, state, ix)
	}
}

func TestLocalActivationReconcilesFlushedNeighbor(t *testing.T) {
	l, b, k, fw, owned := committedFixture(t)
	ix := k.ifc.IfIndex
	pause := activationRequest(l, owned, "pause")
	resume := activationRequest(l, owned, "resume")
	restart := activationRequest(l, owned, "restart")
	originalT, originalS := slices.Clone(k.tunnels), slices.Clone(k.sessions)
	originalRoutes := b.routes
	b.routes = disconnectedL2TPRoutes{}
	if _, _, err := exercise(t, b, pause); err != nil {
		t.Fatal(err)
	}
	assertActivation(t, b, l, owned, "down", ix)
	if len(k.neigh) != 0 || !fw.active {
		t.Fatal("pause lost firewall or did not model neighbor flush")
	}
	if p, _, err := exercise(t, b, pause); err != nil || !p.Empty() {
		t.Fatalf("repeated pause: %v", err)
	}
	b.routes = originalRoutes
	if _, _, err := exercise(t, b, resume); err != nil {
		t.Fatal(err)
	}
	assertActivation(t, b, l, owned, "up", ix)
	if p, _, err := exercise(t, b, resume); err != nil || !p.Empty() {
		t.Fatalf("repeated resume: %v", err)
	}
	if _, _, err := exercise(t, b, restart); err != nil {
		t.Fatal(err)
	}
	assertActivation(t, b, l, owned, "up", ix)
	if !slices.Equal(k.tunnels, originalT) || !slices.Equal(k.sessions, originalS) || !slices.Equal(k.adminWrites, []bool{true, false, true, false, true}) {
		t.Fatalf("unexpected reconstruction or admin writes: %v", k.adminWrites)
	}
}

func TestLocalActivationFaultsPreservePriorIntent(t *testing.T) {
	for _, tc := range []struct {
		action, fault string
		after         bool
	}{
		{"pause", "admin down", false}, {"pause", "admin down", true},
		{"resume", "neighbor add", false}, {"resume", "neighbor add", true},
		{"resume", "admin up", false}, {"resume", "admin up", true},
		{"restart", "admin down", true}, {"restart", "admin up", true},
	} {
		name := tc.action + "/" + tc.fault
		if tc.after {
			name += "/post"
		} else {
			name += "/pre"
		}
		t.Run(name, func(t *testing.T) {
			l, b, k, fw, owned := committedFixture(t)
			ix := k.ifc.IfIndex
			prior := "up"
			if tc.action == "resume" {
				if _, _, err := exercise(t, b, activationRequest(l, owned, "pause")); err != nil {
					t.Fatal(err)
				}
				prior = "down"
			}
			if tc.after {
				k.failAfter = tc.fault
			} else {
				k.fail = tc.fault
			}
			_, undo, err := exercise(t, b, activationRequest(l, owned, tc.action))
			if err == nil || undo == nil {
				t.Fatalf("missing failure or rollback: %v", err)
			}
			k.fail, k.failAfter = "", ""
			if err = undo(context.Background()); err != nil {
				t.Fatal(err)
			}
			assertActivation(t, b, l, owned, prior, ix)
			if !fw.active || len(k.tunnels) != 1 || len(k.sessions) != 1 {
				t.Fatal("activation compensation lost original resources")
			}
		})
	}
}

func TestLocalActivationAbsentAndForeign(t *testing.T) {
	for _, fault := range []string{"", "admin up", "neighbor add"} {
		t.Run("vacant/"+fault, func(t *testing.T) {
			l, b, k, fw, owned := committedFixture(t)
			k.tunnels, k.sessions, k.ifc, k.addr, k.neigh = nil, nil, nil, nil, nil
			assertActivation(t, b, l, owned, "absent", 0)
			if p, _, err := exercise(t, b, activationRequest(l, owned, "pause")); err != nil || !p.Empty() {
				t.Fatalf("absent pause: %v", err)
			}
			k.failAfter = fault
			_, undo, err := exercise(t, b, activationRequest(l, owned, "resume"))
			if fault == "" {
				if err != nil || k.ifc == nil {
					t.Fatalf("absent resume: %v", err)
				}
				assertActivation(t, b, l, owned, "up", k.ifc.IfIndex)
			} else {
				if err == nil || undo == nil {
					t.Fatalf("missing injected failure: %v", err)
				}
				k.failAfter = ""
				if err = undo(context.Background()); err != nil {
					t.Fatal(err)
				}
				assertActivation(t, b, l, owned, "absent", 0)
			}
			if !fw.active {
				t.Fatal("lost committed firewall")
			}
		})
	}
	for _, scenario := range []string{"foreign-neighbor", "foreign-session", "renamed-owner", "incomplete-claim"} {
		t.Run(scenario, func(t *testing.T) {
			l, b, k, fw, owned := committedFixture(t)
			switch scenario {
			case "foreign-neighbor":
				k.neigh = append(k.neigh, neighbor{Dst: "10.253.115.3", LLAddr: "02:00:00:00:00:01", State: json.RawMessage(`["PERMANENT"]`)})
			case "foreign-session":
				k.sessions = append(k.sessions, session{TunnelID: k.id.tunnel, SessionID: k.id.session + 1, Interface: "foreign"})
			case "renamed-owner":
				moved := *k.ifc
				moved.IfName = "renamed"
				k.otherInterfaces = []iface{moved}
				k.ifc = nil
				k.tunnels = nil
				k.sessions = nil
			case "incomplete-claim":
				owned = nil
			}
			writes := len(k.adminWrites)
			if _, _, err := exercise(t, b, activationRequest(l, owned, "pause")); err == nil {
				t.Fatal("ambiguous/foreign state accepted")
			}
			if len(k.adminWrites) != writes || !fw.active {
				t.Fatal("foreign state mutated")
			}
		})
	}
}

func TestPausedRemoveCompensationNeverActivates(t *testing.T) {
	for _, fault := range []string{"l2tp del session", "l2tp del tunnel", "commit"} {
		t.Run(fault, func(t *testing.T) {
			l, b, k, fw, owned := committedFixture(t)
			if _, _, err := exercise(t, b, activationRequest(l, owned, "pause")); err != nil {
				t.Fatal(err)
			}
			original := k.ifc.IfIndex
			writes := len(k.adminWrites)
			if fault != "commit" {
				k.failAfter = fault
			}
			_, undo, err := exercise(t, b, activationRequest(l, owned, "remove"))
			if (err != nil) != (fault != "commit") || undo == nil {
				t.Fatalf("remove: %v", err)
			}
			k.failAfter = ""
			if err = undo(context.Background()); err != nil {
				t.Fatal(err)
			}
			if k.ifc == nil || k.ifc.IfIndex == original || len(k.adminWrites) != writes || len(k.neigh) != 0 || !fw.active {
				t.Fatal("down compensation activated or lost original resources")
			}
			assertActivation(t, b, l, owned, "down", k.ifc.IfIndex)
		})
	}
}
