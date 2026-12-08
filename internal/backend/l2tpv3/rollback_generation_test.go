package l2tpv3

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestAcknowledgedSessionInspectionFailureRollsBackWithoutSiblingLoss(t *testing.T) {
	for _, query := range []string{"-json address show dev", "-json neigh show dev"} {
		t.Run(query, func(t *testing.T) {
			l := testLink()
			k := newFakeKernel(t, l)
			fw := &fakeFirewall{}
			b := testBackend(t, l, k, fw, fakeCollisions{})
			sibling := l
			sibling.ID = "lnk_9876543210abcdef9876543210abcdef"
			sid, err := identityFor(sibling)
			if err != nil {
				t.Fatal(err)
			}
			st := tunnel{TunnelID: sid.tunnel, PeerTunnel: sid.peerTunnel, Encap: "IP", Local: l.Underlay.Local.String(), Peer: l.Underlay.Peer.String()}
			ss := session{TunnelID: sid.tunnel, PeerTunnelID: sid.peerTunnel, SessionID: sid.session, PeerSessionID: sid.peerSession, Interface: sid.name}
			si := iface{IfIndex: 999, IfName: sid.name, Address: sid.mac}
			k.tunnels, k.sessions, k.otherInterfaces = []tunnel{st}, []session{ss}, []iface{si}
			k.onAddSession = func() { k.failOnce = query }
			reg, err := core.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			engine, err := app.New(reg, state.NewFileStore(root), state.NewLockManager(root))
			if err != nil {
				t.Fatal(err)
			}
			_, err = engine.Ensure(context.Background(), l)
			evidence := stlerr.EvidenceOf(err)
			if err == nil || evidence == nil || evidence.Stage != "apply" || evidence.Rollback != "completed_unverified" || evidence.InitiatingStage != "l2tp_session_verify" || evidence.InitiatingReason == "" {
				t.Fatalf("unexpected failure or compensation evidence: %v %+v", err, evidence)
			}
			if k.ifc != nil || len(k.tunnels) != 1 || k.tunnels[0] != st || len(k.sessions) != 1 || k.sessions[0] != ss ||
				len(k.otherInterfaces) != 1 || k.otherInterfaces[0].IfName != si.IfName || fw.active {
				t.Fatal("failed session leaked resources or removed sibling")
			}
			snap, err := state.NewFileStore(root).Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if _, found := snap.Find(l.ID); found {
				t.Fatal("failed Link committed State")
			}
		})
	}
}

func TestAcknowledgedSessionRollbackVerifiesDeletionAndPreservesChangedGeneration(t *testing.T) {
	for _, mode := range []string{"success", "delete-ack-lost", "delete-ack-no-effect", "foreign-mac", "already-deleted"} {
		t.Run(mode, func(t *testing.T) {
			l := testLink()
			k := newFakeKernel(t, l)
			b := testBackend(t, l, k, &fakeFirewall{}, fakeCollisions{})
			k.onAddSession = func() { k.failOnce = "-json neigh show dev" }
			_, undo, err := exercise(t, b, core.Request{Operation: core.OperationEnsure, Link: l})
			if err == nil || undo == nil {
				t.Fatal("missing staged failure")
			}
			switch mode {
			case "delete-ack-lost":
				k.failAfter = "l2tp del session"
			case "delete-ack-no-effect":
				k.skipSessionDelete = true
			case "foreign-mac":
				k.ifc.Address = "02:99:88:77:66:55"
			case "already-deleted":
				k.ifc, k.sessions = nil, nil
			}
			before := len(k.calls)
			err = undo(context.Background())
			if mode == "delete-ack-no-effect" || mode == "foreign-mac" {
				if !errors.Is(err, core.ErrIndeterminateHostEffect) || k.ifc == nil || len(k.sessions) != 1 || len(k.tunnels) != 1 {
					t.Fatalf("unknown result not preserved: %v", err)
				}
				for _, call := range k.calls[before:] {
					if strings.HasPrefix(call, "l2tp del tunnel ") || mode == "foreign-mac" && strings.HasPrefix(call, "l2tp del session ") {
						t.Fatalf("unverified resource deleted: %s", call)
					}
				}
			} else {
				if err != nil || k.ifc != nil || len(k.sessions) != 0 || len(k.tunnels) != 0 {
					t.Fatalf("known creation not fully compensated: %v", err)
				}
				if err := undo(context.Background()); err != nil {
					t.Fatalf("repeat cleanup not idempotent: %v", err)
				}
			}
		})
	}
}

func TestFailedRemoveReconstructionCompensatesItsOwnPartialGeneration(t *testing.T) {
	l, b, k, fw, owned := committedFixture(t)
	_, undo, err := exercise(t, b, core.Request{Operation: core.OperationRemove, Link: l, Prior: &l, OwnedResources: owned})
	if err != nil || undo == nil {
		t.Fatalf("remove fixture failed: %v", err)
	}
	k.onAddSession = func() { k.failOnce = "-json address show dev" }
	err = undo(context.Background())
	if !errors.Is(err, core.ErrIndeterminateHostEffect) {
		t.Fatalf("failed restoration must stay incomplete: %v", err)
	}
	if k.ifc != nil || len(k.sessions) != 0 || len(k.tunnels) != 0 || !fw.active {
		t.Fatal("failed reconstruction leaked a new partial generation or lost firewall compensation")
	}
}
