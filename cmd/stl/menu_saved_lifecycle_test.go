//go:build linux

package main

import (
	"context"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestMenuRepairAndMTUPTY(t *testing.T) {
	opts, fake, links := manageFixture(t, 2)
	delete(fake.present, links[0].ID)
	tty, done := startManageTTY(t, opts)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	tty.send("1")
	tty.expect("Choose an action: ")
	tty.send("8")
	tty.expect("To confirm, type")
	tty.send("REPAIR")
	tty.expect("repaired locally")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("9")
	tty.expect("New MTU (auto, unmanaged or bytes; Enter cancels): ")
	tty.send("unmanaged")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("Desired state changed: true")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("0")
	tty.expect("Choose a task: ")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := state.NewFileStore(opts.stateRoot).Load(context.Background())
	a, ok := s.Find(links[0].ID)
	b, other := s.Find(links[1].ID)
	want := links[0]
	want.MTU = domain.MTUPolicy{Mode: domain.MTUUnmanagedExplicit}
	if err != nil || !ok || !other || a.Desired != want || b.Desired != links[1] ||
		!fake.present[links[0].ID] || !fake.present[links[1].ID] || len(fake.applies) != 3 {
		t.Fatalf("selected lifecycle did not preserve sibling: %v", err)
	}
}

func TestMenuRepairRedirectedInputDoesNotMutate(t *testing.T) {
	opts, fake, links := manageFixture(t, 1)
	delete(fake.present, links[0].ID)
	_, _, errText := scriptedManage(opts, "3\n1\n8\nREPAIR\n\n0\n8\n")
	if errText == "" || fake.present[links[0].ID] || len(fake.applies) != 1 {
		t.Fatal("redirected menu admitted mutation")
	}
}

func TestMenuIPsecMTURepairRequiredPTY(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	opts, fake, link := savedIPsecMTURepairFixture(t)
	tty, done := startManageTTY(t, opts)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	tty.send("1")
	tty.expect("Choose an action: ")
	tty.send("9")
	tty.expect("New MTU (auto, unmanaged or bytes; Enter cancels): ")
	tty.send("1300")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("No backend network Apply was attempted")
	tty.expect("Run stl link repair")
	tty.expect("ipsec_mtu_repair_required")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose a task: ")
	tty.send("8")
	manageTTYDone(t, done, 0)
	snapshot, err := state.NewFileStore(opts.stateRoot).Load(context.Background())
	record, ok := snapshot.Find(link.ID)
	if err != nil || !ok || record.Desired != link || len(fake.applies) != 0 ||
		len(snapshot.IPsecReapplyOperations) != 0 {
		t.Fatal("rejected menu edit invoked mutation or changed committed intent")
	}
}

func TestMenuLocalActivationPTY(t *testing.T) {
	opts, fake, links := manageFixture(t, 2)
	tty, done := startManageTTY(t, opts)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	tty.send("1")
	tty.expect("Choose an action: ")
	tty.send("10")
	tty.expect("To confirm, type")
	tty.send("PAUSE")
	tty.expect("Verified local interface state: down")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Resume tunnel")
	tty.expect("Choose an action: ")
	tty.send("11")
	tty.expect("To confirm, type")
	tty.send("RESUME")
	tty.expect("Verified local interface state: up")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("12")
	tty.expect("To confirm, type")
	tty.send("RESTART")
	tty.expect("Verified local interface state: up")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("0")
	tty.expect("Choose a task: ")
	tty.send("8")
	manageTTYDone(t, done, 0)
	snapshot, err := state.NewFileStore(opts.stateRoot).Load(context.Background())
	a, ok := snapshot.Find(links[0].ID)
	b, other := snapshot.Find(links[1].ID)
	if err != nil || !ok || !other || a.Paused || b.Paused || a.Desired != links[0] || b.Desired != links[1] || fake.down[links[0].ID] || fake.down[links[1].ID] || len(fake.applies) != 5 {
		t.Fatalf("unexpected local lifecycle: %v", err)
	}
}

func TestMenuDependentActivationConfirmationPTY(t *testing.T) {
	t.Setenv("TERM", "xterm")
	for _, stale := range []bool{false, true} {
		name := "fresh"
		if stale {
			name = "stale"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("NO_COLOR", "1")
			opts, fake, links := manageFixture(t, 2)
			parent, child := links[0], links[1]
			child.Underlay.Local = parent.Addresses.Local.Addr()
			store := state.NewFileStore(opts.stateRoot)
			if err := store.Update(context.Background(), func(s *state.Snapshot) error {
				record, _ := s.Find(child.ID)
				record.Desired = child
				s.Upsert(record)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			tty, done := startManageTTY(t, opts)
			tty.expect("Choose a task: ")
			tty.send("3")
			tty.expect("Choose tunnel number: ")
			tty.send("1")
			tty.expect("Choose an action: ")
			tty.send("10")
			tty.expect("Known configured dependent Links")
			tty.expect(string(child.ID))
			tty.expect("To confirm, type")
			tty.expect("PAUSE DEPENDENTS")
			if stale {
				grandchild, _ := makeLifecycleDesired(t, "c", "10.70.22.0/31")
				grandchild.Underlay.Local = child.Addresses.Local.Addr()
				if err := store.Update(context.Background(), func(s *state.Snapshot) error {
					s.Upsert(state.LinkRecord{Desired: grandchild})
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				tty.send("PAUSE DEPENDENTS")
				tty.expect("Known dependent Link")
				tty.expect(string(child.ID))
				tty.expect(string(grandchild.ID))
				tty.expect("saved_link_preview_changed")
				tty.expect("Press Enter to continue... ")
				tty.send("")
			} else {
				tty.send("PAUSE DEPENDENTS")
				tty.expect("Verified local interface state: down")
				tty.expect("Press Enter to continue... ")
				tty.send("")
				tty.expect("Choose an action: ")
				tty.send("0")
			}
			tty.expect("Choose a task: ")
			tty.send("8")
			manageTTYDone(t, done, 0)
			snapshot, err := store.Load(context.Background())
			record, ok := snapshot.Find(parent.ID)
			dependent, depOK := snapshot.Find(child.ID)
			wantApplies := 3
			if stale {
				wantApplies = 2
			}
			if err != nil || !ok || !depOK || record.Paused == stale || fake.down[parent.ID] == stale ||
				dependent.Paused || fake.down[child.ID] || len(fake.applies) != wantApplies {
				t.Fatalf("unexpected dependent confirmation result: %v", err)
			}
		})
	}
}
