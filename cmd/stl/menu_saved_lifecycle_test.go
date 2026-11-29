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
