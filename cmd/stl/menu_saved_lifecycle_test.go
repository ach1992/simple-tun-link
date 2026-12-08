//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linktuning"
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
	tty.expect("Pause brings the owned interface down")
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
	tty.expect("Restart briefly disables and enables the owned interface")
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
				prior := record
				record.Desired = child
				updated, err := record.WithProviderIdentity(prior, false)
				if err != nil {
					return err
				}
				s.Upsert(updated)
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

func TestMASQUEMenuLocalActivationPreviewPTY(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	f := newMenuMASQUEFixture(t, false)
	tty, done := startManageTTY(t, f.options, 110)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	// The fixture also has an unrelated native Link; derive the actual
	// visible index from the saved menu inventory.
	links, err := savedMenuLinks(f.options)
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	for i, l := range links {
		if l.Desired.ID == f.id {
			index = i + 1
		}
	}
	if index == 0 {
		t.Fatal("MASQUE fixture missing")
	}
	tty.send(strconv.Itoa(index))
	tty.expect("Choose an action: ")
	tty.send("10")
	tty.expect("Pause stops the owned MASQUE helper and releases its nonpersistent TUN.")
	tty.expect("To confirm, type")
	tty.send("PAUSE")
	tty.expect("Verified local interface state: absent")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("11")
	tty.expect("To confirm, type")
	tty.send("RESUME")
	tty.expect("Verified local interface state: up")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("12")
	tty.expect("Restart stops and recreates the owned MASQUE helper and TUN")
	tty.expect("the interface index")
	tty.expect("may change.")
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
	s, err := f.store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := s.Find(f.id)
	if !ok || rec.Paused || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
		t.Fatal("MASQUE preview/confirmation did not preserve original local lifecycle")
	}
}

func TestMASQUEMenuTXQueuePreviewPTY(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	f := newMenuMASQUEFixture(t, false)
	tty, done := startManageTTY(t, f.options, 110)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	links, err := savedMenuLinks(f.options)
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	for i, l := range links {
		if l.Desired.ID == f.id {
			index = i + 1
		}
	}
	if index == 0 {
		t.Fatal("fixture missing")
	}
	tty.send(strconv.Itoa(index))
	tty.expect("Edit TX Queue")
	tty.expect("Choose an action: ")
	tty.send("13")
	tty.expect("New TX Queue")
	tty.send("300")
	tty.expect("Requested TX Queue")
	tty.expect("300 packets")
	tty.expect("To confirm, type")
	tty.send("")
	tty.expect("Operation cancelled.")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("13")
	tty.expect("New TX Queue")
	tty.send("0")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("TX Queue 0 packets")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("10")
	tty.expect("To confirm, type")
	tty.send("PAUSE")
	tty.expect("Verified local interface state: absent")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("13")
	tty.expect("New TX Queue")
	tty.send("450")
	tty.expect("the Link stays paused")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("TX Queue 450 packets")
	tty.expect("Verified local interface state: absent")
	tty.expect("Press Enter to continue... ")
	tty.send("")
	tty.expect("Choose an action: ")
	tty.send("0")
	tty.expect("Choose a task: ")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := f.store.Load(context.Background())
	r, ok := s.Find(f.id)
	if err != nil || !ok || !r.Paused || r.Desired.TXQueue != (domain.TXQueuePolicy{Managed: true, Packets: 450}) || f.host.observed.UnitExists || f.retirement.calls != 0 {
		t.Fatal("paused queue edit changed original activation or retirement")
	}
}

func TestMenuRetainedTXQueueNarrowPTY(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	opts, fake, links := manageFixture(t, 1)
	value := uint32(1000)
	writes := 0
	opts.configureEngine = func(e *app.Engine) {
		e.SetQueueIO(linktuning.QueueIO{
			Read: func(_ context.Context, i int) (uint32, error) {
				if i != 77 {
					return 0, errors.New("unexpected synthetic index")
				}
				return value, nil
			},
			Write: func(_ context.Context, i int, n uint32) error {
				if i != 77 {
					return errors.New("unexpected synthetic index")
				}
				writes++
				value = n
				return nil
			},
		})
	}
	tty, done := startManageTTY(t, opts, 56)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	tty.send("1")
	choose := func(n string) { t.Helper(); tty.expect("Choose an action: "); tty.send(n) }
	ack := func() { t.Helper(); tty.expect("Press Enter to continue... "); tty.send("") }
	choose("13")
	tty.expect("New TX Queue")
	tty.send("-1")
	tty.expect("valid non-negative packet")
	tty.expect("New TX Queue")
	tty.send("257")
	tty.expect("To confirm, type")
	tty.send("")
	tty.expect("Operation cancelled.")
	ack()
	choose("10")
	tty.expect("To confirm, type")
	tty.send("PAUSE")
	tty.expect("Verified local interface state: down")
	ack()
	choose("13")
	tty.expect("New TX Queue")
	tty.send("0")
	tty.expect("Link stays paused")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("TX Queue 0 packets")
	tty.expect("Verified local interface state: down")
	ack()
	choose("13")
	tty.expect("New TX Queue")
	tty.send("unmanaged")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("TX Queue unmanaged")
	ack()
	choose("0")
	tty.expect("Choose a task: ")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := state.NewFileStore(opts.stateRoot).Load(context.Background())
	rec, ok := s.Find(links[0].ID)
	if err != nil || !ok || !rec.Paused || rec.Desired != links[0] || value != 0 || writes != 1 || !fake.down[links[0].ID] || strings.Contains(tty.all, "\x1b[1;") {
		t.Fatal("cancel/zero/unmanaged edit changed the original lifecycle or emitted color")
	}
}

func TestMenuMASQUEMTUUsesExistingPausedPreviewPTY(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	f := newMenuMASQUEFixture(t, false)
	initial, err := f.store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	original, _ := initial.Find(f.id)
	links, err := savedMenuLinks(f.options)
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	for i, r := range links {
		if r.Desired.ID == f.id {
			index = i + 1
		}
	}
	if index == 0 {
		t.Fatal("missing MASQUE")
	}
	tty, done := startManageTTY(t, f.options, 58)
	tty.expect("Choose a task: ")
	tty.send("3")
	tty.expect("Choose tunnel number: ")
	tty.send(strconv.Itoa(index))
	choose := func(n string) { t.Helper(); tty.expect("Choose an action: "); tty.send(n) }
	ack := func() { t.Helper(); tty.expect("Press Enter to continue... "); tty.send("") }
	choose("10")
	tty.expect("To confirm, type")
	tty.send("PAUSE")
	tty.expect("Verified local interface state: absent")
	ack()
	choose("9")
	tty.expect("Link stays paused")
	tty.expect("New MTU")
	tty.send("not-a-size")
	tty.expect("valid MTU byte count")
	tty.expect("New MTU")
	tty.send("1400")
	tty.expect("To confirm, type")
	tty.send("")
	tty.expect("Operation cancelled.")
	ack()
	choose("9")
	tty.expect("New MTU")
	tty.send("1200")
	tty.expect("To confirm, type")
	tty.send("APPLY")
	tty.expect("Desired state changed: true; local resources changed: false")
	ack()
	choose("0")
	tty.expect("Choose a task: ")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := f.store.Load(context.Background())
	rec, ok := s.Find(f.id)
	want, editErr := original.Desired.WithLocalMTU(domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1200})
	if err != nil || editErr != nil || !ok || !rec.Paused || rec.Desired != want || f.host.observed.UnitExists || f.retirement.calls != 0 {
		t.Fatal("paused MASQUE MTU did not preserve original material and activation")
	}
}

// Exercise the actual saved-Link preview/confirmation and canonical Engine
// with a deterministic package inventory and the existing real MASQUE
// backend over a simulated host. The installed-root gate alone is injected.
func TestMASQUESavedRepairWithUnknownArtifactAndVerifiedLiveTUNPTY(t *testing.T) {
	t.Setenv("TERM", "dumb")
	t.Setenv("NO_COLOR", "1")
	for _, tc := range []struct {
		name                   string
		healthy, cancel, stale bool
		code                   int
	}{
		{"repair", true, false, false, 0},
		{"decline", true, true, false, 0},
		{"runtime unknown", false, false, false, 4},
		{"changed saved intent after preview", true, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMenuMASQUEFixture(t, false)
			s, err := f.store.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			rec, ok := s.Find(f.id)
			if !ok {
				t.Fatal("missing saved Link")
			}
			f.host.observed.RuntimeReady = tc.healthy
			before := f.host.observed
			f.options.packagePreview = func(_ context.Context, sel tunnelOption) (selectedPackagePreview, error) {
				if sel.backend != domain.BackendMASQUE || sel.mode != rec.Desired.Encapsulation {
					t.Error("wrong selection")
				}
				return selectedPackagePreview{packages: "iproute2", kernelScope: "running", kernelRelease: runningKernelRelease(), modules: []selectedModuleObservation{{"tun", "unknown"}}}, nil
			}
			master, slave := openMenuPTY(t)
			done := make(chan int, 1)
			go func() {
				done <- menuSavedLifecycleWithPreparationGate(slave, bufio.NewReader(slave), slave, slave, f.options, rec, false, func(io.Reader, io.Writer) bool { return true })
			}()
			if tc.healthy {
				output := readMenuPTYUntil(t, master, "tun: unknown", "Running TUN verified", "To confirm, type REPAIR")
				if strings.Contains(output, "Type PREPARE") {
					t.Fatal("working running TUN prompted for package/module preparation")
				}
				if tc.stale {
					if err := f.store.Update(t.Context(), func(s *state.Snapshot) error {
						prior, _ := s.Find(f.id)
						changed := prior
						changed.Desired.DisplayName = "changed after preview"
						changed, err := changed.WithProviderIdentity(prior, false)
						if err != nil {
							return err
						}
						s.Upsert(changed)
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
				answer := "REPAIR\n"
				if tc.cancel {
					answer = "\n"
				}
				if _, err := io.WriteString(master, answer); err != nil {
					t.Fatal(err)
				}
			} else {
				output := readMenuPTYUntil(t, master, "Selected TUN kernel artifact is not verified", "tun: unknown")
				if strings.Contains(output, "To confirm, type REPAIR") {
					t.Fatal("unknown runtime reached confirmation")
				}
			}
			manageTTYDone(t, done, tc.code)
			if tc.healthy && !tc.cancel && !tc.stale {
				readMenuPTYUntil(t, master, "already matches saved local intent")
			}
			if f.host.observed != before || f.retirement.calls != 0 {
				t.Fatal("healthy/denied Repair modified helper or retired credentials")
			}
			s, err = f.store.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			now, ok := s.Find(f.id)
			if !ok || now.Paused || now.Desired.ID != rec.Desired.ID {
				t.Fatal("saved ownership was changed")
			}
			if !tc.stale && now.Desired != rec.Desired {
				t.Fatal("saved intent unexpectedly changed")
			}
		})
	}
}
