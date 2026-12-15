package ipsec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type admittedAbsentIPsec struct {
	calls int
	fail  bool
}

func (a *admittedAbsentIPsec) Authorize(context.Context) error {
	a.calls++
	if a.fail {
		return errors.New("no admitted writer")
	}
	return nil
}

type vacantDeviceRunner struct{ calls []string }

func (r *vacantDeviceRunner) RunBounded(_ context.Context, _ CaptureLimits, binary string, args ...string) (CommandResult, error) {
	cmd := binary + " " + strings.Join(args, " ")
	r.calls = append(r.calls, cmd)
	if cmd != "ip -details -json link show" {
		return CommandResult{}, errors.New("no kernel mutations permitted")
	}
	return CommandResult{Stdout: []byte(`[{"ifname":"lo"},{"ifname":"eth0"}]`)}, nil
}

func TestIPsecMissingPSKVacantJournalFullReadOnlyProgressAndResume(t *testing.T) {
	for _, encap := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		for _, scenario := range []string{"complete", "interrupted-phase", "psk-reappears", "VICI-reappears", "foreign-SA", "admission-loss"} {
			t.Run(string(encap)+"/"+scenario, func(t *testing.T) {
				link := testIPsecLink(t, encap)
				profile, err := NewProfile(link)
				if err != nil {
					t.Fatal(err)
				}
				root := t.TempDir()
				if err := os.Chmod(root, 0o700); err != nil {
					t.Fatal(err)
				}
				keys, err := NewPSKStore(root)
				if err != nil {
					t.Fatal(err)
				}
				material := []byte("0123456789abcdef0123456789abcdef")
				if err := keys.PutNew(link.ID, material); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(root, "credentials", string(link.ID)+".ipsecpsk")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				a := &admittedAbsentIPsec{}
				r := &vacantDeviceRunner{}
				xfrm := goodXFRMFixture()
				stage := state.IPsecRemovePrepared
				advances := 0
				b := &OperationalBackend{OperationalOptions: OperationalOptions{Admission: a, Runner: r, Keys: keys,
					XFRM: XFRMVacancyInspector{Runner: xfrm.Run}, IPBinary: "ip"}}
				b.SetRemoveJournal(func(_ context.Context, p Profile) (RemovalCheckpoint, error) {
					if p != profile {
						t.Fatal("foreign journal profile")
					}
					return RemovalCheckpoint{Phase: stage}, nil
				}, func(_ context.Context, p Profile, from, to string) error {
					if p != profile || from != stage || !state.IPsecRemoveNextPhase(from, to) {
						t.Fatal("non-durable or out-of-order phase advance")
					}
					if scenario == "interrupted-phase" && advances == 3 {
						return errors.New("journal persistence fault")
					}
					stage = to
					advances++
					if scenario == "psk-reappears" && advances == 3 {
						if err := keys.PutNew(link.ID, material); err != nil {
							t.Fatal(err)
						}
					}
					if scenario == "foreign-SA" && advances == 3 {
						xfrm.rows["ip -json xfrm state"] = []byte(`[{"if_id":"untrusted"}]`)
					}
					if scenario == "admission-loss" && advances == 3 {
						a.fail = true
					}
					return nil
				})
				calls := 0
				inspect := func(_ context.Context, p Profile) (Snapshot, error) {
					calls++
					if p != profile {
						t.Fatal("foreign VICI reader")
					}
					if scenario == "VICI-reappears" && calls == 4 {
						return Snapshot{ConnectionNamePresent: true}, nil
					}
					return Snapshot{}, nil
				}
				plan := operationalPlan{Profile: profile, Claims: profile.ResourceClaims(), Remove: true, CredentialAbsent: true}
				undo, err := b.runJournalledVacantRemove(context.Background(), plan, inspect)
				if scenario == "complete" {
					if err != nil || undo == nil || stage != state.IPsecRemoveDeviceAbsent || advances != len(state.IPsecRemovePhases)-1 {
						t.Fatalf("no-effect Remove did not complete: phase=%s advances=%d err=%v", stage, advances, err)
					}
					if err := undo(context.Background()); err != nil {
						t.Fatal("no-op removal requested rollback key", err)
					}
				} else if err == nil || stage == state.IPsecRemoveDeviceAbsent {
					t.Fatalf("no-effect finalizer ignored %s: phase=%s error=%v", scenario, stage, err)
				}
				if scenario != "complete" && scenario != "psk-reappears" && scenario != "VICI-reappears" && scenario != "foreign-SA" && scenario != "admission-loss" && stage != state.IPsecRemoveIssuingConnection {
					t.Fatal("interrupted journal advanced through uncertain effect")
				}
				for _, cmd := range r.calls {
					if cmd != "ip -details -json link show" {
						t.Fatal("journal performed a host mutation", cmd)
					}
				}
				for _, cmd := range xfrm.called {
					if strings.Contains(cmd, "add") || strings.Contains(cmd, "del") || strings.Contains(cmd, "route") {
						t.Fatal("journal attempted a remote/host mutation", cmd)
					}
				}
				if a.calls == 0 || calls == 0 {
					t.Fatal("no fresh ownership observations")
				}
			})
		}
	}
}

type partialXFRMInventory struct{ vacantDeviceRunner }

func (r *partialXFRMInventory) RunBounded(ctx context.Context, limits CaptureLimits, bin string, args ...string) (CommandResult, error) {
	result, err := r.vacantDeviceRunner.RunBounded(ctx, limits, bin, args...)
	result.Stderr = []byte("Dump was interrupted; PRIVATE_DIAGNOSTIC")
	return result, err
}
func TestIPsecRemoveRejectsPartialDeviceInventory(t *testing.T) {
	profile, err := NewProfile(testIPsecLink(t, domain.EncapESP))
	if err != nil {
		t.Fatal(err)
	}
	b := &OperationalBackend{OperationalOptions: OperationalOptions{Admission: &admittedAbsentIPsec{}, Runner: &partialXFRMInventory{}, IPBinary: "ip"}}
	_, err = b.inspectDevice(context.Background(), profile)
	if err == nil {
		t.Fatal("partial XFRM inventory accepted as complete")
	}
	if strings.Contains(err.Error(), "PRIVATE_DIAGNOSTIC") {
		t.Fatal("raw diagnostic leaked")
	}
}

type aliasInventoryRunner struct{ raw []byte }

func (r aliasInventoryRunner) RunBounded(context.Context, CaptureLimits, string, ...string) (CommandResult, error) {
	return CommandResult{Stdout: append([]byte(nil), r.raw...)}, nil
}
func TestIPsecOperationalInspectionRejectsRenamedOwner(t *testing.T) {
	p, err := NewProfile(testIPsecLink(t, domain.EncapESP))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		fmt.Sprintf(`[{"ifname":"renamed","ifalias":"stl:%s","linkinfo":{"info_kind":"dummy"}}]`, p.Link.ID),
		fmt.Sprintf(`[{"ifname":"renamed","ifalias":"stl:%s","ifalias":"other"}]`, p.Link.ID),
		fmt.Sprintf(`[{"ifname":"renamed","IFALIAS":"stl:%s"}]`, p.Link.ID),
	} {
		b := &OperationalBackend{OperationalOptions: OperationalOptions{Admission: &admittedAbsentIPsec{}, Runner: aliasInventoryRunner{raw: []byte(raw)}, IPBinary: "ip"}}
		if _, err := b.inspectDevice(context.Background(), p); err == nil {
			t.Fatal("unverified renamed owner accepted")
		}
	}
}

func TestIPsecLiveDaemonVacantRecoveryGeneration(t *testing.T) {
	const oldBoot = "11111111-2222-4333-8444-555555555555"
	const newBoot = "22222222-3333-4444-8555-666666666666"
	for _, scenario := range []string{"early-old", "early-current", "early-unknown", "early-foreign-vici", "late-unknown"} {
		t.Run(scenario, func(t *testing.T) {
			link := testIPsecLink(t, domain.EncapESP)
			p, err := NewProfile(link)
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			keys, err := NewPSKStore(root)
			if err != nil {
				t.Fatal(err)
			}
			if err = keys.PutNew(link.ID, []byte("0123456789abcdef0123456789abcdef")); err != nil {
				t.Fatal(err)
			}
			x := goodXFRMFixture()
			r := &vacantDeviceRunner{}
			b := &OperationalBackend{OperationalOptions: OperationalOptions{Admission: &admittedAbsentIPsec{}, Runner: r, Keys: keys, XFRM: XFRMVacancyInspector{Runner: x.Run}, IPBinary: "ip"}}
			checkpoint := RemovalCheckpoint{Phase: state.IPsecRemovePrepared, IfIndex: 42, KernelBootID: oldBoot, CurrentKernelBootID: newBoot}
			switch scenario {
			case "early-current":
				checkpoint.CurrentKernelBootID = oldBoot
			case "early-unknown":
				checkpoint.CurrentKernelBootID = ""
			case "late-unknown":
				checkpoint.CurrentKernelBootID = ""
				checkpoint.Phase = state.IPsecRemoveIssuingDevice
			}
			initial := checkpoint.Phase
			b.SetRemoveJournal(func(context.Context, Profile) (RemovalCheckpoint, error) { return checkpoint, nil }, func(_ context.Context, _ Profile, from, to string) error {
				if checkpoint.Phase != from || !state.IPsecRemoveNextPhase(from, to) {
					t.Fatal("invalid transition")
				}
				checkpoint.Phase = to
				return nil
			})
			inspect := func(context.Context, Profile) (Snapshot, error) {
				return Snapshot{ConnectionNamePresent: scenario == "early-foreign-vici"}, nil
			}
			plan := operationalPlan{Profile: p, Claims: p.ResourceClaims(), Remove: true, RemoveRecovery: true}
			_, err = b.runJournalledVacantRemove(context.Background(), plan, inspect)
			success := scenario == "early-old" || scenario == "late-unknown"
			if success {
				if err != nil || checkpoint.Phase != state.IPsecRemoveDeviceAbsent {
					t.Fatalf("read-only recovery failed: %v", err)
				}
			} else if err == nil || checkpoint.Phase != initial {
				t.Fatal("uncertain generation advanced")
			}
			for _, call := range r.calls {
				if call != "ip -details -json link show" {
					t.Fatal("unexpected mutation")
				}
			}
		})
	}
}
