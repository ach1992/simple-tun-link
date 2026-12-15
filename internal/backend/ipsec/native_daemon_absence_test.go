package ipsec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestNativeDaemonUnitAbsence(t *testing.T) {
	missing := "Id=" + nativeServiceName + "\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlPID=0\nJob=\nControlGroup=\nFragmentPath=\n"
	stopped := strings.Replace(strings.Replace(missing, "LoadState=not-found", "LoadState=loaded", 1), "FragmentPath=\n", "FragmentPath="+NativeExclusiveServiceUnitPath+"\n", 1)
	failed := strings.Replace(strings.Replace(stopped, "ActiveState=inactive", "ActiveState=failed", 1), "SubState=dead", "SubState=failed", 1)
	for _, tc := range []struct {
		name, raw string
		want      bool
	}{
		{"missing", missing, true}, {"stopped", stopped, true}, {"failed", failed, true},
		{"active", strings.Replace(stopped, "ActiveState=inactive", "ActiveState=active", 1), false},
		{"pending", strings.Replace(missing, "Job=\n", "Job=4\n", 1), false},
		{"control", strings.Replace(stopped, "ControlPID=0", "ControlPID=44", 1), false},
		{"main", strings.Replace(stopped, "MainPID=0", "MainPID=44", 1), false},
		{"cgroup", strings.Replace(stopped, "ControlGroup=\n", "ControlGroup=/system.slice/private.service\n", 1), false},
		{"foreign", strings.Replace(stopped, NativeExclusiveServiceUnitPath, "/etc/systemd/system/foreign.service", 1), false},
		{"truncated", strings.TrimSuffix(missing, "\n"), false},
		{"duplicate", missing + "MainPID=1\n", false},
		{"omission", strings.Replace(missing, "Job=\n", "", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeDaemonUnitAbsent([]byte(tc.raw)); got != tc.want {
				t.Fatalf("absence=%v want %v", got, tc.want)
			}
		})
	}
}

type stoppedDaemonWitness struct {
	absent bool
	reads  int
}

func (a *stoppedDaemonWitness) Authorize(context.Context) error {
	return errors.New("no admitted daemon")
}
func (a *stoppedDaemonWitness) VerifyDaemonAbsent(context.Context) error {
	a.reads++
	if !a.absent {
		return errors.New("daemon state uncertain")
	}
	return nil
}

func TestIPsecAbsentDaemonJournalledRemove(t *testing.T) {
	for _, encap := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		for _, scenario := range []string{"present-key", "absent-key", "daemon-reappears", "orphan-SA", "unknown-inventory", "interrupted-write", "lost-original-device"} {
			t.Run(string(encap)+"/"+scenario, func(t *testing.T) {
				link := testIPsecLink(t, encap)
				p, err := NewProfile(link)
				if err != nil {
					t.Fatal(err)
				}
				root := t.TempDir()
				if err = os.Chmod(root, 0700); err != nil {
					t.Fatal(err)
				}
				keys, err := NewPSKStore(root)
				if err != nil {
					t.Fatal(err)
				}
				if err = keys.PutNew(link.ID, []byte("0123456789abcdef0123456789abcdef")); err != nil {
					t.Fatal(err)
				}
				if scenario == "absent-key" {
					if err = os.Remove(filepath.Join(root, "credentials", string(link.ID)+".ipsecpsk")); err != nil {
						t.Fatal(err)
					}
				}
				a := &stoppedDaemonWitness{absent: true}
				x := goodXFRMFixture()
				r := &vacantDeviceRunner{}
				b := &OperationalBackend{OperationalOptions: OperationalOptions{Admission: a, Keys: keys, Runner: r, XFRM: XFRMVacancyInspector{Runner: x.Run}, IPBinary: "ip"}}
				base := context.Background()
				ctx := core.WithRemovalObservation(base, link.ID)
				if _, err = b.Inspect(base, link); err == nil {
					t.Fatal("ordinary admission bypassed")
				}
				wrong := core.WithRemovalObservation(base, "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
				if _, err = b.Inspect(wrong, link); err == nil {
					t.Fatal("foreign removal scope accepted")
				}
				o, err := b.Inspect(ctx, link)
				if err != nil {
					t.Fatal(err)
				}
				req := core.Request{Operation: core.OperationRemove, Link: link, Prior: &link, OwnedResources: p.ResourceClaims()}
				bad := req
				bad.Operation = core.OperationEnsure
				if _, err = b.Plan(ctx, bad, o); err == nil {
					t.Fatal("daemon vacancy authorized ensure")
				}
				bad = req
				bad.OwnedResources = nil
				if _, err = b.Plan(ctx, bad, o); err == nil {
					t.Fatal("missing claims admitted")
				}
				plan, err := b.Plan(ctx, req, o)
				if err != nil {
					t.Fatal(err)
				}
				if err = b.Validate(ctx, req, o, plan); err != nil {
					t.Fatal(err)
				}
				stage := state.IPsecRemovePrepared
				index := 0
				writes := 0
				if scenario == "lost-original-device" {
					index = 42
				}
				b.SetRemoveJournal(func(context.Context, Profile) (RemovalCheckpoint, error) {
					return RemovalCheckpoint{Phase: stage, IfIndex: index}, nil
				}, func(_ context.Context, got Profile, from, to string) error {
					if got != p || from != stage || !state.IPsecRemoveNextPhase(from, to) {
						t.Fatal("invalid transition")
					}
					if scenario == "interrupted-write" && writes == 3 {
						return errors.New("journal write interrupted")
					}
					stage = to
					writes++
					if writes == 3 {
						switch scenario {
						case "daemon-reappears":
							a.absent = false
						case "orphan-SA":
							x.rows["ip -json xfrm state"] = []byte(fmt.Sprintf(`[{"if_id":%d}]`, p.InterfaceID))
						case "unknown-inventory":
							x.fail = "ip -json xfrm policy"
						}
					}
					return nil
				})
				undo, err := b.Apply(ctx, req, o, plan)
				success := scenario == "present-key" || scenario == "absent-key"
				if success {
					if err != nil || undo == nil || stage != state.IPsecRemoveDeviceAbsent {
						t.Fatalf("finalization: %s %v", stage, err)
					}
					verified, err := b.Verify(ctx, req)
					if err != nil {
						t.Fatal(err)
					}
					if err = plan.(operationalPlan).VerifyAppliedObservation(verified); err != nil {
						t.Fatal(err)
					}
					if err = undo(ctx); err != nil {
						t.Fatal(err)
					}
				} else if err == nil || stage == state.IPsecRemoveDeviceAbsent {
					t.Fatalf("uncertain removal finalized: %s %v", stage, err)
				}
				if len(r.calls) != 0 || a.reads < 2 {
					t.Fatalf("unexpected host execution %v, witness reads %d", r.calls, a.reads)
				}
				for _, cmd := range x.called {
					if _, ok := x.rows[cmd]; !ok {
						t.Fatalf("non-inventory operation: %s", cmd)
					}
				}
			})
		}
	}
}
