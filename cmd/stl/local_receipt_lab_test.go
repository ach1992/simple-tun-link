//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

var errLabReceiptRejected = errors.New("injected definite settlement failure after real host acknowledgement")

type nativeReceiptFaultStore struct {
	state.Store
	id       domain.LinkID
	stage    string
	sequence uint64
	failed   bool
	observe  func(context.Context) error
}

func (s *nativeReceiptFaultStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		prior, had := snapshot.FindLocalHostOperation(s.id)
		if err := mutate(snapshot); err != nil {
			return err
		}
		next, present := snapshot.FindLocalHostOperation(s.id)
		if !s.failed && had && present && prior.EffectActive && prior.EffectStage == s.stage && prior.EffectSequence == s.sequence &&
			next.EffectSequence == prior.EffectSequence && !next.EffectActive && !next.EffectUncertain {
			if err := s.observe(ctx); err != nil {
				return err
			}
			s.failed = true
			return errLabReceiptRejected
		}
		return nil
	})
}

func TestNativeLocalReceiptFailure(t *testing.T) {
	if os.Getenv("STL_NATIVE_LOCAL_CRASH_LAB") != "approved" {
		t.Skip("requires dedicated initial-host VM")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root fixture required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	runner := linux.ExecRunner{}
	local, peer := netip.MustParseAddr("198.18.244.1"), netip.MustParseAddr("198.18.244.2")
	route, err := (linux.RouteResolver{Runner: runner}).Resolve(ctx, peer)
	if err != nil || route.Device != "stlcrashlab0" || route.Source != local {
		t.Fatal("isolated fixture underlay unavailable", err)
	}
	makeLink := func(kind domain.Backend, subnet string) domain.Link {
		id, err := domain.NewLinkID()
		if err != nil {
			t.Fatal(err)
		}
		return domain.Link{ID: id, Backend: kind, Encapsulation: domain.EncapNative, Underlay: domain.Underlay{Local: local, Peer: peer},
			Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.254." + subnet + ".1/30"), Peer: netip.MustParsePrefix("10.254." + subnet + ".2/30")},
			MTU:       domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1300}}
	}
	for _, tc := range []struct {
		name     string
		kind     domain.Backend
		stage    string
		sequence uint64
		foreign  bool
	}{
		{"gre-interface", domain.BackendGRE, "interface_create", 1, false},
		{"l2tp-tunnel", domain.BackendL2TPv3, "l2tp_kernel", 1, false},
		{"l2tp-session", domain.BackendL2TPv3, "l2tp_kernel", 2, false},
		{"gre-foreign-generation", domain.BackendGRE, "interface_create", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			target := makeLink(tc.kind, "249")
			sibling := makeLink(tc.kind, "250")
			if tc.kind == domain.BackendGRE {
				target.GRE = domain.GREOptions{KeyEnabled: true, Key: 249}
				sibling.GRE = domain.GREOptions{KeyEnabled: true, Key: 250}
			}
			store := state.NewFileStore(root)
			e, impl := localCrashRuntime(t, root, tc.kind, store)
			if _, err := e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			before := loadLocalCrashState(t, store)
			observer := impl.(backend.LocalRecoveryObserver)
			siblingBefore, err := observer.ObserveLocalRecovery(ctx, sibling)
			if err != nil || siblingBefore.Vacant {
				t.Fatal("sibling not established", err)
			}
			observedIndex := 0
			var interfaceName string
			fault := &nativeReceiptFaultStore{Store: store, id: target.ID, stage: tc.stage, sequence: tc.sequence,
				observe: func(c context.Context) error {
					if tc.kind == domain.BackendGRE {
						name, err := grebackend.InterfaceName(target.ID)
						if err != nil {
							return err
						}
						interfaceName = name
						ix, _, err := realL2TPInterfaceMTU(c, runner, name)
						if err != nil || ix <= 0 {
							return fmt.Errorf("acknowledged GRE interface absent: %v", err)
						}
						observedIndex = ix
						if tc.foreign {
							return linux.SetLinkAliasByIndex(state.WithLocalEffectTracking(c, nil), ix, "stl-lab-foreign-generation")
						}
						return nil
					}
					what, want := "tunnel", 2
					if tc.sequence == 2 {
						what = "session"
					}
					got, err := runner.Run(c, "ip", "-json", "l2tp", "show", what)
					if err != nil {
						return err
					}
					var rows []json.RawMessage
					if json.Unmarshal(got.Stdout, &rows) != nil || len(rows) != want {
						return fmt.Errorf("acknowledged second %s not present", what)
					}
					return nil
				}}
			failed, _ := localCrashRuntime(t, root, tc.kind, fault)
			_, err = failed.Ensure(ctx, target)
			if !fault.failed || err == nil || !errors.Is(err, errLabReceiptRejected) {
				t.Fatal("exact receipt boundary not reached", err)
			}
			after := loadLocalCrashState(t, store)
			savedBefore, _ := before.Find(sibling.ID)
			savedAfter, _ := after.Find(sibling.ID)
			if !reflect.DeepEqual(savedBefore, savedAfter) || len(after.Links) != 1 {
				t.Fatal("failed create changed committed sibling")
			}
			siblingAfter, err := observer.ObserveLocalRecovery(ctx, sibling)
			if err != nil || siblingAfter != siblingBefore {
				t.Fatal("independent kernel generation changed", err)
			}
			if tc.foreign {
				if _, ok := after.FindLocalHostOperation(target.ID); !ok {
					t.Fatal("foreign generation journal lost")
				}
				result, err := runner.Run(ctx, "ip", "-json", "link", "show", "dev", interfaceName)
				if err != nil {
					t.Fatal("foreign fixture was deleted", err)
				}
				var rows []struct {
					IfIndex int    `json:"ifindex"`
					Alias   string `json:"ifalias"`
				}
				if json.Unmarshal(result.Stdout, &rows) != nil || len(rows) != 1 || rows[0].IfIndex != observedIndex || rows[0].Alias != "stl-lab-foreign-generation" {
					t.Fatal("foreign generation changed")
				}
				// The fixture itself owns the deliberately changed object;
				// scoped cleanup is not product recovery/deletion authority.
				if err := linux.DeleteLinkByIndex(ctx, observedIndex); err != nil {
					t.Fatal("fixture cleanup", err)
				}
			} else {
				if len(after.LocalHostOperations) != 0 {
					t.Fatal("compensated receipt left a journal")
				}
				observed, err := observer.ObserveLocalRecovery(ctx, target)
				if err != nil || !observed.Vacant {
					t.Fatal("successful acknowledged generation not compensated", err)
				}
				if _, err := e.Ensure(ctx, target); err != nil {
					t.Fatal("explicit retry after compensation", err)
				}
				if _, err := e.Remove(ctx, target.ID); err != nil {
					t.Fatal("retry cleanup", err)
				}
			}
			if _, err := e.Remove(ctx, sibling.ID); err != nil {
				t.Fatal("sibling cleanup", err)
			}
			t.Log("NATIVE_REAL_ACK_RECEIPT_FAILURE_RECOVERY=PASS", tc.name)
		})
	}
	t.Run("firewall_order_after_failed_remove_commit", func(t *testing.T) {
		root := t.TempDir()
		original, sibling := makeLink(domain.BackendL2TPv3, "249"), makeLink(domain.BackendL2TPv3, "250")
		store := state.NewFileStore(root)
		e, impl := localCrashRuntime(t, root, original.Backend, store)
		for _, l := range []domain.Link{original, sibling} {
			if _, err := e.Ensure(ctx, l); err != nil {
				t.Fatal(err)
			}
		}
		rule := []string{"INPUT", "-i", "stlcrashlab0", "-p", "115", "-s", peer.String(), "-d", local.String(), "-m", "comment", "--comment", "stl-lab-admin-block", "-j", "DROP"}
		if _, err := runner.Run(ctx, "iptables", append([]string{"-A"}, rule...)...); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := runner.Run(context.Background(), "iptables", append([]string{"-D"}, rule...)...); err != nil {
				t.Error("fixture admin rule cleanup", err)
			}
		}()
		read := func() string {
			r, err := runner.Run(ctx, "iptables", "-S", "INPUT")
			if err != nil {
				t.Fatal(err)
			}
			return strings.TrimSpace(string(r.Stdout))
		}
		before := read()
		beforeState := loadLocalCrashState(t, store)
		observer := impl.(backend.LocalRecoveryObserver)
		siblingBefore, err := observer.ObserveLocalRecovery(ctx, sibling)
		if err != nil {
			t.Fatal(err)
		}
		fault := &backendtest.PrePublicationFailureStore{Store: store, Reject: true}
		failed, _ := localCrashRuntime(t, root, original.Backend, fault)
		_, err = failed.Remove(ctx, original.ID)
		if stlerr.CodeOf(err) != stlerr.CodeState {
			t.Fatal("commit failure not exercised", err)
		}
		afterState := loadLocalCrashState(t, store)
		if !reflect.DeepEqual(beforeState, afterState) || before != read() {
			t.Fatal("failed Remove changed original State or rule order")
		}
		siblingAfter, err := observer.ObserveLocalRecovery(ctx, sibling)
		if err != nil || siblingBefore != siblingAfter {
			t.Fatal("sibling changed", err)
		}
		for _, l := range []domain.Link{original, sibling} {
			if _, err := e.Remove(ctx, l.ID); err != nil {
				t.Fatal(err)
			}
		}
		t.Log("NATIVE_REAL_FIREWALL_ORIGINAL_ORDER_COMMIT_ROLLBACK=PASS")
	})
}
