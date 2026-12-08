package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type persistenceSettlementStore struct {
	state.Store
	fail, failed      bool
	persistenceBegins int
}

func (s *persistenceSettlementStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		prior := append([]state.LocalHostOperation(nil), snapshot.LocalHostOperations...)
		if err := mutate(snapshot); err != nil {
			return err
		}
		for _, op := range prior {
			if next, ok := snapshot.FindLocalHostOperation(op.Intent.ID); ok && next.EffectStage == "restore_persistence" &&
				next.EffectActive && next.EffectSequence == op.EffectSequence+1 {
				s.persistenceBegins++
			}
			if next, ok := snapshot.FindLocalHostOperation(op.Intent.ID); s.fail && !s.failed && ok &&
				op.EffectStage == "restore_persistence" && op.EffectActive && next.EffectSequence == op.EffectSequence && !next.EffectActive {
				s.failed = true
				return errors.New("injected definite persistence receipt failure")
			}
		}
		return nil
	})
}

type persistenceSystemctlFixture struct{ enabled, failEnable, failDisable bool }

func (r *persistenceSystemctlFixture) Run(_ context.Context, name string, args ...string) (linux.CommandResult, error) {
	if name != "systemctl" || len(args) == 0 {
		return linux.CommandResult{}, errors.New("unexpected fixture command")
	}
	switch args[0] {
	case "daemon-reload":
		return linux.CommandResult{}, nil
	case "is-enabled":
		if r.enabled {
			return linux.CommandResult{Stdout: []byte("enabled\n")}, nil
		}
		return linux.CommandResult{Stdout: []byte("disabled\n")}, &linux.CommandError{Command: name, ExitCode: 1}
	case "enable":
		r.enabled = true
		if r.failEnable {
			return linux.CommandResult{}, errors.New("injected enable failure after effect")
		}
		return linux.CommandResult{}, nil
	case "disable":
		if r.failDisable {
			return linux.CommandResult{}, errors.New("injected compensation failure")
		}
		r.enabled = false
		return linux.CommandResult{}, nil
	}
	return linux.CommandResult{}, errors.New("unexpected systemctl operation")
}

func persistenceBootWitnesses() []struct {
	name    string
	witness func() (string, error)
} {
	return []struct {
		name    string
		witness func() (string, error)
	}{
		{"trusted", func() (string, error) { return localBootA, nil }},
		{"unavailable", func() (string, error) { return "", errors.New("boot witness unavailable") }},
		{"untrusted", func() (string, error) { return "untrusted", nil }},
	}
}

func TestLocalPersistenceSettlementFailureCompensatesExactUnit(t *testing.T) {
	for _, boot := range persistenceBootWitnesses() {
		t.Run(boot.name, func(t *testing.T) {
			for _, scenario := range []string{"first_unit", "existing_owned_transition", "existing_disabled_enable_only", "failed_compensation"} {
				t.Run(scenario, func(t *testing.T) {
					ctx := context.Background()
					root, unitDir := t.TempDir(), t.TempDir()
					runner := &persistenceSystemctlFixture{}
					manager := linux.SystemdPersistence{Runner: runner, UnitDir: unitDir, VerifyExecutable: func(string) error { return nil }, VerifyUnitPath: func(string) error { return nil }}
					path := filepath.Join(unitDir, "simple-tun-link-restore.service")
					var priorBytes []byte
					if scenario == "existing_owned_transition" || scenario == "existing_disabled_enable_only" {
						priorExecutable := "/opt/stl/stl"
						if scenario == "existing_disabled_enable_only" {
							priorExecutable = "/usr/local/bin/stl"
						}
						if _, _, err := manager.EnsureRestore(ctx, priorExecutable); err != nil {
							t.Fatal(err)
						}
						var err error
						priorBytes, err = os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						if scenario == "existing_disabled_enable_only" {
							runner.enabled = false
						}
					}
					beforeDigest, err := manager.ObserveRestorePersistence(ctx)
					if err != nil {
						t.Fatal(err)
					}
					b := &localJournalBackend{fakeBackend: newFakeBackend()}
					reg, err := backend.NewRegistry(b)
					if err != nil {
						t.Fatal(err)
					}
					store := state.NewFileStore(root)
					fault := &persistenceSettlementStore{Store: store, fail: true}
					e, err := NewWithRestorePersistence(reg, fault, state.NewLockManager(root), manager, "/usr/local/bin/stl")
					if err != nil {
						t.Fatal(err)
					}
					e.localHostBootID = boot.witness
					e.EnableLocalEffectTracking()
					l := linkFor(t, "persistence-receipt", "10.98.90.0/31", "10.98.90.1/31")
					runner.failDisable = scenario == "failed_compensation"
					_, err = e.Ensure(ctx, l)
					if !fault.failed || err == nil {
						t.Fatal("did not reach settlement failure", err)
					}
					got := mustState(t, store)
					if len(got.Links) != 0 || b.rollbackCount != 1 {
						t.Fatal("prior State or backend compensation not preserved")
					}
					if scenario == "failed_compensation" {
						if stlerr.CodeOf(err) != stlerr.CodeRollback || stlerr.EvidenceOf(err).Rollback != "incomplete" {
							t.Fatal("unresolved persistence not typed", err)
						}
						op, ok := got.FindLocalHostOperation(l.ID)
						if !ok || !op.PersistenceUncertain || op.PersistenceBefore != beforeDigest {
							t.Fatal("durable persistence uncertainty lost")
						}
						data, err := os.ReadFile(path)
						if err != nil || !runner.enabled || !strings.Contains(string(data), "ExecStart=/usr/local/bin/stl link restore --all") {
							t.Fatal("fixture did not leave unresolved unit", err)
						}
						e.localHostBootID = func() (string, error) { return localBootB, nil }
						if _, err := e.RestoreAll(ctx); err == nil {
							t.Fatal("kernel change incorrectly settled persistent unit")
						}
						if _, ok := mustState(t, store).FindLocalHostOperation(l.ID); !ok {
							t.Fatal("persistent uncertainty consumed")
						}
						// Independently restore the exact original owned unit state.
						runner.failDisable = false
						if err := manager.RemoveRestore(ctx); err != nil {
							t.Fatal(err)
						}
						if boot.name == "trusted" {
							if _, err := e.RestoreAll(ctx); err != nil {
								t.Fatal("verified persistent and kernel recovery", err)
							}
						} else {
							if op.HostBootID != "" || op.EffectsSettled() {
								t.Fatal("untrusted birth received recovery authority")
							}
							if _, err := e.RestoreAll(ctx); err == nil {
								t.Fatal("later trusted boot promoted untrusted birth")
							}
							if _, ok := mustState(t, store).FindLocalHostOperation(l.ID); !ok {
								t.Fatal("untrusted original reservation consumed")
							}
						}
						return
					}
					if stlerr.CodeOf(err) != stlerr.CodeState || len(got.LocalHostOperations) != 0 {
						t.Fatal("verified compensation did not consume journal", err)
					}
					afterDigest, err := manager.ObserveRestorePersistence(ctx)
					if err != nil || beforeDigest != afterDigest {
						t.Fatal("unit baseline changed", err)
					}
					if priorBytes != nil {
						data, err := os.ReadFile(path)
						if err != nil || !reflect.DeepEqual(data, priorBytes) || runner.enabled != (scenario == "existing_owned_transition") {
							t.Fatal("prior unit content or enablement not restored", err)
						}
					} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || runner.enabled {
						t.Fatal("first unit retained", err)
					}
				})
			}
		})
	}
}

// The canonical manager can pass its own admission while the independent
// baseline observer fails. Unknown persistence must not become a vacancy proof.
type unavailablePersistenceObserver struct{ linux.SystemdPersistence }

func (p unavailablePersistenceObserver) ObserveRestorePersistence(context.Context) (string, error) {
	return "", errors.New("independent persistence observation unavailable")
}

func TestLocalPersistencePreflightRejectDoesNotReserve(t *testing.T) {
	for _, boot := range persistenceBootWitnesses() {
		for _, existing := range []bool{false, true} {
			name := "new_link"
			if existing {
				name = "committed_noop"
			}
			t.Run(boot.name+"/"+name, func(t *testing.T) {
				ctx := context.Background()
				root, unitDir := t.TempDir(), t.TempDir()
				runner := &persistenceSystemctlFixture{}
				manager := linux.SystemdPersistence{Runner: runner, UnitDir: unitDir, VerifyExecutable: func(string) error { return nil }, VerifyUnitPath: func(string) error { return nil }}
				b := &localJournalBackend{fakeBackend: newFakeBackend()}
				reg, err := backend.NewRegistry(b)
				if err != nil {
					t.Fatal(err)
				}
				store := state.NewFileStore(root)
				tracking := &persistenceSettlementStore{Store: store}
				e, err := NewWithRestorePersistence(reg, tracking, state.NewLockManager(root), manager, "/usr/local/bin/stl")
				if err != nil {
					t.Fatal(err)
				}
				e.localHostBootID = boot.witness
				e.EnableLocalEffectTracking()
				l := linkFor(t, "persistence-preflight", "10.98.91.0/31", "10.98.91.1/31")
				path := filepath.Join(unitDir, "simple-tun-link-restore.service")
				var prior []byte
				if existing {
					if _, err := e.Ensure(ctx, l); err != nil {
						t.Fatal(err)
					}
					prior, err = os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
				}
				foreign := []byte("[Unit]\nDescription=external\n")
				if err := os.WriteFile(path, foreign, 0644); err != nil {
					t.Fatal(err)
				}
				original := mustState(t, store)
				begins := tracking.persistenceBegins
				applies, rollbacks := b.applyCount, b.rollbackCount
				_, err = e.Ensure(ctx, l)
				if err == nil || stlerr.CodeOf(err) != stlerr.CodeState {
					t.Fatalf("expected preflight rejection, got %v", err)
				}
				after := mustState(t, store)
				if len(after.LocalHostOperations) != 0 || !reflect.DeepEqual(after.Links, original.Links) {
					t.Fatal("preflight rejection retained reservation or changed committed State")
				}
				if tracking.persistenceBegins != begins {
					t.Fatal("read-only rejection recorded as persistence dispatch")
				}
				data, err := os.ReadFile(path)
				if err != nil || !reflect.DeepEqual(data, foreign) || runner.enabled != existing {
					t.Fatal("foreign unit or enablement changed", err)
				}
				observation, err := b.ObserveLocalRecovery(ctx, l)
				if err != nil || observation.Vacant == existing {
					t.Fatal("kernel baseline not preserved", err)
				}
				if existing {
					if b.applyCount != applies || b.rollbackCount != rollbacks {
						t.Fatal("no-op backend mutated")
					}
					if err := os.WriteFile(path, prior, 0644); err != nil {
						t.Fatal(err)
					}
				} else {
					if b.applyCount != applies+1 || b.rollbackCount != rollbacks+1 {
						t.Fatal("failed creation not compensated")
					}
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := e.Ensure(ctx, l); err != nil {
					t.Fatal("ordinary retry after correcting prerequisite", err)
				}
				if got := mustState(t, store); len(got.Links) != 1 || len(got.LocalHostOperations) != 0 {
					t.Fatal("retry did not commit normally")
				}
				if existing && tracking.persistenceBegins != begins {
					t.Fatal("unchanged persistence recorded as a dispatched mutation")
				}
			})
		}
	}
}

func TestLocalPersistenceInternalFailureAccountsForActualEffects(t *testing.T) {
	for _, boot := range persistenceBootWitnesses() {
		for _, scenario := range []string{"compensated", "unresolved", "unknown_baseline"} {
			t.Run(boot.name+"/"+scenario, func(t *testing.T) {
				ctx := context.Background()
				root, unitDir := t.TempDir(), t.TempDir()
				runner := &persistenceSystemctlFixture{failEnable: true, failDisable: scenario != "compensated"}
				manager := linux.SystemdPersistence{Runner: runner, UnitDir: unitDir, VerifyExecutable: func(string) error { return nil }, VerifyUnitPath: func(string) error { return nil }}
				before, err := manager.ObserveRestorePersistence(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var persistence RestorePersistence = manager
				if scenario == "unknown_baseline" {
					persistence = unavailablePersistenceObserver{manager}
					before = "unknown"
				}
				b := &localJournalBackend{fakeBackend: newFakeBackend()}
				reg, err := backend.NewRegistry(b)
				if err != nil {
					t.Fatal(err)
				}
				store := state.NewFileStore(root)
				e, err := NewWithRestorePersistence(reg, store, state.NewLockManager(root), persistence, "/usr/local/bin/stl")
				if err != nil {
					t.Fatal(err)
				}
				e.localHostBootID = boot.witness
				e.EnableLocalEffectTracking()
				l := linkFor(t, "persistence-internal", "10.98.92.0/31", "10.98.92.1/31")
				_, err = e.Ensure(ctx, l)
				if err == nil {
					t.Fatal("expected actual post-publication failure")
				}
				snap := mustState(t, store)
				if len(snap.Links) != 0 || b.rollbackCount != 1 {
					t.Fatal("backend compensation not completed")
				}
				if scenario == "compensated" {
					after, readErr := manager.ObserveRestorePersistence(ctx)
					if stlerr.CodeOf(err) != stlerr.CodeState || len(snap.LocalHostOperations) != 0 || readErr != nil || after != before {
						t.Fatal("known-clean compensation retained reservation", err, readErr)
					}
					runner.failEnable = false
					if _, err := e.Ensure(ctx, l); err != nil {
						t.Fatal("known-clean retry failed", err)
					}
					return
				}
				if stlerr.CodeOf(err) != stlerr.CodeRollback || stlerr.EvidenceOf(err).Rollback != "incomplete" {
					t.Fatal("unresolved persistent effect not typed", err)
				}
				op, ok := snap.FindLocalHostOperation(l.ID)
				if !ok || !op.PersistenceUncertain || op.PersistenceBefore != before {
					t.Fatal("unresolved persistence evidence missing")
				}
				if boot.name != "trusted" && (op.HostBootID != "" || op.EffectsSettled()) {
					t.Fatal("untrusted witness acquired generation authority")
				}
				if data, readErr := os.ReadFile(filepath.Join(unitDir, "simple-tun-link-restore.service")); readErr != nil || len(data) == 0 || !runner.enabled {
					t.Fatal("fixture did not retain real unit/enablement effect", readErr)
				}
				e.localHostBootID = func() (string, error) { return localBootB, nil }
				if _, err := e.RestoreAll(ctx); err == nil {
					t.Fatal("kernel change cleared unresolved persistence")
				}
				if _, ok := mustState(t, store).FindLocalHostOperation(l.ID); !ok {
					t.Fatal("reservation consumed")
				}
				if scenario == "unknown_baseline" {
					runner.failDisable = false
					if err := manager.RemoveRestore(ctx); err != nil {
						t.Fatal(err)
					}
					// Even with clean current state, an unknown original baseline
					// cannot confer authority to automatically abandon the journal.
					e.restorePersistence = manager
					if _, err := e.RestoreAll(ctx); err == nil {
						t.Fatal("unknown baseline incorrectly settled")
					}
				}
			})
		}
	}
}

// Exercise the real State writer and canonical preliminary journal sweep.
// A second reservation that never dispatched is safe to clear independently,
// but not after shared restore-unit persistence cannot be reconciled.
func TestRestorePreliminaryPersistenceStopsBeforeNextJournal(t *testing.T) {
	for _, mode := range []string{"unresolved", "verified", "link_local", "unresolved_after_ordinary"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root, unitDir := t.TempDir(), t.TempDir()
			runner := &persistenceSystemctlFixture{}
			manager := linux.SystemdPersistence{Runner: runner, UnitDir: unitDir, VerifyExecutable: func(string) error { return nil }, VerifyUnitPath: func(string) error { return nil }}
			b := &localJournalBackend{fakeBackend: newFakeBackend()}
			reg, err := backend.NewRegistry(b)
			if err != nil {
				t.Fatal(err)
			}
			store := state.NewFileStore(root)
			e, err := NewWithRestorePersistence(reg, store, state.NewLockManager(root), manager, "/usr/local/bin/stl")
			if err != nil {
				t.Fatal(err)
			}
			e.EnableLocalEffectTracking()
			e.localHostBootID = func() (string, error) { return localBootA, nil }
			committed := linkFor(t, "persistence-committed", "10.98.96.0/31", "10.98.96.1/31")
			if _, err := e.Ensure(ctx, committed); err != nil {
				t.Fatal(err)
			}
			baseline, err := manager.ObserveRestorePersistence(ctx)
			if err != nil {
				t.Fatal(err)
			}
			applies := b.applyCount
			a := linkFor(t, "persistence-first", "10.98.94.0/31", "10.98.94.1/31")
			z := linkFor(t, "persistence-later", "10.98.95.0/31", "10.98.95.1/31")
			a.ID = domain.LinkID("lnk_" + strings.Repeat("1", 32))
			z.ID = domain.LinkID("lnk_" + strings.Repeat("f", 32))
			if mode == "unresolved_after_ordinary" {
				a.ID, z.ID = z.ID, a.ID
			}
			// Prepare and advance through the normal journal/effect writer.
			prepare := func(l domain.Link) state.LocalHostOperation {
				t.Helper()
				claims := []domain.ResourceClaim{{Kind: domain.ResourceInterface, Key: l.DisplayName}}
				vacancy, err := backend.MakeLocalRecoverySnapshot(true, 0, nil)
				if err != nil {
					t.Fatal(err)
				}
				op, err := e.prepareLocalHostOperation(ctx, backend.Request{Operation: backend.OperationEnsure, Link: l}, state.LinkRecord{}, claims, vacancy)
				if err != nil {
					t.Fatal(err)
				}
				return op
			}
			first := prepare(a)
			first, err = e.markLocalHostIssuing(ctx, first)
			if err != nil {
				t.Fatal(err)
			}
			next := first
			next.EffectSequence = 1
			next.EffectActive = true
			next.EffectStage = "interface_create"
			if mode != "link_local" {
				next.EffectStage = "restore_persistence"
				next.PersistenceBefore = baseline
				next.PersistenceUncertain = true
			}
			if err := e.publishLocalEffect(ctx, &first, next); err != nil {
				t.Fatal(err)
			}
			if mode == "verified" {
				// A new verified boot plus exact original persistence and vacancy.
				e.localHostBootID = func() (string, error) { return localBootB, nil }
			} else if mode != "link_local" {
				// A new kernel is not proof of persistent unit settlement.
				e.localHostBootID = func() (string, error) { return localBootB, nil }
				if err := manager.RemoveRestore(ctx); err != nil {
					t.Fatal(err)
				}
			}
			later := prepare(z)
			before := mustState(t, store)
			_, err = e.RestoreAll(ctx)
			after := mustState(t, store)
			_, laterPresent := after.FindLocalHostOperation(later.Intent.ID)
			_, firstPresent := after.FindLocalHostOperation(first.Intent.ID)
			switch mode {
			case "verified":
				if err != nil || firstPresent || laterPresent {
					t.Fatal("verified settlement failed", err)
				}
			case "link_local":
				if err == nil || !firstPresent || laterPresent {
					t.Fatal("ordinary unresolved Link-local receipt prevented independent clearance", err)
				}
			default:
				if stlerr.CodeOf(err) != stlerr.CodeState || !reflect.DeepEqual(before.LocalHostOperations, after.LocalHostOperations) {
					t.Fatalf("shared persistence did not stop before later journal clearance: first=%t later=%t err=%v", firstPresent, laterPresent, err)
				}
			}
			if b.applyCount != applies || !reflect.DeepEqual(before.Links, after.Links) {
				t.Fatal("uncommitted journal replayed or committed intent changed")
			}
		})
	}
}
