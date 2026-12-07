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
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type persistenceSettlementStore struct {
	state.Store
	fail, failed bool
}

func (s *persistenceSettlementStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		prior := append([]state.LocalHostOperation(nil), snapshot.LocalHostOperations...)
		if err := mutate(snapshot); err != nil {
			return err
		}
		for _, op := range prior {
			if next, ok := snapshot.FindLocalHostOperation(op.Intent.ID); s.fail && !s.failed && ok &&
				op.EffectStage == "restore_persistence" && op.EffectActive && next.EffectSequence == op.EffectSequence && !next.EffectActive {
				s.failed = true
				return errors.New("injected definite persistence receipt failure")
			}
		}
		return nil
	})
}

type persistenceSystemctlFixture struct{ enabled, failDisable bool }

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

func TestLocalPersistenceSettlementFailureCompensatesExactUnit(t *testing.T) {
	for _, scenario := range []string{"first_unit", "existing_owned_transition", "failed_compensation"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			root, unitDir := t.TempDir(), t.TempDir()
			runner := &persistenceSystemctlFixture{}
			manager := linux.SystemdPersistence{Runner: runner, UnitDir: unitDir, VerifyExecutable: func(string) error { return nil }, VerifyUnitPath: func(string) error { return nil }}
			path := filepath.Join(unitDir, "simple-tun-link-restore.service")
			var priorBytes []byte
			if scenario == "existing_owned_transition" {
				if _, _, err := manager.EnsureRestore(ctx, "/opt/stl/stl"); err != nil {
					t.Fatal(err)
				}
				var err error
				priorBytes, err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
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
			e.localHostBootID = func() (string, error) { return localBootA, nil }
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
				if _, err := e.RestoreAll(ctx); err != nil {
					t.Fatal("verified persistent and kernel recovery", err)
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
			if scenario == "existing_owned_transition" {
				data, err := os.ReadFile(path)
				if err != nil || !reflect.DeepEqual(data, priorBytes) || !runner.enabled {
					t.Fatal("prior enabled unit contents not restored", err)
				}
			} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || runner.enabled {
				t.Fatal("first unit retained", err)
			}
		})
	}
}
