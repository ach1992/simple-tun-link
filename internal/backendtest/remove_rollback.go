package backendtest

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Native adapter-specific host fixtures share one Engine fault contract.
// Record every successful deletion and administrative-up invocation,
// including writes attempted before a failed acknowledgement.
type RemoveRollbackFixture struct {
	Backend        core.Backend
	Link, Sibling  domain.Link
	Arm            func(failCleanup, failReconstruction bool)
	Effects        func() (deletes, upWrites int)
	AssertRestored func(*testing.T)
}

// PrePublicationFailureStore rejects the desired Link commit before writing.
// Recovery journal preparation, dispatch markers and rollback settlement must
// still publish normally so tests exercise the intended post-effect boundary.
type PrePublicationFailureStore struct {
	state.Store
	Reject bool
}

func (s *PrePublicationFailureStore) Update(ctx context.Context, update func(*state.Snapshot) error) error {
	return s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		before := slices.Clone(snapshot.Links)
		for i := range before {
			before[i].OwnedResources = slices.Clone(before[i].OwnedResources)
		}
		if err := update(snapshot); err != nil {
			return err
		}
		if s.Reject && !reflect.DeepEqual(before, snapshot.Links) {
			return errors.New("injected pre-publication State commit failure")
		}
		return nil
	})
}

type removeVerifyFault struct {
	core.Backend
	fail bool
}

func (b *removeVerifyFault) Verify(ctx context.Context, req core.Request) (core.Observation, error) {
	observed, err := b.Backend.Verify(ctx, req)
	if err == nil && b.fail && req.Operation == core.OperationRemove {
		return nil, errors.New("injected post-deletion verification failure")
	}
	return observed, err
}

func CheckNativeRemoveRollback(t *testing.T, factory func(*testing.T, domain.Encapsulation) RemoveRollbackFixture) {
	t.Helper()
	for _, encap := range []domain.Encapsulation{domain.EncapNative, domain.EncapFOU, domain.EncapGUE} {
		for _, tc := range []struct {
			name, stage        string
			paused, incomplete bool
			code               stlerr.Code
		}{
			{"paused_commit", "state_commit", true, false, stlerr.CodeState},
			{"active_commit", "state_commit", false, false, stlerr.CodeState},
			{"paused_verify", "verify", true, false, stlerr.CodeVerify},
			{"paused_cleanup", "apply", true, false, stlerr.CodeApply},
			{"paused_incomplete_reconstruction", "state_commit", true, true, stlerr.CodeRollback},
		} {
			if tc.name == "paused_cleanup" && encap == domain.EncapNative {
				continue
			}
			t.Run(string(encap)+"/"+tc.name, func(t *testing.T) {
				ctx := context.Background()
				f := factory(t, encap)
				wrapped := &removeVerifyFault{Backend: f.Backend}
				registry, err := core.NewRegistry(wrapped)
				if err != nil {
					t.Fatal(err)
				}
				root := t.TempDir()
				committed := state.NewFileStore(root)
				store := &PrePublicationFailureStore{Store: committed}
				engine, err := app.New(registry, store, state.NewLockManager(root))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = engine.Ensure(ctx, f.Link); err != nil {
					t.Fatal(err)
				}
				if tc.paused {
					if _, err = engine.ActivateSaved(ctx, f.Link.ID, app.ActivationRequest{Action: "pause"}); err != nil {
						t.Fatal(err)
					}
				}
				if err = committed.Update(ctx, func(s *state.Snapshot) error {
					s.Upsert(state.LinkRecord{Desired: f.Sibling})
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				before, err := committed.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				record, ok := before.Find(f.Link.ID)
				if !ok || record.Paused != tc.paused {
					t.Fatal("missing prior committed activation intent")
				}
				f.Arm(tc.name == "paused_cleanup", tc.incomplete)
				store.Reject = tc.stage == "state_commit"
				wrapped.fail = tc.stage == "verify"
				result, err := engine.Remove(ctx, f.Link.ID)
				ev := stlerr.EvidenceOf(err)
				wantRollback, wantDesired := "completed_unverified", "no_commit_attempted"
				if tc.incomplete {
					wantRollback = "incomplete"
				}
				if tc.stage == "state_commit" {
					wantDesired = "prior_verified"
				}
				if result.Removed || stlerr.CodeOf(err) != tc.code || ev == nil ||
					ev.Stage != tc.stage || ev.HostMutation != "attempted" || ev.Rollback != wantRollback || ev.DesiredState != wantDesired {
					t.Fatalf("wrong failure/compensation evidence: result=%+v err=%v evidence=%+v", result, err, ev)
				}
				deletes, ups := f.Effects()
				wantUps := 1
				if tc.paused {
					wantUps = 0
				}
				if deletes != 1 || ups != wantUps {
					t.Fatalf("remove compensation deleted=%d admin-up writes=%d, expected 1/%d", deletes, ups, wantUps)
				}
				f.AssertRestored(t)
				// An independent ownership-aware read must identify the original
				// administrative state, never rely only on a callback result.
				observer := f.Backend.(core.LocalActivationObserver)
				got, err := observer.ObserveLocalActivation(ctx, f.Link, record.OwnedResources)
				wantState := "up"
				if tc.paused {
					wantState = "down"
				}
				if err != nil || got.State != wantState || got.IfIndex <= 0 {
					t.Fatalf("restored local observation: %+v %v", got, err)
				}
				after, err := committed.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				saved, ok := after.Find(f.Link.ID)
				sibling, siblingOK := after.Find(f.Sibling.ID)
				if !ok || !siblingOK || saved.Desired != record.Desired || saved.Paused != record.Paused ||
					!slices.Equal(saved.OwnedResources, record.OwnedResources) || sibling.Desired != f.Sibling || len(after.Links) != len(before.Links) {
					t.Fatalf("failed Remove changed committed intent/claims: %+v", after.Links)
				}
			})
		}
	}
}
