package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/ach1992/simple-tun-link/internal/app"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type replacementCLITarget struct{ *lifecycleFakeBackend }

func (b *replacementCLITarget) ValidateReplacementTarget(ctx context.Context, req backend.Request, o backend.Observation, p backend.Plan, _ *backend.AddressRelease) error {
	if b.present[req.Link.ID] {
		return errors.New("successor occupied")
	}
	return b.Validate(ctx, req, o, p)
}
func (b *replacementCLITarget) VerifyReplacementVacancy(_ context.Context, link domain.Link) error {
	if b.present[link.ID] {
		return errors.New("successor present")
	}
	return nil
}

func replacementMenuFixture(t *testing.T) (interruptedMenuMASQUEFixture, domain.Link) {
	t.Helper()
	f := newMenuMASQUEFixture(t, false)
	f.options.backends = append(f.options.backends, &replacementCLITarget{newLifecycleFake()})
	s, err := f.store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	old, ok := s.Find(f.id)
	if !ok {
		t.Fatal("missing original")
	}
	next, _ := makeLifecycleDesired(t, "a", "10.70.20.0/31")
	next.Addresses = domain.LinkAddresses{Local: netip.PrefixFrom(old.Desired.Addresses.Local.Addr(), 30), Peer: netip.PrefixFrom(old.Desired.Addresses.Peer.Addr(), 30)}
	return f, next
}

func TestReplacementCLIStagePairCutoverAndFinalize(t *testing.T) {
	for _, commit := range []bool{false, true} {
		name := "rollback"
		if commit {
			name = "commit"
		}
		t.Run(name, func(t *testing.T) {
			f, next := replacementMenuFixture(t)
			id := string(f.id)
			run := func(input string, wantSuccess bool, args ...string) replacementResponse {
				t.Helper()
				var out, stderr bytes.Buffer
				code := runWithRuntimeInput(append(append([]string{"link", "replace"}, args...), "--json"), strings.NewReader(input), &out, &stderr, f.options)
				if (code == 0) != wantSuccess || strings.Contains(out.String()+stderr.String(), "PRIVATE KEY") {
					t.Fatalf("replacement %v code=%d: %s %s", args, code, out.String(), stderr.String())
				}
				var r replacementResponse
				if err := json.Unmarshal(out.Bytes(), &r); err != nil {
					t.Fatal(err)
				}
				return r
			}
			raw := desiredRequestJSON(t, next, desiredLinkSchemaVersion)
			p := run(raw, true, "preview", id, "--stdin")
			if p.Confirmation == "" || p.Successor.ID != next.ID || p.PeerConnectivity != "not_measured" || p.LocalVerified {
				t.Fatal("inaccurate preview")
			}
			run(raw, false, "stage", id, "--stdin", "--confirm", "stale")
			r := run(raw, true, "stage", id, "--stdin", "--confirm", p.Confirmation)
			if r.Phase != state.ReplacementStaged || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
				t.Fatal("stage cut original")
			}
			offer := run("", true, "peer-setup", id)
			decoded, err := pairing.DecodeSetupLink(offer.SetupLink)
			if err != nil || decoded.IsSensitive() || decoded.ReceiverLink().ID != next.ID || decoded.ReceiverLink().Addresses.Local != next.Addresses.Peer {
				t.Fatal("pairing did not invert exact successor")
			}
			status := run("", true, "status", id)
			if status.SetupLink != "" || status.Phase != state.ReplacementStaged {
				t.Fatal("unexpected status")
			}
			run("", false, "cutover", id, "--confirm", p.Confirmation, "--expected-phase", "trial")
			if !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
				t.Fatal("stale phase changed original")
			}
			r = run("", true, "cutover", id, "--confirm", p.Confirmation, "--expected-phase", "staged")
			if r.Phase != state.ReplacementTrial || !r.LocalVerified || r.PeerConnectivity != "not_measured" || f.host.observed.RuntimeReady {
				t.Fatal("inaccurate cutover")
			}
			if _, err := os.Stat(f.offerPath); err != nil {
				t.Fatal("original offer lost before commit", err)
			}
			run("", false, "commit", id, "--confirm", p.Confirmation)
			run("", false, "rollback", id, "--confirm", p.Confirmation, "--expected-phase", "staged")
			run("", true, "verify", id, "--confirm", p.Confirmation, "--expected-phase", "trial")
			if commit {
				f.retirement.fail = errors.New("injected retirement failure")
				run("", false, "commit", id, "--confirm", p.Confirmation, "--peer-confirmed")
				r = run("", true, "status", id)
				if r.Phase != state.ReplacementCommitting || r.Original.DesiredLifecycle != "removed" {
					t.Fatal("lost committed decision")
				}
				f.retirement.fail = nil
				r = run("", true, "continue", id, "--confirm", p.Confirmation)
				if !r.Completed || r.Successor.DesiredLifecycle != "active" {
					t.Fatal("finalization lost successor")
				}
				if _, err := os.Stat(f.offerPath); !os.IsNotExist(err) {
					t.Fatal("exact original offer not retired")
				}
			} else {
				r = run("", true, "rollback", id, "--confirm", p.Confirmation)
				if !r.Completed || r.Successor.DesiredLifecycle != "discarded" || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
					t.Fatal("rollback did not preserve original")
				}
				if _, err := os.Stat(f.offerPath); err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range []string{f.cliOutput, f.unrelatedPath} {
				if _, err := os.Stat(path); err != nil {
					t.Fatal("unrelated/operator-owned file lost", err)
				}
			}
			s, err := f.store.Load(context.Background())
			if err != nil || len(s.Replacements) != 0 {
				t.Fatal("journal not settled", err)
			}
		})
	}
}

func TestReplacementMenuStageCancelThroughPTY(t *testing.T) {
	f, next := replacementMenuFixture(t)
	offer, err := pairing.NewQuickOffer(pairing.Invert(next), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := offer.EncodeSetupLink()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	tty, done := startManageTTY(t, f.options, 110)
	tty.expect("Choose a task:")
	tty.send("3")
	tty.expect("Choose")
	tty.send(string(f.id))
	tty.expect("Replace transport")
	tty.send("13")
	tty.expect("Choose [1]:")
	tty.send("2")
	tty.expect("Paste successor Setup Link:")
	tty.send(raw)
	tty.expect("Type STAGE to confirm")
	tty.send("STAGE")
	tty.expect("Successor staged. No tunnel cutover was performed.")
	tty.expect("Choose an action:")
	tty.send("3")
	tty.expect("Type ROLLBACK to confirm")
	tty.send("ROLLBACK")
	tty.expect("Press Enter")
	tty.send("")
	tty.expect("Choose a task:")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := f.store.Load(context.Background())
	if err != nil || len(s.Replacements) != 0 || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
		t.Fatal("TTY cancel changed original", err)
	}
}

func TestReplacementMenuStaleCancelCannotRollbackTrial(t *testing.T) {
	f, next := replacementMenuFixture(t)
	ctx := context.Background()
	e, err := buildRuntimeEngine(*f.options)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.PreviewReplacement(ctx, f.id, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StageReplacement(ctx, f.id, next, p.Confirmation, false); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	tty, done := startManageTTY(t, f.options, 110)
	tty.expect("Choose a task:")
	tty.send("3")
	tty.expect("Choose")
	tty.send(string(f.id))
	tty.expect("Cancel staged replacement")
	tty.expect("Choose an action:")
	tty.send("3")
	tty.expect("Type ROLLBACK to confirm")
	// A different canonical process completes cutover while the terminal
	// still displays cancellation of a staged plan.
	if _, err := e.AdvanceReplacement(ctx, f.id, p.Confirmation, "cutover", false); err != nil {
		t.Fatal(err)
	}
	before, err := f.store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tty.send("ROLLBACK")
	tty.expect("replacement_confirmation_stale")
	tty.expect("Press Enter")
	after, err := f.store.Load(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || f.host.observed.RuntimeReady || f.retirement.calls != 0 {
		t.Fatal("stale cancellation changed trial")
	}
	tty.send("")
	tty.expect("Choose an action:")
	tty.send("4")
	tty.expect("Type ROLLBACK to confirm")
	tty.send("ROLLBACK")
	tty.expect("Press Enter")
	tty.send("")
	tty.expect("Choose a task:")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := f.store.Load(ctx)
	if err != nil || len(s.Replacements) != 0 || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
		t.Fatal("fresh rollback failed")
	}
}

func TestReplacementImpactProjection(t *testing.T) {
	f, next := replacementMenuFixture(t)
	ctx := context.Background()
	e, err := buildRuntimeEngine(*f.options)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := s.Find(f.id)
	dep, _ := makeLifecycleDesired(t, "b", "10.70.22.0/31")
	dep.Underlay.Local, dep.Underlay.Peer = old.Desired.Addresses.Local.Addr(), old.Desired.Addresses.Peer.Addr()
	if _, err := e.Ensure(ctx, dep); err != nil {
		t.Fatal(err)
	}
	raw := desiredRequestJSON(t, next, desiredLinkSchemaVersion)
	run := func(input string, args ...string) replacementResponse {
		t.Helper()
		var out, stderr bytes.Buffer
		if code := runWithRuntimeInput(append(append([]string{"link", "replace"}, args...), "--json"), strings.NewReader(input), &out, &stderr, f.options); code != 0 {
			t.Fatalf("action failed: %s %s", out.String(), stderr.String())
		}
		var r replacementResponse
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	p := run(raw, "preview", string(f.id), "--stdin")
	r := run(raw, "stage", string(f.id), "--stdin", "--confirm", p.Confirmation, "--allow-dependent")
	if p.ActionImpact != "read_only" || r.ActionImpact != "stage_without_cutover" || r.Phase != state.ReplacementStaged || !reflect.DeepEqual(r.KnownDependents, []domain.LinkID{dep.ID}) || !reflect.DeepEqual(p.KnownDependents, r.KnownDependents) || !f.host.observed.RuntimeReady || r.LocalVerified {
		t.Fatalf("incorrect staged impact: %+v", r)
	}
	stage := r
	r = run("", "cutover", string(f.id), "--confirm", p.Confirmation)
	if r.ActionImpact != "may_interrupt_traffic" || !r.LocalVerified || r.Phase != state.ReplacementTrial {
		t.Fatal("incorrect cutover impact")
	}
	for _, result := range []replacementResponse{p, stage, r} {
		if result.PeerConnectivity != "not_measured" || result.SecurityNotice != p.SecurityNotice || result.InterruptionNotice != p.InterruptionNotice || !strings.Contains(result.InterruptionNotice, "interrupt traffic") || !strings.Contains(result.SecurityNotice, "not authenticated or encrypted") {
			t.Fatal("inconsistent machine impact")
		}
		var out, stderr bytes.Buffer
		printReplacement(&out, &stderr, false, result)
		if !strings.Contains(out.String(), "Dependent Link") || !strings.Contains(out.String(), "interrupt traffic") || !strings.Contains(out.String(), "not authenticated or encrypted") {
			t.Fatalf("inconsistent human impact: %s", out.String())
		}
	}
}

// Inject failure at the exact terminal deletion, not a preceding phase or
// canonical Remove/Resume. The real FileStore still publishes the State.
type replacementDeletionStore struct {
	state.Store
	id         domain.LinkID
	fail       bool
	prepublish bool
}

func (s *replacementDeletionStore) Update(ctx context.Context, mutate func(*state.Snapshot) error) error {
	terminal := false
	err := s.Store.Update(ctx, func(current *state.Snapshot) error {
		_, before := current.FindReplacement(s.id)
		if err := mutate(current); err != nil {
			return err
		}
		_, after := current.FindReplacement(s.id)
		terminal = before && !after
		if terminal && s.fail && s.prepublish {
			s.fail = false
			return errors.New("injected before terminal publish")
		}
		return nil
	})
	if err == nil && terminal && s.fail {
		s.fail = false
		return &state.PublicationError{Cause: errors.New("injected after terminal rename")}
	}
	return err
}

func TestReplacementTerminalPublicationRecoveryCLI(t *testing.T) {
	for _, prepublish := range []bool{false, true} {
		for _, action := range []string{"cancel", "rollback", "commit"} {
			t.Run(action+"/"+map[bool]string{false: "post_rename", true: "before_publish"}[prepublish], func(t *testing.T) {
				f, next := replacementMenuFixture(t)
				ctx := context.Background()
				e, err := buildRuntimeEngine(*f.options)
				if err != nil {
					t.Fatal(err)
				}
				sibling, _ := makeLifecycleDesired(t, "b", "10.70.24.0/31")
				if _, err := e.Ensure(ctx, sibling); err != nil {
					t.Fatal(err)
				}
				before, err := f.store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				siblingBefore, _ := before.Find(sibling.ID)
				p, err := e.PreviewReplacement(ctx, f.id, next)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := e.StageReplacement(ctx, f.id, next, p.Confirmation, false); err != nil {
					t.Fatal(err)
				}
				if action != "cancel" {
					if _, err := e.AdvanceReplacement(ctx, f.id, p.Confirmation, "cutover", false); err != nil {
						t.Fatal(err)
					}
				}
				f.options.stateStore = &replacementDeletionStore{Store: f.store, id: f.id, fail: true, prepublish: prepublish}
				run := func(wantSuccess bool, args ...string) (replacementTerminalResponse, string) {
					t.Helper()
					var out, stderr bytes.Buffer
					code := runWithRuntimeInput(append(append([]string{"link", "replace"}, args...), "--json"), strings.NewReader(""), &out, &stderr, f.options)
					if (code == 0) != wantSuccess || strings.Contains(out.String()+stderr.String(), "PRIVATE KEY") {
						t.Fatalf("unexpected code=%d %s %s", code, out.String(), stderr.String())
					}
					var r replacementTerminalResponse
					if err := json.Unmarshal(out.Bytes(), &r); err != nil {
						t.Fatal(err)
					}
					return r, out.String()
				}
				finalAction := action
				if action == "cancel" {
					finalAction = "rollback"
				}
				args := []string{finalAction, string(f.id), "--confirm", p.Confirmation}
				if action == "commit" {
					args = append(args, "--peer-confirmed")
				}
				r, _ := run(false, args...)
				tm := r.Terminal
				expectedOutcome := map[string]string{"cancel": "cancelled", "rollback": "rolled_back", "commit": "committed"}[action]
				if r.Completed || r.Error == nil || r.Error.ReasonCode != "replacement_terminal_publication_unconfirmed" || tm.Publication != map[bool]string{false: "unconfirmed", true: "not_published"}[prepublish] || tm.Outcome != expectedOutcome || tm.Original != f.id || tm.Successor != next.ID || !app.IsReplacementTerminalRecovery(tm.RecoveryToken) || r.PeerConnectivity != "not_measured" || r.LocalVerified != (action != "cancel") || !strings.Contains(r.Error.NextStep, tm.RecoveryToken) {
					t.Fatalf("inaccurate terminal uncertainty: %+v", r)
				}
				s, err := f.store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, hasOld := s.Find(f.id)
				_, hasNext := s.Find(next.ID)
				if (len(s.Replacements) == 1) != prepublish || hasOld == (action == "commit") || hasNext != (action == "commit") {
					t.Fatal("visible canonical outcome incorrect")
				}
				if _, err := os.Stat(f.offerPath); err != nil {
					t.Fatal("original handoff cleaned before durable terminal result", err)
				}
				retired := f.retirement.calls
				target := f.options.backends[len(f.options.backends)-1].(*replacementCLITarget)
				applies := len(target.applies)
				originalRuntime := f.host.observed
				if prepublish {
					// A matching terminal witness must never consume a still-present
					// journal. Ordinary continuation retains its runtime checks.
					run(false, "continue", string(f.id), "--confirm", tm.RecoveryToken)
					still, err := f.store.Load(ctx)
					if err != nil || !reflect.DeepEqual(s, still) || len(target.applies) != applies || f.host.observed != originalRuntime {
						t.Fatal("state-only token changed present journal")
					}
					retry := "continue"
					if action == "cancel" {
						retry = "rollback"
					}
					r, _ = run(true, retry, string(f.id), "--confirm", p.Confirmation)
					if !r.Completed {
						t.Fatal("ordinary journal continuation failed")
					}
					s, err = f.store.Load(ctx)
					if err != nil || len(s.Replacements) != 0 {
						t.Fatal("journal not settled", err)
					}
				} else {
					bad := tm.RecoveryToken[:len(tm.RecoveryToken)-1]
					if strings.HasSuffix(tm.RecoveryToken, "0") {
						bad += "1"
					} else {
						bad += "0"
					}
					run(false, "continue", string(f.id), "--confirm", bad)
					r, _ = run(true, "continue", string(f.id), "--confirm", tm.RecoveryToken)
					if !r.Completed || r.LocalVerified || r.ActionImpact != "state_only" || r.Terminal.Publication != "confirmed" || r.Terminal.Outcome != expectedOutcome || r.Terminal.ProtectedHandoffPending || r.PeerConnectivity != "not_measured" || f.retirement.calls != retired || len(target.applies) != applies || f.host.observed != originalRuntime {
						t.Fatalf("invalid State-only recovery: %+v", r)
					}
				}
				after, err := f.store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				siblingAfter, _ := after.Find(sibling.ID)
				if !reflect.DeepEqual(s, after) || !reflect.DeepEqual(siblingBefore, siblingAfter) {
					t.Fatal("reattestation changed unrelated or participant State")
				}
				_, offerErr := os.Stat(f.offerPath)
				if action == "commit" && !os.IsNotExist(offerErr) || action != "commit" && offerErr != nil {
					t.Fatal("incorrect exact handoff cleanup", offerErr)
				}
				for _, path := range []string{f.cliOutput, f.unrelatedPath} {
					if _, err := os.Stat(path); err != nil {
						t.Fatal("unrelated/operator-owned handoff lost", err)
					}
				}
			})
		}
	}
}
