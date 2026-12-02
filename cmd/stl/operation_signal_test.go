package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Only this isolated test subprocess receives the signal. Its backend effects
// are synthetic; no real Link, helper, firewall or service is modified.
type signalCancellationBackend struct {
	*replacementCLITarget
	sig      os.Signal
	budget   time.Duration
	canceled bool
	undos    int
}

func (b *signalCancellationBackend) Apply(ctx context.Context, req backend.Request, obs backend.Observation, plan backend.Plan) (backend.Rollback, error) {
	deadline, hasDeadline := ctx.Deadline()
	if b.budget == 0 && hasDeadline || b.budget != 0 &&
		(!hasDeadline || time.Until(deadline) <= b.budget-10*time.Second || time.Until(deadline) > b.budget) {
		return nil, errors.New("unexpected active operation budget")
	}
	undo, err := b.lifecycleFakeBackend.Apply(ctx, req, obs, plan)
	if err != nil {
		return undo, err
	}
	rollback := func(cleanup context.Context) error {
		b.undos++
		if _, ok := cleanup.Deadline(); !ok || cleanup.Err() != nil {
			return errors.New("compensation did not receive a fresh bounded context")
		}
		return undo(cleanup)
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		return rollback, err
	}
	if err := self.Signal(b.sig); err != nil {
		return rollback, err
	}
	select {
	case <-ctx.Done():
		b.canceled = errors.Is(ctx.Err(), context.Canceled)
		return rollback, ctx.Err()
	case <-time.After(5 * time.Second):
		return rollback, errors.New("operator signal did not cancel active operation")
	}
}

func TestLifecycleOperatorSignalCancellation(t *testing.T) {
	const childEnv = "STL_TEST_OPERATION_SIGNAL_PATH"
	if path := os.Getenv(childEnv); path != "" {
		budget := lifecycleTimeLimit
		if raw := os.Getenv(lifecycleTimeoutEnv); raw != "" {
			var err error
			budget, err = time.ParseDuration(raw)
			if err != nil {
				t.Fatal(err)
			}
		}
		var sig os.Signal = os.Interrupt
		if os.Getenv("STL_TEST_OPERATION_SIGNAL") == "term" {
			sig = syscall.SIGTERM
		}
		b := &signalCancellationBackend{
			replacementCLITarget: &replacementCLITarget{newLifecycleFake()},
			sig:                  sig, budget: budget,
		}
		switch path {
		case "ensure":
			testSignalCanceledEnsure(t, b)
		case "replace-cli", "replace-menu":
			testSignalCanceledReplacement(t, b, path == "replace-menu")
		default:
			t.Fatal("unknown isolated test path")
		}
		if !b.canceled || b.undos != 1 || len(b.applies) != 1 {
			t.Fatalf("signal did not reach one active Apply and owned undo: canceled=%t undos=%d applies=%d", b.canceled, b.undos, len(b.applies))
		}
		return
	}
	for _, path := range []string{"ensure", "replace-cli", "replace-menu"} {
		for _, tc := range []struct{ budget, sig string }{{"", "int"}, {"15m", "term"}, {"0", "int"}, {"0", "term"}} {
			t.Run(fmt.Sprintf("%s/%s/%s", path, tc.budget, tc.sig), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLifecycleOperatorSignalCancellation$", "-test.count=1")
				cmd.Env = append(os.Environ(), childEnv+"="+path, lifecycleTimeoutEnv+"="+tc.budget,
					"STL_TEST_OPERATION_SIGNAL="+tc.sig, "TERM=xterm", "NO_COLOR=1")
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("isolated signal qualification failed: %v\n%s", err, sanitizedMenuTestTranscript(string(output)))
				}
			})
		}
	}
}

func testSignalCanceledEnsure(t *testing.T, b *signalCancellationBackend) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state")
	link, raw := makeLifecycleDesired(t, "a", "10.70.11.0/31")
	options := &runtimeOptions{stateRoot: root, backends: []backend.Backend{b}}
	var out, stderr bytes.Buffer
	code := runWithRuntimeInput([]string{"link", "ensure", "--stdin", "--json"}, strings.NewReader(raw), &out, &stderr, options)
	var failure lifecycleFailureResponse
	if err := json.Unmarshal(out.Bytes(), &failure); err != nil || code == 0 || failure.Error == nil ||
		failure.Error.Code != stlerr.CodeApply || failure.Error.Evidence == nil ||
		failure.Error.Evidence.Rollback != "completed_unverified" {
		t.Fatalf("canceled Ensure did not report owned compensation: code=%d failure=%+v", code, failure)
	}
	s, err := state.NewFileStore(root).Load(context.Background())
	if err != nil || len(s.Links) != 0 || b.present[link.ID] {
		t.Fatal("canceled Ensure left committed intent or synthetic backend effect")
	}
	assertSignalTestLocksReleased(t, root, []domain.ResourceClaim{app.LinkLockClaim(link.ID),
		{Kind: domain.ResourceInterface, Key: "test" + string(link.ID)[4:16]},
		{Kind: domain.ResourceLinkSubnet, Key: link.Addresses.Local.Masked().String()}})
}

func testSignalCanceledReplacement(t *testing.T, b *signalCancellationBackend, menu bool) {
	t.Helper()
	f, next := replacementMenuFixture(t)
	f.options.backends[len(f.options.backends)-1] = b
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
	before, err := f.store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if menu {
		tty, done := startManageTTY(t, f.options, 110)
		tty.expect("Choose a task:")
		tty.send("3")
		tty.expect("Choose")
		tty.send(string(f.id))
		tty.expect("Cut over this server")
		tty.expect("Choose an action:")
		tty.send("2")
		tty.expect("Type CUTOVER to confirm")
		tty.send("CUTOVER")
		tty.expect("replacement action not confirmed")
		tty.expect("Press Enter")
		tty.send("")
		tty.expect("Choose a task:")
		tty.send("8")
		manageTTYDone(t, done, 0)
	} else {
		var out, stderr bytes.Buffer
		code := runWithRuntimeInput([]string{"link", "replace", "cutover", string(f.id), "--confirm", p.Confirmation, "--json"}, strings.NewReader(""), &out, &stderr, f.options)
		var failure linkReadErrorResponse
		if err := json.Unmarshal(out.Bytes(), &failure); err != nil || code == 0 || failure.Error == nil ||
			failure.Error.Code != stlerr.CodeApply || failure.Error.Evidence == nil ||
			failure.Error.Evidence.Rollback != "completed_unverified" ||
			!strings.HasPrefix(failure.Error.Evidence.Stage, "replacement_suboperation:") {
			t.Fatalf("canceled replacement CLI did not report suboperation compensation: code=%d failure=%+v", code, failure)
		}
	}
	after, err := f.store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op, found := after.FindReplacement(f.id)
	old, exists := after.Find(f.id)
	_, successor := after.Find(next.ID)
	priorSibling, _ := before.Find(f.unrelatedID)
	currentSibling, sibling := after.Find(f.unrelatedID)
	if !found || op.Phase != state.ReplacementSwitching || op.Confirmation != p.Confirmation ||
		!exists || !old.Paused || !op.MatchesOriginal(old) || successor || b.present[next.ID] ||
		!sibling || !reflect.DeepEqual(priorSibling, currentSibling) || f.retirement.calls != 0 {
		t.Fatal("canceled cutover lost original recovery intent, committed successor or changed sibling")
	}
	for _, path := range []string{f.offerPath, f.cliOutput, f.unrelatedPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("canceled cutover lost retained file")
		}
	}
	claims := append([]domain.ResourceClaim{app.LinkLockClaim(f.id), app.LinkLockClaim(next.ID)}, op.SuccessorClaims...)
	claims = append(claims, old.OwnedResources...)
	assertSignalTestLocksReleased(t, f.options.stateRoot, claims)
}

func assertSignalTestLocksReleased(t *testing.T, root string, claims []domain.ResourceClaim) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, err := state.NewLockManager(root).Acquire(ctx, claims)
	if err != nil {
		t.Fatalf("canceled operation stranded locks: %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

func TestSignalOperationDefaultsAndInvalidOverride(t *testing.T) {
	for _, fallback := range []time.Duration{2 * time.Minute, 3 * time.Minute, 5 * time.Minute} {
		t.Setenv(lifecycleTimeoutEnv, "")
		ctx, cancel, err := signalLinkOperationContext(fallback)
		if err != nil {
			t.Fatal(err)
		}
		deadline, ok := ctx.Deadline()
		cancel()
		if !ok || time.Until(deadline) > fallback || time.Until(deadline) <= fallback-time.Second {
			t.Fatalf("default operation deadline changed: %v", fallback)
		}
	}
	t.Setenv(lifecycleTimeoutEnv, "invalid")
	ctx, cancel, err := signalLinkOperationContext(lifecycleTimeLimit)
	if err == nil || ctx != nil || cancel != nil {
		t.Fatal("invalid duration opened an operation context")
	}
	root := filepath.Join(t.TempDir(), "state")
	b := newLifecycleFake()
	_, raw := makeLifecycleDesired(t, "a", "10.70.11.0/31")
	code, out, stderr := runLifecycleTest(t, root, b, []string{"link", "ensure", "--stdin", "--json"}, raw)
	var failure lifecycleFailureResponse
	if err := json.Unmarshal([]byte(out), &failure); err != nil || code == 0 ||
		failure.Error == nil || failure.Error.Code != stlerr.CodeInvalid ||
		len(b.applies) != 0 || stderr != "" {
		t.Fatal("invalid duration did not reject before backend Apply")
	}
}
