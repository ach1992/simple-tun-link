package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Report readiness only when the parser requests more bytes after consuming
// the partial payload. The underlying pipe remains open, so EOF cannot
// accidentally make the test pass.
type replacementPendingInput struct {
	io.Reader
	ready io.Writer
	read  bool
}

func (r *replacementPendingInput) Read(p []byte) (int, error) {
	if r.read {
		fmt.Fprintln(r.ready, "waiting for successor input")
	}
	n, err := r.Reader.Read(p)
	r.read = r.read || n > 0
	return n, err
}

func replacementInputArgs(action, flag string, id domain.LinkID) []string {
	args := []string{"link", "replace", action, string(id), flag, "--json"}
	if action == "stage" {
		// Input must be complete before the Engine checks this token.
		args = append(args, "--confirm", "synthetic-confirmation")
	}
	return args
}

func TestReplacementPendingInputOperatorSignal(t *testing.T) {
	const child = "STL_TEST_REPLACEMENT_PENDING_INPUT"
	id := domain.LinkID("lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if root := os.Getenv(child); root != "" {
		b := newLifecycleFake()
		input := &replacementPendingInput{Reader: os.Stdin, ready: os.Stdout}
		code := runWithRuntimeInput(replacementInputArgs(os.Getenv("STL_TEST_REPLACEMENT_ACTION"),
			os.Getenv("STL_TEST_REPLACEMENT_INPUT_FLAG"), id), input, os.Stdout, os.Stderr,
			&runtimeOptions{stateRoot: root, backends: []backend.Backend{b}})
		t.Fatalf("blocked input unexpectedly returned without operator termination: code=%d applies=%d", code, len(b.applies))
	}
	for _, action := range []string{"preview", "stage"} {
		for _, flag := range []string{"--stdin", "--setup-stdin"} {
			for _, tc := range []struct {
				budget string
				sig    os.Signal
			}{{"15m", syscall.SIGINT}, {"0", syscall.SIGTERM}} {
				t.Run(fmt.Sprintf("%s/%s/%s/%s", action, flag, tc.budget, tc.sig), func(t *testing.T) {
					root := filepath.Join(t.TempDir(), "state")
					original := restoreTestLink(t, "a", domain.BackendGRE, "10.80.190.0/31", "10.80.190.1/31")
					seedRestoreState(t, root, original)
					statePath := filepath.Join(root, "state.json")
					before, err := os.ReadFile(statePath)
					if err != nil {
						t.Fatal(err)
					}

					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplacementPendingInputOperatorSignal$", "-test.count=1")
					cmd.Env = append(os.Environ(), child+"="+root, "STL_TEST_REPLACEMENT_ACTION="+action,
						"STL_TEST_REPLACEMENT_INPUT_FLAG="+flag, lifecycleTimeoutEnv+"="+tc.budget)
					input, err := cmd.StdinPipe()
					if err != nil {
						t.Fatal(err)
					}
					defer input.Close()
					output, err := cmd.StdoutPipe()
					if err != nil {
						t.Fatal(err)
					}
					var stderr bytes.Buffer
					cmd.Stderr = &stderr
					if err := cmd.Start(); err != nil {
						t.Fatal(err)
					}
					waited := false
					defer func() {
						if !waited {
							cancel()
							_ = cmd.Wait()
						}
					}()
					partial := "{"
					if flag == "--setup-stdin" {
						partial = "stl://"
					}
					if _, err := io.WriteString(input, partial); err != nil {
						t.Fatal(err)
					}
					line, err := bufio.NewReader(output).ReadString('\n')
					if err != nil || line != "waiting for successor input\n" {
						t.Fatalf("child never reached incomplete input wait: %v", err)
					}
					if err := cmd.Process.Signal(tc.sig); err != nil {
						t.Fatal(err)
					}
					err = cmd.Wait()
					waited = true
					var exit *exec.ExitError
					if !errors.As(err, &exit) {
						t.Fatalf("expected signal termination, got %v", err)
					}
					status, ok := exit.Sys().(syscall.WaitStatus)
					if ctx.Err() != nil || !ok || !status.Signaled() || status.Signal() != tc.sig {
						t.Fatalf("pending input did not terminate on operator signal while pipe remained open: status=%v ctx=%v", status, ctx.Err())
					}
					after, err := os.ReadFile(statePath)
					if err != nil || !bytes.Equal(before, after) {
						t.Fatalf("pre-effect input cancellation changed State: %v", err)
					}
				})
			}
		}
	}
}

func TestReplacementInvalidDurationRejectedBeforeInput(t *testing.T) {
	t.Setenv(lifecycleTimeoutEnv, "invalid")
	root := filepath.Join(t.TempDir(), "state")
	original := restoreTestLink(t, "a", domain.BackendGRE, "10.80.190.0/31", "10.80.190.1/31")
	seedRestoreState(t, root, original)
	// A nil underlying reader deliberately fails if a read is attempted.
	input := &replacementPendingInput{}
	b := newLifecycleFake()
	var out, stderr bytes.Buffer
	code := runWithRuntimeInput(replacementInputArgs("preview", "--stdin", original.ID), input, &out, &stderr,
		&runtimeOptions{stateRoot: root, backends: []backend.Backend{b}})
	var failure linkReadErrorResponse
	if err := json.Unmarshal(out.Bytes(), &failure); err != nil || code == 0 ||
		failure.Error == nil || failure.Error.Code != stlerr.CodeInvalid || len(b.applies) != 0 {
		t.Fatal("invalid duration was not rejected before reading successor input")
	}
}
