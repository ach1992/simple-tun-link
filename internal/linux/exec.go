package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const defaultCommandTimeout = 10 * time.Second

// CommandResult keeps stdout and stderr separate so callers can parse expected
// machine output without turning arbitrary command text into a public error.
type CommandResult struct {
	Stdout    []byte
	Stderr    []byte
	Execution *ProcessExecution
}

// ProcessExecution is proof about the direct owned child only, not its
// traffic or arbitrary descendants. A nil pointer means no execution evidence.
type ProcessExecution struct {
	Started bool
	Reaped  bool
}

// Runner is the narrow process-execution seam used by Linux integration.
// Implementations receive a binary name and already-separated argv entries;
// callers must never build a shell command string from untrusted input.
type Runner interface {
	Run(context.Context, string, ...string) (CommandResult, error)
}

// CaptureLimits are per-stream byte ceilings for a bounded subprocess probe.
// Both limits must be positive. The process is canceled immediately when
// either stream exceeds its ceiling, without buffering the extra bytes.
type CaptureLimits struct {
	Stdout int
	Stderr int
}

// ErrInventoryDiagnostics marks a successful command with an incomplete or
// otherwise unverified inventory. It contains no raw diagnostic text.
var ErrInventoryDiagnostics = errors.New("local inventory is incomplete or contains unverified diagnostics")

// RunInventory reads an authoritative local inventory. Netlink tools can
// exit successfully after an interrupted dump; a diagnostic on stderr then
// prevents treating even syntactically valid stdout as a complete snapshot.
// Do not expose raw tool diagnostics or alter mutation-command semantics.
func RunInventory(ctx context.Context, runner Runner, name string, args ...string) (CommandResult, error) {
	if ctx == nil || runner == nil {
		return CommandResult{}, fmt.Errorf("inventory requires a context and runner")
	}
	if err := ctx.Err(); err != nil {
		return CommandResult{}, err
	}
	result, err := runner.Run(ctx, name, args...)
	// Preserve stdout as negative evidence on failure: callers with an
	// independent vacancy witness may still need to rule out partial rows.
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if len(result.Stderr) != 0 {
		return result, ErrInventoryDiagnostics
	}
	return result, nil
}

// BoundedRunner is optional: sensitive, untrusted-command diagnostics must
// fail closed when the configured runner cannot enforce capture bounds.
type BoundedRunner interface {
	Runner
	RunBounded(context.Context, CaptureLimits, string, ...string) (CommandResult, error)
}

// ErrOutputLimit is safe to inspect but contains no subprocess output.
var ErrOutputLimit = errors.New("command capture limit exceeded")

// boundedCapture never allocates in proportion to an oversized Write;
// cancellation terminates the subprocess even if it would ignore SIGPIPE.
type boundedCapture struct {
	buffer   bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	overflow bool
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buffer.Len() {
		b.overflow = true
		b.cancel()
		return 0, ErrOutputLimit
	}
	return b.buffer.Write(p)
}

// FileRunner is an optional execution seam for tools needing validated file
// descriptors (not secret-bearing argv, stdin or temporary config paths).
// File descriptors are inherited as /proc/self/fd/3, /proc/self/fd/4, etc.
type FileRunner interface {
	Runner
	RunWithFiles(context.Context, string, []*os.File, ...string) (CommandResult, error)
}

// ExecRunner executes Linux tools directly with os/exec. Timeout applies only
// when the caller's context does not expire sooner.
type ExecRunner struct {
	Timeout time.Duration
	// ParentBound requests Linux parent-death signaling for transient
	// direct native children. Exec credential changes (including privileged
	// ping builds) can clear it. It is not a descendant or unconditional
	// lifetime guarantee. Persistent helpers must not opt in.
	ParentBound bool
}

// CommandError deliberately omits argv, stdout, and stderr from Error(). Later
// backends may handle credential material, so generic process failures must not
// accidentally reflect command arguments or tool output into logs/JSON.
type CommandError struct {
	Command  string
	ExitCode int
	TimedOut bool
	Canceled bool

	cause error
}

func (e *CommandError) Error() string {
	if e == nil {
		return ""
	}
	switch {
	case e.TimedOut:
		return fmt.Sprintf("command %q timed out", e.Command)
	case e.Canceled:
		return fmt.Sprintf("command %q canceled", e.Command)
	case e.ExitCode >= 0:
		return fmt.Sprintf("command %q failed with exit code %d", e.Command, e.ExitCode)
	default:
		return fmt.Sprintf("command %q failed", e.Command)
	}
}

func (e *CommandError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func (r ExecRunner) Run(ctx context.Context, name string, args ...string) (CommandResult, error) {
	return r.run(ctx, name, nil, nil, args...)
}

// RunBounded is for inherently untrusted command-output surfaces. Unlike a
// post-hoc length check, it bounds memory while os/exec streams are read.
func (r ExecRunner) RunBounded(ctx context.Context, limits CaptureLimits, name string, args ...string) (CommandResult, error) {
	if limits.Stdout <= 0 || limits.Stderr <= 0 {
		return CommandResult{}, fmt.Errorf("positive command capture limits required")
	}
	return r.run(ctx, name, nil, &limits, args...)
}

func (r ExecRunner) RunWithFiles(ctx context.Context, name string, files []*os.File, args ...string) (CommandResult, error) {
	if len(files) > 4 {
		return CommandResult{}, fmt.Errorf("too many inherited command files")
	}
	for _, file := range files {
		if file == nil {
			return CommandResult{}, fmt.Errorf("invalid inherited command file")
		}
	}
	return r.run(ctx, name, files, nil, args...)
}

func (r ExecRunner) run(ctx context.Context, name string, files []*os.File, limits *CaptureLimits, args ...string) (CommandResult, error) {
	if ctx == nil {
		return CommandResult{}, fmt.Errorf("context is required")
	}
	if strings.TrimSpace(name) == "" {
		return CommandResult{}, fmt.Errorf("command name is required")
	}
	if err := ctx.Err(); err != nil {
		return CommandResult{Execution: &ProcessExecution{}}, err
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.ExtraFiles = files
	if r.ParentBound {
		// Linux associates Pdeathsig with the creating thread. Keep that
		// OS thread alive until Wait has reaped the exact child.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	}
	var stdout, stderr bytes.Buffer
	var boundedOut, boundedErr *boundedCapture
	if limits != nil {
		boundedOut = &boundedCapture{limit: limits.Stdout, cancel: cancel}
		boundedErr = &boundedCapture{limit: limits.Stderr, cancel: cancel}
		cmd.Stdout = boundedOut
		cmd.Stderr = boundedErr
	} else {
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
	}

	execution := &ProcessExecution{}
	err := cmd.Start()
	if err == nil {
		execution.Started = true
		err = cmd.Wait()
		// A nonnil ProcessState after Wait also covers signal termination.
		execution.Reaped = cmd.ProcessState != nil
	}
	if limits != nil {
		if boundedOut.overflow || boundedErr.overflow {
			// No partial untrusted bytes escape an overflowing invocation.
			return CommandResult{Execution: execution}, &CommandError{Command: name, ExitCode: -1, cause: ErrOutputLimit}
		}
		stdout = boundedOut.buffer
		stderr = boundedErr.buffer
	}
	result := CommandResult{
		Execution: execution,
		Stdout:    append([]byte(nil), stdout.Bytes()...),
		Stderr:    append([]byte(nil), stderr.Bytes()...),
	}
	if err == nil {
		return result, nil
	}

	commandErr := &CommandError{Command: name, ExitCode: -1}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		commandErr.ExitCode = exitErr.ExitCode()
	}

	if ctx.Err() != nil {
		commandErr.Canceled = true
		commandErr.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		commandErr.cause = errors.Join(err, ctx.Err())
		return result, commandErr
	}
	if runCtx.Err() != nil {
		commandErr.Canceled = true
		commandErr.TimedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
		commandErr.cause = errors.Join(err, runCtx.Err())
		return result, commandErr
	}

	commandErr.cause = err
	return result, commandErr
}
