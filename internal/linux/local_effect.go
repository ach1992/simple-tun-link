package linux

import (
	"context"
	"os"

	"github.com/ach1992/simple-tun-link/internal/state"
)

// RunLocalEffect records a known native mutation before dispatch and after
// the exact synchronous child has returned a positive acknowledgement.
// No command line, stdout, key descriptor or secret is written to State.
// A nonzero/ambiguous outcome remains uncertain even if the child was
// reaped; a subsequent verified in-process compensation can still settle
// the original transaction.
func RunLocalEffect(ctx context.Context, runner Runner, stage, name string, args ...string) (CommandResult, error) {
	finish, err := state.BeginLocalEffect(ctx, stage)
	if err != nil {
		return CommandResult{}, err
	}
	result, runErr := runner.Run(ctx, name, args...)
	return result, state.CompleteLocalEffect(finish, runErr, localCommandSettled(result, runErr))
}

func RunLocalEffectWithFiles(ctx context.Context, runner FileRunner, stage, name string, files []*os.File, args ...string) (CommandResult, error) {
	finish, err := state.BeginLocalEffect(ctx, stage)
	if err != nil {
		return CommandResult{}, err
	}
	result, runErr := runner.RunWithFiles(ctx, name, files, args...)
	return result, state.CompleteLocalEffect(finish, runErr, localCommandSettled(result, runErr))
}

func localCommandSettled(result CommandResult, err error) bool {
	return result.Execution != nil && (!result.Execution.Started || err == nil && result.Execution.Reaped)
}
