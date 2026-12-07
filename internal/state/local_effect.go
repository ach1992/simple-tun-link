package state

import (
	"context"
	"errors"
	"fmt"
)

type localEffectKey struct{}

// LocalEffectBegin is supplied by the canonical Engine only after the
// original pre-effect journal has been durably prepared and dispatched.
// The returned completion records whether the specific call is settled.
// It does not assert that a mutation succeeded or that a resource is owned.
type LocalEffectBegin func(context.Context, string) (func(bool) error, error)

func WithLocalEffectTracking(ctx context.Context, begin LocalEffectBegin) context.Context {
	return context.WithValue(ctx, localEffectKey{}, begin)
}

func BeginLocalEffect(ctx context.Context, stage string) (func(bool) error, error) {
	if begin, ok := ctx.Value(localEffectKey{}).(LocalEffectBegin); ok && begin != nil {
		return begin(ctx, stage)
	}
	return func(bool) error { return nil }, nil
}

// LocalEffectReceiptError means the synchronous action succeeded, but
// its completion could not be durably recorded. It is not a failed host
// ACK and is not, by itself, authority to mutate or delete a resource.
type LocalEffectReceiptError struct{ Cause error }

func (e *LocalEffectReceiptError) Error() string {
	return fmt.Sprintf("host action acknowledged; durable completion unavailable: %v", e.Cause)
}
func (e *LocalEffectReceiptError) Unwrap() error { return e.Cause }

func LocalEffectAcknowledged(err error) bool {
	var receipt *LocalEffectReceiptError
	return errors.As(err, &receipt)
}

// CompleteLocalEffect keeps successful host evidence separate from the
// publication result. An unsuccessful host action is always reported as
// such, even when recording its outcome also fails.
func CompleteLocalEffect(finish func(bool) error, actionErr error, settled bool) error {
	receiptErr := finish(settled)
	if receiptErr == nil {
		return actionErr
	}
	if actionErr != nil {
		return errors.Join(actionErr, receiptErr)
	}
	return &LocalEffectReceiptError{Cause: receiptErr}
}
