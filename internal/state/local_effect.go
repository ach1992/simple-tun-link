package state

import "context"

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
