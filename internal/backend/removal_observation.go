package backend

import (
	"context"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

type removalObservationKey struct{}

// WithRemovalObservation permits alternative, independently verified local
// vacancy observations only for the selected Link's canonical Remove.
// This is not resource ownership or permission to mutate a host.
func WithRemovalObservation(ctx context.Context, id domain.LinkID) context.Context {
	return context.WithValue(ctx, removalObservationKey{}, id)
}

func IsRemovalObservation(ctx context.Context, id domain.LinkID) bool {
	return ctx != nil && ctx.Err() == nil && ctx.Value(removalObservationKey{}) == id
}
