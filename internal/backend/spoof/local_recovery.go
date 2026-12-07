package spoof

import (
	"context"
	"fmt"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func (b *Backend) ObserveLocalRecovery(ctx context.Context, link domain.Link) (core.LocalRecoverySnapshot, error) {
	observer, ok := b.host.(core.LocalRecoveryObserver)
	if !ok {
		return core.LocalRecoverySnapshot{}, fmt.Errorf("Spoof host lacks verified recovery inventory")
	}
	return observer.ObserveLocalRecovery(ctx, link)
}
