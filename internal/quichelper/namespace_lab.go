//go:build linux && stl_e2e_lab

package quichelper

import (
	"context"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

// The disposable supervisor substitutes only the service-manager boundary.
// Its socket admission exercises the same function as production Host.
func NamespaceLabRequireHelperSocket(ctx context.Context, link domain.Link, active bool) error {
	return requireHelperSocket(ctx, link, active, func(c context.Context, port uint16) (bool, error) {
		return linux.AllStateUDPPortVacant(c, linux.ExecRunner{}, port)
	})
}
