package spoofhost

import (
	"context"
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// loadStartupQueue is called while the queue startup lock is held until the
// original TUN is configured. Only the queue policy may differ from the
// protected original; peer enrollment is normalized exactly as before.
func loadStartupQueue(ctx context.Context, store state.Store, conf Config) (domain.Link, error) {
	link := conf.Link
	snapshot, err := store.Load(ctx)
	if err != nil {
		return link, fmt.Errorf("read committed Spoof queue policy: %w", err)
	}
	record, ok := snapshot.Find(link.ID)
	if !ok || !record.Desired.TXQueue.Managed {
		return link, nil
	}
	normalized, err := normalizedConfig(record.Desired)
	if err != nil || normalized != conf {
		return link, errors.New("committed Spoof queue does not match protected original topology")
	}
	link.TXQueue = record.Desired.TXQueue
	return link, nil
}
