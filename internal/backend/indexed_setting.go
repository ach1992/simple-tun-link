package backend

import (
	"context"
	"fmt"
)

// ChangeIndexedSetting is the common transaction for one endpoint-local
// kernel setting. The caller supplies an observer that proves the SAME
// owned interface generation on every read, and a setter pinned to its
// index. A failed write may have taken effect. Compensation is allowed only
// for the captured original value or the exact value this call requested.
func ChangeIndexedSetting[T comparable](ctx context.Context, setting string, original, wanted T,
	observe func(context.Context) (T, error), set func(context.Context, T) error,
) (Rollback, bool, error) {
	before, err := observe(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%s inspection before mutation: %w", setting, err)
	}
	if before != original {
		return nil, false, fmt.Errorf("%s changed before mutation", setting)
	}
	if before == wanted {
		return nil, false, nil
	}
	undo := func(c context.Context) error {
		now, err := observe(c)
		if err != nil {
			return fmt.Errorf("%s rollback inspection: %w", setting, err)
		}
		switch now {
		case original:
			// An unsuccessful ACK can leave the original value intact.
			return nil
		case wanted:
		default:
			return fmt.Errorf("%s rollback refuses an unexpected value", setting)
		}
		if err := set(c, original); err != nil {
			return fmt.Errorf("%s rollback write failed or uncertain: %w", setting, err)
		}
		after, err := observe(c)
		if err != nil {
			return fmt.Errorf("%s rollback readback: %w", setting, err)
		}
		if after != original {
			return fmt.Errorf("%s rollback value unverified", setting)
		}
		return nil
	}
	if err := set(ctx, wanted); err != nil {
		return undo, true, fmt.Errorf("%s mutation failed or may have taken effect: %w", setting, err)
	}
	after, err := observe(ctx)
	if err != nil {
		return undo, true, fmt.Errorf("%s post-apply readback: %w", setting, err)
	}
	if after != wanted {
		return undo, true, fmt.Errorf("%s post-apply value unverified", setting)
	}
	return undo, true, nil
}
