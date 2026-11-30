package backend

import (
	"context"
	"errors"
	"testing"
)

func TestLocalActivationRetainsObservationCause(t *testing.T) {
	ctx := context.Background()
	before := LocalActivation{State: "up", IfIndex: 42}
	cause := errors.New("typed fixture inspection failure")
	for _, failAt := range []int{1, 2, 3, 4} {
		calls := 0
		current := before
		observe := func(context.Context) (LocalActivation, error) {
			calls++
			if calls == failAt {
				return LocalActivation{}, cause
			}
			return current, nil
		}
		set := func(_ context.Context, index int, up bool) error {
			if index != before.IfIndex {
				t.Fatal("wrong generation")
			}
			current.State = "down"
			if up {
				current.State = "up"
			}
			return nil
		}
		undo, err := ChangeLocalActivation(ctx, before, false, false, observe, set)
		if failAt <= 2 {
			if !errors.Is(err, cause) {
				t.Fatalf("forward observation lost cause at %d: %v", failAt, err)
			}
		} else {
			if err != nil || undo == nil {
				t.Fatal("expected applied transition")
			}
			if err := undo(ctx); !errors.Is(err, cause) {
				t.Fatalf("compensation lost cause at %d: %v", failAt, err)
			}
		}
	}
}
