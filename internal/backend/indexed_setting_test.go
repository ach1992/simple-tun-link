package backend

import (
	"context"
	"errors"
	"testing"
)

func TestChangeIndexedSetting(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		wanted                                uint32
		failBefore, failAfter, drift, replace bool
		wantWrites                            int
		wantError, wantUndoError              bool
	}{
		{name: "no-op", wanted: 1000},
		{name: "explicit zero", wanted: 0, wantWrites: 2},
		{name: "failed ACK without effect", wanted: 2000, failBefore: true, wantWrites: 1, wantError: true},
		{name: "failed ACK with effect", wanted: 2000, failAfter: true, wantWrites: 2, wantError: true},
		{name: "intervening value", wanted: 2000, drift: true, wantWrites: 1, wantUndoError: true},
		{name: "replacement", wanted: 2000, replace: true, wantWrites: 1, wantUndoError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, writes, generation := uint32(1000), 0, 1
			read := func(context.Context) (uint32, error) {
				if generation != 1 {
					return 0, ErrIndeterminateHostEffect
				}
				return value, nil
			}
			set := func(_ context.Context, n uint32) error {
				writes++
				if writes == 1 && tc.failBefore {
					return errors.New("ACK lost before effect")
				}
				value = n
				if writes == 1 && tc.failAfter {
					return errors.New("ACK lost after effect")
				}
				return nil
			}
			undo, changed, err := ChangeIndexedSetting(t.Context(), "test", value, tc.wanted, read, set)
			if (err != nil) != tc.wantError || changed != (tc.wanted != 1000) {
				t.Fatalf("apply: changed=%v err=%v", changed, err)
			}
			if tc.drift {
				value = 3000
			}
			if tc.replace {
				generation++
			}
			if undo != nil {
				if err := undo(t.Context()); (err != nil) != tc.wantUndoError {
					t.Fatalf("rollback: %v", err)
				}
			}
			if writes != tc.wantWrites || !tc.wantUndoError && value != 1000 {
				t.Fatalf("writes=%d value=%d", writes, value)
			}
		})
	}
}

func TestChangeIndexedSettingRefusesStaleInitialValue(t *testing.T) {
	undo, changed, err := ChangeIndexedSetting(t.Context(), "test", 1000, 2000,
		func(context.Context) (int, error) { return 1500, nil },
		func(context.Context, int) error { t.Fatal("stale write"); return nil })
	if undo != nil || changed || err == nil {
		t.Fatalf("stale value admitted: changed=%t err=%v", changed, err)
	}
}
