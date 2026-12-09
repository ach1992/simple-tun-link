package main

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestConfiguredOperationTimeout(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    time.Duration
		invalid bool
	}{
		{"", 5 * time.Minute, false},
		{"15m", 15 * time.Minute, false},
		{"48h", 48 * time.Hour, false},
		{"0", 0, false},
		{"-1s", 0, true},
		{"invalid", 0, true},
		{"999999999999999999h", 0, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(lifecycleTimeoutEnv, tc.value)
			got, err := configuredOperationTimeout(lifecycleTimeoutEnv, 5*time.Minute)
			if got != tc.want || (err != nil) != tc.invalid {
				t.Fatalf("duration=%v error=%v", got, err)
			}
		})
	}
}

func TestOperationContextPreservesParentCancellation(t *testing.T) {
	parent, stop := context.WithCancel(context.Background())
	defer stop()
	ctx, cancel := operationContext(parent, 0)
	defer cancel()
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("explicit zero retained outer deadline")
	}
	stop()
	if ctx.Err() != context.Canceled {
		t.Fatal("parent cancellation was lost")
	}
	parent, stop = context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	ctx, cancel = operationContext(parent, 48*time.Hour)
	defer cancel()
	want, _ := parent.Deadline()
	got, ok := ctx.Deadline()
	if !ok || !got.Equal(want) {
		t.Fatal("override extended caller's deadline")
	}
}

func TestConfiguredDownloadTimeoutAndCleanEnvironment(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    time.Duration
		invalid bool
	}{
		{"", 90 * time.Second, false},
		{"900", 900 * time.Second, false},
		{"0", 0, false},
		{"9223372036", 9223372036 * time.Second, false},
		{"9223372037", 0, true},
		{"-1", 0, true},
		{"01", 0, true},
		{"1m", 0, true},
		{"1;echo", 0, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(downloadTimeoutEnv, tc.value)
			d, err := configuredDownloadTimeout(90 * time.Second)
			if d != tc.want || (err != nil) != tc.invalid {
				t.Fatalf("duration=%v error=%v", d, err)
			}
			env, err := withDownloadTimeoutEnvironment([]string{"PATH=/usr/bin"})
			if (err != nil) != tc.invalid {
				t.Fatalf("environment error=%v", err)
			}
			if !tc.invalid {
				want := []string{"PATH=/usr/bin"}
				if tc.value != "" {
					want = append(want, downloadTimeoutEnv+"="+tc.value)
				}
				if !reflect.DeepEqual(env, want) {
					t.Fatalf("env=%v want=%v", env, want)
				}
			}
		})
	}
}
