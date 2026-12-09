package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const (
	lifecycleTimeoutEnv       = "STL_LIFECYCLE_TIMEOUT"
	restoreLinkTimeoutEnv     = "STL_RESTORE_LINK_TIMEOUT"
	defaultRestoreLinkTimeout = 30 * time.Minute
)

// The same setting is consumed by standalone Bash/curl installers. Seconds
// avoid a second duration grammar in shell; the only upper bound is Go's
// representable time.Duration. This never changes transfer byte limits.
const downloadTimeoutEnv = "STL_DOWNLOAD_TIMEOUT_SECONDS"

func configuredDownloadTimeout(fallback time.Duration) (time.Duration, error) {
	raw := os.Getenv(downloadTimeoutEnv)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != raw || n > uint64((1<<63-1)/time.Second) {
		return 0, fmt.Errorf("%s must be nonnegative integer seconds (for example 900, or 0 without a transfer deadline)", downloadTimeoutEnv)
	}
	return time.Duration(n) * time.Second, nil
}

// Forward only this validated data value through clean privileged child
// environments. An absent value preserves each transfer path's default.
func withDownloadTimeoutEnvironment(env []string) ([]string, error) {
	if os.Getenv(downloadTimeoutEnv) == "" {
		return env, nil
	}
	d, err := configuredDownloadTimeout(0)
	if err != nil {
		return nil, err
	}
	return append(env, fmt.Sprintf("%s=%d", downloadTimeoutEnv, d/time.Second)), nil
}

// An unset value preserves the caller's existing default. Explicit zero
// disables only the outer operation deadline, not individual tool,
// protocol, compensation or ownership checks.
func configuredOperationTimeout(name string, fallback time.Duration) (time.Duration, error) {
	raw, present := os.LookupEnv(name)
	if !present || raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s must be a positive Go duration (for example 15m) or 0 to disable the outer deadline", name)
	}
	return d, nil
}

func operationContext(parent context.Context, duration time.Duration) (context.Context, context.CancelFunc) {
	if duration == 0 {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, duration)
}

// Scope signal handling to the active operation, not interactive prompts.
// An explicit zero removes only the deadline, never signal cancellation.
func signalOperationContext(duration time.Duration) (context.Context, context.CancelFunc) {
	root, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := operationContext(root, duration)
	return ctx, func() { cancel(); stop() }
}

func signalLinkOperationContext(fallback time.Duration) (context.Context, context.CancelFunc, error) {
	d, err := configuredOperationTimeout(lifecycleTimeoutEnv, fallback)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := signalOperationContext(d)
	return ctx, cancel, nil
}
