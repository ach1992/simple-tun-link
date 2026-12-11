package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Exercise the actual command signal registration in an isolated test
// process. All package/service/companion effects are synthetic. Signals
// target only that subprocess, never the test runner or any host service.
func TestSelectedPreparationOperatorSignal(t *testing.T) {
	const child = "STL_TEST_SELECTED_PREPARATION_SIGNAL"
	if scenario := os.Getenv(child); scenario != "" {
		sig := os.Interrupt
		if os.Getenv("STL_TEST_SELECTED_PREPARATION_TERM") == "1" {
			sig = syscall.SIGTERM
		}
		testSelectedPreparationSignal(t, scenario, sig)
		return
	}
	for _, scenario := range []string{"before_mutation", "package_apply", "package_verify", "runtime_published", "runtime_inventory", "runtime_observation", "companion_postflight", "artifact_only"} {
		for _, signal := range []string{"int", "term"} {
			t.Run(scenario+"/"+signal, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSelectedPreparationOperatorSignal$", "-test.count=1")
				cmd.Env = append(os.Environ(), child+"="+scenario, "STL_TEST_SELECTED_PREPARATION_TERM="+map[string]string{"int": "0", "term": "1"}[signal])
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("isolated signal qualification failed: %v\n%s", err, output)
				}
			})
		}
	}
}

func testSelectedPreparationSignal(t *testing.T, scenario string, sig os.Signal) {
	t.Helper()
	selected := tunnelOption{backend: domain.BackendIPsec, mode: domain.EncapESP}
	if scenario == "companion_postflight" {
		selected = tunnelOption{backend: domain.BackendWireGuardWSS, mode: domain.EncapUDP}
	}
	kernelScope := "running"
	args := []string{"--backend", string(selected.backend), "--encapsulation", string(selected.mode), "--runtime", "--json"}
	if scenario == "artifact_only" {
		kernelScope = "installed"
		args = []string{"--backend", "ipsec", "--encapsulation", "esp", "--kernel-release", "fixture-kernel", "--json"}
	}
	packagesReady, runtimeReady := false, false
	packageEffects, runtimeEffects, signals := 0, 0, 0
	armed := false
	interrupt := func(ctx context.Context) {
		t.Helper()
		if !armed {
			t.Fatal("unexpected signal fixture phase")
		}
		armed = false
		signals++
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		if err := self.Signal(sig); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatalf("expected operator cancellation, got %v", ctx.Err())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("operator signal did not reach active command phase")
		}
	}
	ops := prerequisiteCommandOps{
		preview: func(ctx context.Context, got tunnelOption, _ string) (selectedPackagePreview, error) {
			if got != selected {
				t.Fatal("wrong selected package inventory")
			}
			if armed && (scenario == "before_mutation" || scenario == "package_verify" && packagesReady || scenario == "runtime_inventory" && runtimeReady) {
				interrupt(ctx)
				return selectedPackagePreview{}, ctx.Err()
			}
			p := selectedPackagePreview{kernelRelease: "fixture-kernel", kernelScope: kernelScope, packages: "iproute2 charon-systemd"}
			for _, name := range selectedKernelModules(selected) {
				p.modules = append(p.modules, selectedModuleObservation{name, "builtin"})
			}
			if !packagesReady {
				p.missing, p.aptInstall, p.aptDigest = "charon-systemd", "charon-systemd=1", "fixture-plan"
			}
			return p, nil
		},
		prepare: func(ctx context.Context, got tunnelOption, p selectedPackagePreview) error {
			if got != selected || ctx.Err() != nil {
				t.Fatal("unexpected package operation")
			}
			if p.missing != "" {
				packageEffects++
				packagesReady = true
			}
			if armed && (scenario == "package_apply" || scenario == "artifact_only") {
				interrupt(ctx)
				// Canonical transaction may have settled despite the signal.
				// A successful child exit must not advance another phase.
				return nil
			}
			return nil
		},
		runtimeObserve: func(ctx context.Context, got tunnelOption, p selectedPackagePreview, source string) runtimePreparation {
			if kernelScope != "running" || got != selected {
				t.Fatal("unexpected live observation")
			}
			r := runtimePreparation{Kind: runtimePreparationKind(selected.backend), Status: preparationNeeded, Source: source}
			if r.Kind == "companion" {
				r.Asset, r.AssetSHA256 = "fixture-helper", "fixture-pin"
			} else if p.missing != "" {
				r.Status = preparationAfterPackages
			}
			if runtimeReady {
				r.Status = preparationReady
				if r.Kind == "ipsec_private_service" {
					r.BootEnablement = "verified"
				}
			}
			if armed && (scenario == "runtime_observation" || scenario == "companion_postflight") && runtimeReady {
				interrupt(ctx)
				// Simulate a readback that races with cancellation and still
				// returns ready. The command must report interruption.
			}
			return r
		},
		runtimeApply: func(ctx context.Context, got tunnelOption, p runtimePreparation) *runtimePreparationFailure {
			if kernelScope != "running" || !packagesReady || got != selected || p.Status != preparationNeeded || ctx.Err() != nil {
				t.Fatal("unexpected runtime effects")
			}
			runtimeEffects++
			runtimeReady = true
			if armed && scenario == "runtime_published" {
				interrupt(ctx)
			}
			return nil
		},
	}
	var out, stderr bytes.Buffer
	invoke := func(action string, extra ...string) int {
		out.Reset()
		stderr.Reset()
		return linkPrerequisiteCommandWithOps(action, append(slices.Clone(args), extra...), &out, &stderr, nil, ops)
	}
	preview := func() prerequisitePlan {
		t.Helper()
		if code := invoke("prerequisites"); code != 0 {
			t.Fatalf("preview failed: %d %s %s", code, out.String(), stderr.String())
		}
		var p prerequisitePlan
		if err := json.Unmarshal(out.Bytes(), &p); err != nil || p.Confirmation == "" {
			t.Fatalf("invalid preview: %v %s", err, out.String())
		}
		return p
	}
	initial := preview()
	armed = true
	code := invoke("prepare-prerequisites", "--confirm", initial.Confirmation)
	wantReason, wantCode, wantPackages, wantRuntime := "runtime_preparation_postflight_interrupted", stlerr.CodeVerify, 1, 1
	switch scenario {
	case "before_mutation":
		wantReason, wantCode, wantPackages, wantRuntime = "prerequisite_preparation_cancelled", stlerr.CodeInspect, 0, 0
	case "package_apply", "artifact_only":
		wantReason, wantCode, wantRuntime = "package_preparation_interrupted", stlerr.CodeApply, 0
	case "package_verify":
		wantReason, wantRuntime = "post_package_verification_interrupted", 0
	}
	var failure linkReadErrorResponse
	if err := json.Unmarshal(out.Bytes(), &failure); err != nil || code == 0 || failure.Error == nil ||
		failure.Error.ReasonCode != wantReason || failure.Error.Code != wantCode || failure.Error.NextStep == "" || signals != 1 || armed {
		t.Fatalf("interrupted command did not return exact structured outcome: %d %v %s %s", code, err, out.String(), stderr.String())
	}
	if wantPackages == 0 {
		if !strings.Contains(failure.Error.Detail, "No preparation action was started") {
			t.Fatal("pre-effect cancellation ambiguous")
		}
	} else if !strings.Contains(failure.Error.Detail, "effects may remain") {
		t.Fatal("retained effects not disclosed", failure.Error)
	}
	if packageEffects != wantPackages || runtimeEffects != wantRuntime {
		t.Fatalf("interruption advanced another phase: packages=%d runtime=%d", packageEffects, runtimeEffects)
	}

	// The old confirmation is no longer valid if package/runtime effects
	// changed observed state. Fresh preview can converge without repeating
	// completed work. No live preparation for the installed-kernel path.
	if wantPackages > 0 {
		if code := invoke("prepare-prerequisites", "--confirm", initial.Confirmation); code == 0 ||
			!strings.Contains(out.String(), "\"reason_code\":\"prerequisite_plan_changed\"") ||
			packageEffects != wantPackages || runtimeEffects != wantRuntime {
			t.Fatalf("stale plan retried after interruption: %d %s", code, out.String())
		}
	}
	fresh := preview()
	if code := invoke("prepare-prerequisites", "--confirm", fresh.Confirmation); code != 0 {
		t.Fatalf("fresh retry failed: %d %s %s", code, out.String(), stderr.String())
	}
	var result prerequisitePlan
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.PackageStatus != "verified" || result.ArtifactStatus != "verified" || packageEffects != 1 {
		t.Fatalf("retry not converged: %v %+v", err, result)
	}
	if kernelScope == "installed" {
		if runtimeEffects != 0 || result.RuntimeStatus != "not_checked_non_running" || result.RuntimePreparation != nil {
			t.Fatal("artifact-only retry touched live runtime")
		}
	} else if runtimeEffects != 1 || result.RuntimePreparation == nil || result.RuntimePreparation.Status != preparationReady {
		t.Fatal("runtime retry repeated effects or failed readiness")
	}
}

// Use a harmless synthetic embedded script in a separate test process.
// It has no package, service, network or filesystem mutation. Cancel while
// it runs; the confirmed installer wrapper must let the already-started
// child settle, preserve the deadline and return a canceled outcome.
func TestConfirmedPreparationInstallerSettlesOnCancellation(t *testing.T) {
	const child = "STL_TEST_CONFIRMED_INSTALLER_CANCELLATION"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfirmedPreparationInstallerSettlesOnCancellation$", "-test.count=1")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated child boundary failed: %v\n%s", err, out)
		}
		return
	}
	// The script is substituted only inside the isolated test executable.
	canonicalInstaller = []byte("#!/bin/bash\nprintf 'transaction-start\\n'\nsleep 0.1\nprintf 'transaction-settled\\n'\n")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	w := &cancelOnInstallerOutput{cancel: cancel}
	err := runConfirmedPreparationInstaller(ctx, w, io.Discard, "requirements")
	if !errors.Is(err, context.Canceled) || !strings.Contains(w.String(), "transaction-start") || !strings.Contains(w.String(), "transaction-settled") {
		t.Fatalf("confirmed child was not allowed to settle after cancellation: err=%v output=%q", err, w.String())
	}
	var before bytes.Buffer
	if err := runConfirmedPreparationInstaller(ctx, &before, io.Discard, "requirements"); !errors.Is(err, context.Canceled) || before.Len() != 0 {
		t.Fatalf("canceled context launched another transaction: %v %q", err, before.String())
	}
	// A phase deadline still bounds the child even when ordinary
	// cancellation is deferred. The synthetic script performs no effects.
	canonicalInstaller = []byte("#!/bin/bash\nwhile :; do :; done\n")
	deadlineCtx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	if err := runConfirmedPreparationInstaller(deadlineCtx, io.Discard, io.Discard, "requirements"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("original phase deadline was lost: %v", err)
	}
}

type cancelOnInstallerOutput struct {
	buffer bytes.Buffer
	cancel context.CancelFunc
}

func (w *cancelOnInstallerOutput) Write(p []byte) (int, error) {
	n, err := w.buffer.Write(p)
	w.cancel()
	return n, err
}

func (w *cancelOnInstallerOutput) String() string { return w.buffer.String() }
