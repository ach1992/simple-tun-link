package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestMachineSelectedRuntimePreparation(t *testing.T) {
	for _, sel := range []tunnelOption{
		{backend: domain.BackendIPsec, mode: domain.EncapESP},
		{backend: domain.BackendIPsec, mode: domain.EncapNATT},
		{backend: domain.BackendWireGuardWSS, mode: domain.EncapUDP},
		{backend: domain.BackendWireGuardQUIC, mode: domain.EncapUDP},
	} {
		t.Run(string(sel.backend)+"/"+string(sel.mode), func(t *testing.T) {
			kind := runtimePreparationKind(sel.backend)
			packagesReady, runtimeReady, blocked, changedAfterPackages := false, false, false, false
			unknownArtifact, nonRunning, failApply, failPostflight := false, false, false, false
			packageEffects, runtimeEffects, observations := 0, 0, 0
			ops := prerequisiteCommandOps{
				preview: func(_ context.Context, got tunnelOption, _ string) (selectedPackagePreview, error) {
					if got != sel {
						t.Fatal("wrong selected mode", got)
					}
					p := selectedPackagePreview{kernelRelease: "test-kernel", kernelScope: "running", packages: "iproute2 charon-systemd"}
					if nonRunning {
						p.kernelScope = "installed"
					}
					for _, name := range selectedKernelModules(sel) {
						status := "builtin"
						if unknownArtifact {
							status = "unknown"
						}
						p.modules = append(p.modules, selectedModuleObservation{name, status})
					}
					if !packagesReady {
						p.missing, p.aptInstall, p.aptDigest = "charon-systemd", "charon-systemd=1", "fixture-plan"
					}
					return p, nil
				},
				prepare: func(_ context.Context, got tunnelOption, p selectedPackagePreview) error {
					if got != sel {
						t.Fatal("wrong selected packages")
					}
					if p.missing != "" {
						packageEffects++
						packagesReady = true
					}
					if changedAfterPackages {
						blocked = true
					}
					return nil
				},
				runtimeObserve: func(_ context.Context, got tunnelOption, p selectedPackagePreview, source string) runtimePreparation {
					observations++
					if got != sel || nonRunning {
						t.Fatal("wrong live observation")
					}
					r := runtimePreparation{Kind: kind, Source: source, Status: preparationNeeded}
					if kind == "companion" {
						r.Asset, r.AssetSHA256 = string(sel.backend), "fixture-pin"
					}
					switch {
					case blocked:
						r.Status, r.Reason = preparationBlocked, "foreign_or_partial_identity"
					case runtimeReady:
						r.Status = preparationReady
						if kind == "ipsec_private_service" {
							r.BootEnablement = "verified"
						}
					case kind == "ipsec_private_service" && p.missing != "":
						r.Status = preparationAfterPackages
					}
					return r
				},
				runtimeApply: func(_ context.Context, got tunnelOption, p runtimePreparation) *runtimePreparationFailure {
					if got != sel || !packagesReady || p.Status != preparationNeeded || p.Kind != kind {
						t.Fatal("runtime applied without exact selection/prerequisites", p)
					}
					runtimeEffects++
					if failApply {
						blocked = true
						return &runtimePreparationFailure{stlerr.CodeApply, "runtime_partial_effect", "partial", "inspect retained state"}
					}
					runtimeReady = !failPostflight
					return nil
				},
			}
			args := []string{"--backend", string(sel.backend), "--encapsulation", string(sel.mode), "--runtime", "--json"}
			var out, errs bytes.Buffer
			invoke := func(action string, extra ...string) int {
				out.Reset()
				errs.Reset()
				return linkPrerequisiteCommandWithOps(action, append(slices.Clone(args), extra...), &out, &errs, nil, ops)
			}
			preview := func(extra ...string) prerequisitePlan {
				t.Helper()
				if code := invoke("prerequisites", extra...); code != 0 {
					t.Fatalf("preview %d: %s %s", code, out.String(), errs.String())
				}
				var p prerequisitePlan
				if err := json.Unmarshal(out.Bytes(), &p); err != nil || p.RuntimePreparation == nil || p.Confirmation == "" {
					t.Fatalf("bad preview: %v %s", err, out.String())
				}
				return p
			}
			apply := func(p prerequisitePlan, extra ...string) int {
				t.Helper()
				return invoke("prepare-prerequisites", append([]string{"--confirm", p.Confirmation}, extra...)...)
			}
			failReason := func(code int, reason string) {
				t.Helper()
				if code == 0 || !strings.Contains(out.String(), "\"reason_code\":\""+reason+"\"") {
					t.Fatalf("expected %s: %d %s %s", reason, code, out.String(), errs.String())
				}
			}
			initial := preview()
			if packageEffects != 0 || runtimeEffects != 0 {
				t.Fatal("preview mutated")
			}
			failReason(invoke("prepare-prerequisites", "--confirm", strings.Repeat("0", 64)), "prerequisite_plan_changed")
			if kind == "companion" {
				if initial.RuntimePreparation.Source != "online" {
					t.Fatal("source not recorded")
				}
				failReason(apply(initial, "--companion-source", "local"), "prerequisite_plan_changed")
			}
			blocked = true
			failReason(apply(initial), "prerequisite_plan_changed")
			failReason(apply(preview()), "foreign_or_partial_identity")
			if packageEffects != 0 || runtimeEffects != 0 {
				t.Fatal("blocked plan mutated")
			}
			blocked = false
			changedAfterPackages = true
			failReason(apply(initial), "foreign_or_partial_identity")
			if packageEffects != 1 || runtimeEffects != 0 {
				t.Fatal("post-APT conflict not isolated")
			}
			changedAfterPackages, blocked = false, false
			unknownArtifact = true
			failReason(apply(preview()), "runtime_prerequisite_inventory_unverified")
			if runtimeEffects != 0 {
				t.Fatal("unverified artifact caused runtime effects")
			}
			unknownArtifact = false
			nonRunning = true
			count := observations
			failReason(invoke("prerequisites"), "runtime_requires_running_kernel")
			if observations != count {
				t.Fatal("non-running kernel caused live observation")
			}
			nonRunning = false
			failApply = true
			failReason(apply(preview()), "runtime_partial_effect")
			failReason(apply(preview()), "foreign_or_partial_identity")
			if runtimeEffects != 1 {
				t.Fatal("partial effects blindly retried")
			}
			failApply, blocked = false, false
			failPostflight = true
			failReason(apply(preview()), "runtime_preparation_postflight_unverified")
			failPostflight = false
			var selection []string
			if kind == "companion" {
				selection = []string{"--companion-source", "local"}
			}
			if code := apply(preview(selection...), selection...); code != 0 {
				t.Fatalf("prepare %d: %s %s", code, out.String(), errs.String())
			}
			var result prerequisitePlan
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.RuntimePreparation.Status != preparationReady || result.RuntimeStatus != "requires_backend_admission" {
				t.Fatalf("wrong postflight/Link boundary: %+v %v", result, err)
			}
			if code := apply(preview(selection...), selection...); code != 0 || packageEffects != 1 || runtimeEffects != 3 {
				t.Fatalf("ready resource not reused: packages=%d runtime=%d code=%d %s", packageEffects, runtimeEffects, code, out.String())
			}
		})
	}
}

func TestRuntimePreparationCapabilityCoverage(t *testing.T) {
	n := 0
	for _, m := range providerModes() {
		expected := runtimePreparationKind(m.Backend) != ""
		if (m.RuntimePreparationPlanCommand != "") != expected || m.RuntimePreparation != nil {
			t.Fatalf("incorrect static capability %+v", m)
		}
		if expected {
			n++
			if !strings.Contains(m.RuntimePreparationPlanCommand, "--runtime --json") {
				t.Fatal("missing full plan option", m)
			}
		}
	}
	if n != 4 {
		t.Fatal("missing selected shared runtime mode", n)
	}
}

func TestSharedCompanionPreparationReobservesAndNeverFallsBack(t *testing.T) {
	t.Run("changed identity after acquisition", func(t *testing.T) {
		spec, data, _, ops, installs := testMenuCompanion(t)
		ops.download = func(_ context.Context, spec menuCompanionSpec, dest string) error {
			if err := menuCopyPinnedAsset(bytes.NewReader(data), dest, spec.digest); err != nil {
				return err
			}
			return os.WriteFile(spec.record, []byte("foreign identity"), 0600)
		}
		result := prepareSelectedCompanion(context.Background(), spec, ops, "online", context.Background(), io.Discard, io.Discard, nil)
		if result.stage != "identity_changed" || *installs != 0 {
			t.Fatalf("unexpected effects: %+v %d", result, *installs)
		}
		if entries, err := os.ReadDir(ops.stageParent); err != nil || len(entries) != 0 {
			t.Fatalf("staging retained %v %v", entries, err)
		}
	})
	t.Run("no automatic fallback", func(t *testing.T) {
		spec, _, _, ops, installs := testMenuCompanion(t)
		copies := 0
		ops.download = func(context.Context, menuCompanionSpec, string) error { return menuCompanionNetworkError }
		ops.copyLocal = func(context.Context, menuCompanionSpec, string, string) error { copies++; return nil }
		result := prepareSelectedCompanion(context.Background(), spec, ops, "online", context.Background(), io.Discard, io.Discard, nil)
		if result.stage != "acquisition" || !errors.Is(result.err, menuCompanionNetworkError) || copies != 0 || *installs != 0 {
			t.Fatalf("unexpected fallback: %+v %d %d", result, copies, *installs)
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		spec, _, _, ops, installs := testMenuCompanion(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result := prepareSelectedCompanion(ctx, spec, ops, "local", context.Background(), io.Discard, io.Discard, nil)
		if result.stage != "acquisition" || !errors.Is(result.err, menuCompanionCancelled) || *installs != 0 {
			t.Fatalf("cancelled acquisition installed: %+v", result)
		}
	})
}

func TestIPsecPreparationFailurePreservesStage(t *testing.T) {
	for _, tc := range []struct {
		stage  ipsecbackend.NativeProvisionStage
		reason string
		code   stlerr.Code
	}{
		{ipsecbackend.NativeProvisionGate, "ipsec_provisioning_gate_unavailable", stlerr.CodeConflict},
		{ipsecbackend.NativeProvisionConfig, "ipsec_config_publication_incomplete", stlerr.CodeApply},
		{ipsecbackend.NativeProvisionUnit, "ipsec_unit_publication_incomplete", stlerr.CodeApply},
		{ipsecbackend.NativeProvisionReload, "ipsec_systemd_reload_incomplete", stlerr.CodeApply},
		{ipsecbackend.NativeProvisionPreStart, "ipsec_pre_start_admission_denied", stlerr.CodeVerify},
		{ipsecbackend.NativeProvisionStart, "ipsec_service_start_incomplete", stlerr.CodeApply},
		{ipsecbackend.NativeProvisionAdmission, "ipsec_first_start_unverified", stlerr.CodeVerify},
		{ipsecbackend.NativeProvisionBoot, "ipsec_boot_enablement_incomplete", stlerr.CodeApply},
		{ipsecbackend.NativeProvisionFinal, "ipsec_final_admission_unverified", stlerr.CodeVerify},
	} {
		f := ipsecProvisionStageFailure(tc.stage, errors.New("SENSITIVE_TEST_SENTINEL"), true)
		if tc.stage == ipsecbackend.NativeProvisionGate {
			tc.reason = "ipsec_provisioning_interrupted_before_publication"
		}
		if f.reason != tc.reason || f.code != tc.code || strings.Contains(f.detail+f.next, "SENSITIVE_TEST_SENTINEL") {
			t.Fatalf("stage %s misclassified: %+v", tc.stage, f)
		}
	}
	f := ipsecProvisionStageFailure(ipsecbackend.NativeProvisionPreflight, errors.New("vendor strongSwan service active or ambiguous"), false)
	if f.code != stlerr.CodeConflict || f.reason != "ipsec_provisioning_vendor_activity_unverified" {
		t.Fatalf("canonical readiness reason lost: %+v", f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ipsecbackend.ProvisionNativeExclusive(ctx)
	if f := ipsecPreparationFailure(ctx, err); f.reason != "ipsec_provisioning_interrupted_before_publication" {
		t.Fatalf("production gate did not project typed cancellation: %+v", f)
	}
}

func TestCompanionCancellationDuringAcquisition(t *testing.T) {
	for _, source := range []string{"online", "local"} {
		t.Run(source, func(t *testing.T) {
			spec, _, _, ops, installs := testMenuCompanion(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			abort := func() error { calls++; cancel(); return menuCompanionReadError }
			ops.download = func(context.Context, menuCompanionSpec, string) error { return abort() }
			ops.copyLocal = func(context.Context, menuCompanionSpec, string, string) error { return abort() }
			result := prepareSelectedCompanion(ctx, spec, ops, source, ctx, io.Discard, io.Discard, nil)
			if result.stage != "acquisition" || !errors.Is(result.err, menuCompanionCancelled) || calls != 1 || *installs != 0 {
				t.Fatalf("cancellation lost or installer ran: %+v calls=%d installs=%d", result, calls, *installs)
			}
			if entries, err := os.ReadDir(ops.stageParent); err != nil || len(entries) != 0 {
				t.Fatalf("acquisition staging retained: %v %v", entries, err)
			}
		})
	}
}
