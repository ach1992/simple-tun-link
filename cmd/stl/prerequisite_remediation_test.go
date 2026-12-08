package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestSelectedTUNMachineMenuArtifactVerificationParity(t *testing.T) {
	for _, sel := range []tunnelOption{
		{backend: domain.BackendMASQUE, mode: domain.EncapTLS},
		{backend: domain.BackendSpoof, mode: domain.EncapNative},
		{backend: domain.BackendSpoof, mode: domain.EncapNative, managedIngress: true},
	} {
		for _, tc := range []struct {
			name, initial, after, missing string
			ready                         bool
		}{
			{"builtin", "builtin", "builtin", "", true},
			{"verified", "installed_artifact", "installed_artifact", "", true},
			{"missing inspector", "inspection_tool_missing", "installed_artifact", "kmod", true},
			{"provider and inspector", "missing_modular_artifact", "installed_artifact", "linux-modules-extra-test kmod", true},
			{"damaged after preparation", "inspection_tool_missing", "artifact_unindexed", "kmod", false},
			{"unindexed", "artifact_unindexed", "artifact_unindexed", "", false},
			{"unknown", "unknown", "unknown", "", false},
		} {
			t.Run(string(sel.backend)+"/"+fmt.Sprint(sel.managedIngress)+"/"+tc.name, func(t *testing.T) {
				initial := selectedPackagePreview{
					kernelRelease: "test", kernelScope: "running",
					modules:  []selectedModuleObservation{{"tun", tc.initial}},
					packages: "iproute2", missing: tc.missing,
				}
				if tc.missing != "" {
					initial.packages += " " + tc.missing
					initial.aptInstall = tc.missing + "=1"
					initial.aptDigest = "exact-plan"
				}
				after := initial
				after.missing = ""
				after.aptInstall = ""
				after.modules = []selectedModuleObservation{{"tun", tc.after}}
				prepared := false
				installs := 0
				preview := func(_ context.Context, got tunnelOption) (selectedPackagePreview, error) {
					if got != sel {
						t.Fatalf("wrong selected scope: %+v", got)
					}
					if prepared {
						return after, nil
					}
					return initial, nil
				}
				ops := menuPackagePreparationOps{
					preview: preview, canPrepare: func(io.Reader, io.Writer) bool { return true },
					install: func(_ context.Context, _, _ io.Writer, args ...string) error {
						if !slices.Equal(args, selectedPackagePrepareArgs(sel, initial)) {
							t.Fatalf("wrong PREPARE %v", args)
						}
						installs++
						prepared = true
						return nil
					},
				}
				answer := "YES\n"
				if tc.missing != "" {
					answer = "PREPARE\nYES\n"
				}
				input := strings.NewReader(answer)
				reader := bufio.NewReader(input)
				var out, errs bytes.Buffer
				result := menuPrepareSelectedPackagesWithOps(input, reader, &out, &errs, sel, nil, ops)
				next, err := readMenuAnswer(reader)
				if result.canContinue != tc.ready || next != "YES" || err != nil || (installs == 1) != (tc.missing != "") {
					t.Fatalf("guided verification or independent Link consent drift: %+v %q %v %s", result, next, err, out.String())
				}
				// Machine command's final artifact status uses the same
				// evidence classification; verify actual command exit codes.
				for _, scope := range []string{"running", "installed"} {
					initial.kernelScope = scope
					after.kernelScope = scope
					prepared = false
					machineOps := prerequisiteCommandOps{
						preview: func(ctx context.Context, s tunnelOption, _ string) (selectedPackagePreview, error) {
							return preview(ctx, s)
						},
						snapshot: func(*runtimeOptions) linux.CapabilityReport {
							t.Fatal("TUN artifact proof must not invoke native module preparation")
							return nil
						},
						prepare: func(_ context.Context, s tunnelOption, p selectedPackagePreview) error {
							if s != sel || p.kernelScope != scope {
								t.Fatal("wrong machine scope")
							}
							prepared = true
							return nil
						},
					}
					args := []string{"--backend", string(sel.backend), "--encapsulation", string(sel.mode), "--json"}
					if sel.managedIngress {
						args = append(args, "--manage-ingress")
					}
					plan := makePrerequisitePlan(sel, initial, nil)
					out.Reset()
					errs.Reset()
					if code := linkPrerequisiteCommandWithOps("prepare-prerequisites", append(slices.Clone(args), "--confirm", "stale"), &out, &errs, nil, machineOps); code == 0 || prepared {
						t.Fatal("stale machine consent reached PREPARE")
					}
					out.Reset()
					errs.Reset()
					code := linkPrerequisiteCommandWithOps("prepare-prerequisites", append(slices.Clone(args), "--confirm", plan.Confirmation), &out, &errs, nil, machineOps)
					if (code == 0) != tc.ready || !prepared {
						t.Fatalf("machine/menu mismatch scope=%s code=%d %s %s", scope, code, out.String(), errs.String())
					}
				}
			})
		}
	}
}

func TestSavedRepairPrerequisiteSelectionUsesCommittedModeAndIngress(t *testing.T) {
	for _, m := range providerModes() {
		record := state.LinkRecord{Desired: domain.Link{Backend: m.Backend, Encapsulation: m.Encapsulation}}
		for _, managed := range []bool{false, true} {
			if managed && m.Backend != domain.BackendSpoof {
				continue
			}
			record.Desired.Spoof.ManageIngress = managed
			sel, eligible := savedRepairPrerequisiteSelection(record, false)
			if !eligible || sel.backend != m.Backend || sel.mode != m.Encapsulation || sel.managedIngress != managed || selectedPackageBackends(sel) == "" {
				t.Fatalf("active saved mode lost prerequisite scope: %+v %v", sel, eligible)
			}
			if _, eligible := savedRepairPrerequisiteSelection(record, true); eligible {
				t.Fatal("MTU edit gained preparation")
			}
			record.Paused = true
			if _, eligible := savedRepairPrerequisiteSelection(record, false); eligible {
				t.Fatal("paused Link gained preparation")
			}
			record.Paused = false
		}
	}
}

func TestQuickReceiverScopedRecoveryRequiresFreshPositiveObservation(t *testing.T) {
	const receiver = "192.0.2.20"
	positive := greReceiverInventory("eth0", receiver)
	ambiguous := strings.TrimSuffix(positive, "]") + "," + strings.TrimPrefix(greReceiverInventory("eth1", receiver), "[")
	for _, tc := range []struct {
		name, inventory, answer         string
		initialErr, afterErr, errorPlan error
		want                            importReceiverStatus
		calls, installs                 int
		failed                          bool
	}{
		{"missing then assigned", positive, "PREPARE", exec.ErrNotFound, nil, nil, importReceiverAssigned, 2, 1, false},
		{"missing then wrong", greReceiverInventory("eth0", "192.0.2.21"), "PREPARE", exec.ErrNotFound, nil, nil, importReceiverNotAssigned, 2, 1, false},
		{"missing then ambiguous", ambiguous, "PREPARE", exec.ErrNotFound, nil, nil, importReceiverAmbiguous, 2, 1, false},
		{"missing then failed read", positive, "PREPARE", exec.ErrNotFound, errors.New("read failed"), nil, importReceiverUnverified, 2, 1, false},
		{"declined", positive, "", exec.ErrNotFound, nil, nil, importReceiverInspectionToolMissing, 1, 0, true},
		{"unavailable signed plan", positive, "PREPARE", exec.ErrNotFound, nil, errors.New("signed plan unavailable"), importReceiverInspectionToolMissing, 1, 0, true},
		{"wrong without missing", greReceiverInventory("eth0", "192.0.2.21"), "PREPARE", nil, nil, nil, importReceiverNotAssigned, 1, 0, false},
		{"ambiguous without missing", ambiguous, "PREPARE", nil, nil, nil, importReceiverAmbiguous, 1, 0, false},
		{"ordinary failed read", positive, "PREPARE", errors.New("denied"), nil, nil, importReceiverUnverified, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &greReceiverProbe{inventory: tc.inventory, err: tc.initialErr}
			preview := ImportPreviewResponse{LocalUnderlay: receiver, Backend: domain.BackendIPsec, Encapsulation: domain.EncapESP}
			inspection := tunnelOption{backend: receiverInspectionBackend}
			var out, errs bytes.Buffer
			installs := 0
			ready := false
			ops := menuPackagePreparationOps{
				preview: func(_ context.Context, sel tunnelOption) (selectedPackagePreview, error) {
					if sel != inspection {
						t.Fatal("receiver recovery selected backend packages")
					}
					if tc.errorPlan != nil {
						return selectedPackagePreview{}, tc.errorPlan
					}
					if ready {
						return selectedPackagePreview{packages: "iproute2"}, nil
					}
					return selectedPackagePreview{packages: "iproute2", missing: "iproute2", aptInstall: "iproute2=1"}, nil
				},
				canPrepare: func(io.Reader, io.Writer) bool { return true },
				install: func(_ context.Context, _, _ io.Writer, args ...string) error {
					if !slices.Equal(args, []string{"prepare", "--backends", "receiver-inspection", "--expected-missing", "iproute2", "--expected-apt-plan", "iproute2=1"}) {
						t.Fatalf("broadened recovery: %v", args)
					}
					installs++
					ready = true
					probe.err = tc.afterErr
					return nil
				},
			}
			input := strings.NewReader(tc.answer + "\nYES\n")
			reader := bufio.NewReader(input)
			status, failed := reviewQuickImportReceiver(&out, probe, preview, func() bool {
				return menuPrepareSelectedPackagesWithOps(input, reader, &out, &errs, inspection, nil, ops).canContinue
			})
			if status != tc.want || failed != tc.failed || probe.calls != tc.calls || installs != tc.installs {
				t.Fatalf("wrong receiver recovery status=%v failed=%v reads=%d installs=%d output=%s", status, failed, probe.calls, installs, out.String())
			}
			if strings.Contains(out.String(), "Import this tunnel?") {
				t.Fatal("recovery invoked actual import")
			}
			if status == importReceiverAssigned {
				next, e := readMenuAnswer(reader)
				if e != nil || next != "YES" {
					t.Fatal("recovery consumed independent Import consent")
				}
			}
		})
	}
}
