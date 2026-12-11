package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

func TestMachineSelectedPreparation(t *testing.T) {
	for _, scope := range []string{"running", "installed"} {
		t.Run(scope, func(t *testing.T) {
			selected := tunnelOption{backend: domain.BackendGRE, mode: domain.EncapFOU}
			h := newCombinedPrepareHost(t, selected)
			release := "6.8.0-151-generic"
			args := []string{"--backend", "gre", "--encapsulation", "fou", "--kernel-release", release, "--json"}
			ops := prerequisiteCommandOps{
				preview: func(_ context.Context, sel tunnelOption, target string) (selectedPackagePreview, error) {
					if sel != selected || target != release {
						t.Fatalf("wrong selection: %+v %s", sel, target)
					}
					p := selectedPackagePreview{kernelRelease: release, kernelScope: scope, packages: "iproute2 iptables kmod"}
					if !h.installed {
						p.missing = "linux-modules-extra-" + release
						p.packages += " " + p.missing
						p.aptInstall = p.missing + "=6.8.0-151.151"
					}
					p.aptDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(p.aptInstall)))
					for _, name := range plainRequiredModules(sel) {
						status := "missing_modular_artifact"
						if h.installed {
							status = "installed_artifact"
						}
						if h.loaded[name] {
							status = "loaded"
						}
						p.modules = append(p.modules, selectedModuleObservation{name, status})
					}
					return p, nil
				},
				snapshot: func(_ context.Context, _ *runtimeOptions) linux.CapabilityReport {
					if scope != "running" {
						t.Fatal("non-running kernel probed live")
					}
					return h.report()
				},
				prepare: func(_ context.Context, sel tunnelOption, p selectedPackagePreview) error {
					if sel != selected || p.kernelRelease != release || p.kernelScope != scope {
						t.Fatal("wrong package scope")
					}
					if p.missing != "" {
						h.packages++
						h.installed = true
					}
					return nil
				},
				modules: h.kernelOps(),
			}
			var out, errs bytes.Buffer
			invoke := func(action string, extra ...string) int {
				out.Reset()
				errs.Reset()
				return linkPrerequisiteCommandWithOps(action, append(slices.Clone(args), extra...), &out, &errs, nil, ops)
			}
			read := func() prerequisitePlan {
				var p prerequisitePlan
				if err := json.Unmarshal(out.Bytes(), &p); err != nil {
					t.Fatalf("invalid output %s: %v", out.String(), err)
				}
				return p
			}
			if code := invoke("prerequisites"); code != 0 {
				t.Fatalf("preview %d: %s", code, out.String())
			}
			plan := read()
			if plan.Confirmation == "" || h.packages != 0 || h.lockCount != 0 || plan.ArtifactStatus != "missing" {
				t.Fatalf("bad preview %+v", plan)
			}
			if code := invoke("prepare-prerequisites", "--confirm", strings.Repeat("0", 64)); code == 0 || h.packages != 0 || h.lockCount != 0 {
				t.Fatal("stale consent caused effects")
			}
			if code := invoke("prepare-prerequisites", "--confirm", plan.Confirmation); code != 0 {
				t.Fatalf("prepare %d: %s %s", code, out.String(), errs.String())
			}
			result := read()
			if result.ArtifactStatus != "verified" || result.PackageStatus != "verified" || h.packages != 1 {
				t.Fatalf("unverified result %+v", result)
			}
			if scope == "running" {
				if result.RuntimeStatus != "observed_available" || !slices.Equal(h.loadCalls, []string{"ip_gre", "fou"}) || h.lockHeld {
					t.Fatalf("bad module application %+v", h)
				}
			} else if result.RuntimeStatus != "not_checked_non_running" || len(h.loadCalls) != 0 || h.lockCount != 0 {
				t.Fatal("non-running preparation touched live modules")
			}
			if code := invoke("prepare-prerequisites", "--confirm", result.Confirmation); code != 0 || h.packages != 1 {
				t.Fatalf("idempotent preparation failed: %d %s", code, out.String())
			}
		})
	}
}

func TestSelectedKernelInventoryExactTarget(t *testing.T) {
	selected := tunnelOption{backend: domain.BackendL2TPv3, mode: domain.EncapNative}
	release := "6.8.0-151-generic"
	if release == runningKernelRelease() {
		release = "6.8.0-152-generic"
	}
	pkg := "linux-modules-extra-" + release
	apt := pkg + "=6.8.0-151.151"
	body := fmt.Sprintf("distribution=ubuntu\nversion=24.04\nselected_backends=native\npackages=iproute2 iptables kmod %s\nmissing_packages=%s\napt_install=%s\napt_install_sha256=%x\nkernel_release=%s\nkernel_scope=installed\nkernel_modules=l2tp_ip:missing_modular_artifact l2tp_eth:missing_modular_artifact\n", pkg, pkg, apt, sha256.Sum256([]byte(apt)), release)
	for _, tc := range []struct {
		name, body string
		good       bool
	}{
		{"exact", body, true},
		{"wrong target", strings.Replace(body, "kernel_release="+release, "kernel_release=6.1.0-other", 1), false},
		{"running scope", strings.Replace(body, "kernel_scope=installed", "kernel_scope=running", 1), false},
		{"loaded next kernel", strings.Replace(body, "l2tp_ip:missing_modular_artifact", "l2tp_ip:loaded", 1), false},
		{"wrong selected module", strings.Replace(body, "l2tp_eth:missing_modular_artifact", "fou:missing_modular_artifact", 1), false},
		{"missing inventory", strings.Replace(body, "kernel_scope=installed\n", "", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := readSelectedPackagePreviewForKernel(context.Background(), selected, release,
				func(_ context.Context, out, _ io.Writer, args ...string) error {
					if !slices.Equal(args, selectedPackageArgsForKernel("requirements", selected, release)) {
						t.Fatalf("wrong arguments %v", args)
					}
					_, err := io.WriteString(out, tc.body)
					return err
				}, nil)
			if (err == nil) != tc.good {
				t.Fatalf("expected success=%v got %+v %v", tc.good, p, err)
			}
		})
	}
}

func TestEveryProviderModeHasSelectedPrerequisites(t *testing.T) {
	for _, m := range providerModes() {
		sel := tunnelOption{backend: m.Backend, mode: m.Encapsulation}
		if !validPrerequisiteSelection(sel) || selectedPackageBackends(sel) == "" || len(selectedKernelModules(sel)) == 0 || m.PrerequisitePlanCommand == "" {
			t.Fatalf("missing prerequisite plan for %+v", m)
		}
	}
	for _, managed := range []bool{false, true} {
		sel := tunnelOption{backend: domain.BackendSpoof, mode: domain.EncapNative, managedIngress: managed}
		want := "spoof"
		if managed {
			want = "spoof-ingress"
		}
		if selectedPackageBackends(sel) != want {
			t.Fatal("unselected ingress package")
		}
	}
}
