package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// The machine view describes the very same canonical APT inventory that the
// interactive selected PREPARE consumes. Runtime admission, companion and
// service ownership remain separate; a package plan cannot prove a Link.
type prerequisitePlan struct {
	SchemaVersion       int                         `json:"schema_version"`
	Backend             domain.Backend              `json:"backend"`
	Encapsulation       domain.Encapsulation        `json:"encapsulation"`
	ManageIngress       bool                        `json:"manage_ingress"`
	KernelRelease       string                      `json:"kernel_release"`
	KernelScope         string                      `json:"kernel_scope"`
	Modules             []selectedModuleObservation `json:"modules"`
	Packages            []string                    `json:"packages"`
	MissingPackages     []string                    `json:"missing_packages"`
	APTInstall          []string                    `json:"apt_install"`
	APTPlanSHA256       string                      `json:"apt_plan_sha256"`
	PackageStatus       string                      `json:"package_status"`
	ArtifactStatus      string                      `json:"kernel_artifact_status"`
	PossibleModuleLoads []string                    `json:"possible_module_loads"`
	RuntimeStatus       string                      `json:"runtime_status"`
	RuntimeReason       string                      `json:"runtime_reason,omitempty"`
	NextStep            string                      `json:"next_step"`
	Confirmation        string                      `json:"confirmation_sha256,omitempty"`
}

func fieldsOrEmpty(s string) []string {
	fields := strings.Fields(s)
	if fields == nil {
		return []string{}
	}
	return fields
}

func makePrerequisitePlan(sel tunnelOption, inventory selectedPackagePreview, report linux.CapabilityReport) prerequisitePlan {
	p := prerequisitePlan{SchemaVersion: 1, Backend: sel.backend, Encapsulation: sel.mode, ManageIngress: sel.managedIngress,
		KernelRelease: inventory.kernelRelease, KernelScope: inventory.kernelScope, Modules: inventory.modules,
		Packages: fieldsOrEmpty(inventory.packages), MissingPackages: fieldsOrEmpty(inventory.missing), APTInstall: fieldsOrEmpty(inventory.aptInstall),
		APTPlanSHA256: inventory.aptDigest, PackageStatus: "verified", ArtifactStatus: "verified", PossibleModuleLoads: []string{},
		RuntimeStatus: "not_checked", NextStep: "Run the selected backend's independent runtime/Link admission before operation."}
	if len(p.MissingPackages) != 0 {
		p.PackageStatus = "needs_prepare"
	}
	if p.Modules == nil {
		p.Modules = []selectedModuleObservation{}
	}
	if len(p.Modules) == 0 {
		p.ArtifactStatus = "unverified"
	}
	for _, m := range p.Modules {
		switch m.Status {
		case "loaded", "builtin", "installed_artifact":
		case "missing_modular_artifact":
			p.ArtifactStatus = "missing"
		default:
			if p.ArtifactStatus != "missing" {
				p.ArtifactStatus = "unverified"
			}
		}
	}
	if p.KernelScope != "running" {
		p.RuntimeStatus = "not_checked_non_running"
		p.NextStep = "Artifact preparation does not load modules, change boot order or reboot. Check runtime readiness when this kernel actually runs."
	} else if len(plainRequiredModules(sel)) != 0 {
		cap := plainBackendCapability(sel.backend, sel.mode)
		p.RuntimeStatus = "unverified"
		if status, ok := report[cap]; ok {
			if status.Available {
				p.RuntimeStatus = "observed_available"
			} else {
				p.RuntimeReason = status.ReasonCode
			}
		}
		// As in guided PREPARE, the selected modules may be loaded only
		// after independent post-package observation, under the installed lock.
		if p.RuntimeStatus != "observed_available" {
			p.PossibleModuleLoads = plainRequiredModules(sel)
		}
	} else {
		p.RuntimeStatus = "requires_backend_admission"
		if sel.backend == domain.BackendWireGuard {
			if status, ok := report[linux.CapabilityWireGuard]; ok {
				if status.Available {
					p.RuntimeStatus = "observed_available"
				} else {
					p.RuntimeReason = status.ReasonCode
				}
			}
		}
		switch sel.backend {
		case domain.BackendIPsec:
			p.NextStep = "stl doctor ipsec --json; private service provisioning/foreign service STOP retain their separate ownership and consent checks."
		case domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
			p.NextStep = "Verify the selected pinned companion and managed runtime; use the existing companion installation/provenance path."
		case domain.BackendMASQUE, domain.BackendSpoof:
			p.NextStep = "Verify systemd and TUN runtime; selected Link admission remains independent."
		}
	}
	// The digest binds selection, kernel release/scope, observed artifacts,
	// exact signed package/dependency plan and possible runtime effects.
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.Confirmation = hex.EncodeToString(sum[:])
	return p
}

func validPrerequisiteSelection(sel tunnelOption) bool {
	if sel.managedIngress && sel.backend != domain.BackendSpoof {
		return false
	}
	for _, m := range providerModes() {
		if m.Backend == sel.backend && m.Encapsulation == sel.mode {
			return true
		}
	}
	return false
}

type prerequisiteCommandOps struct {
	preview  func(context.Context, tunnelOption, string) (selectedPackagePreview, error)
	snapshot func(*runtimeOptions) linux.CapabilityReport
	prepare  func(context.Context, tunnelOption, selectedPackagePreview) error
	modules  menuKernelPreparationOps
}

func productionPrerequisiteOps(options *runtimeOptions) prerequisiteCommandOps {
	return prerequisiteCommandOps{
		preview: func(ctx context.Context, sel tunnelOption, release string) (selectedPackagePreview, error) {
			return readSelectedPackagePreviewForKernel(ctx, sel, release, runEmbeddedInstaller, nil)
		},
		snapshot: menuCapabilitySnapshot,
		prepare: func(ctx context.Context, sel tunnelOption, p selectedPackagePreview) error {
			// Machine confirmation is explicit and noninteractive; ownership
			// is the same canonical installed identity as the menu, not TTY.
			if os.Geteuid() != 0 || linux.VerifyTrustedSTLExecutable("/usr/local/bin/stl") != nil {
				return fmt.Errorf("canonical installed root executable required")
			}
			current, e := os.Stat("/proc/self/exe")
			if e != nil {
				return e
			}
			target, e := os.Stat("/usr/local/bin/stl")
			if e != nil || !os.SameFile(current, target) {
				return fmt.Errorf("running executable is not the canonical installed identity")
			}
			if p.missing == "" {
				return nil
			}
			// Raw subprocess output may contain private repository data.
			// Retain the canonical typed reason, not arbitrary stderr.
			diag := &packagePreviewDiagnostics{}
			err := runEmbeddedInstaller(ctx, io.Discard, diag, selectedPackagePrepareArgs(sel, p)...)
			if err != nil {
				for _, line := range strings.Split(string(diag.tail), "\n") {
					_, reason := canonicalAPTOperatorFailure(line)
					if reason != "" {
						return &packagePreviewIssue{reason: reason, next: "Inspect selected signed APT policy and dpkg --audit before obtaining a new preview; partial effects may remain."}
					}
					if strings.HasPrefix(line, "stl installer [FAILED]: installed STL identity changed") {
						return &packagePreviewIssue{reason: "installed_identity_changed", next: "Run the currently installed STL binary and obtain a new preview."}
					}
				}
			}
			return err
		},
		modules: productionMenuKernelOps(options),
	}
}

func linkPrerequisiteCommand(action string, args []string, out, errOut io.Writer, options *runtimeOptions) int {
	return linkPrerequisiteCommandWithOps(action, args, out, errOut, options, productionPrerequisiteOps(options))
}

func linkPrerequisiteCommandWithOps(action string, args []string, out, errOut io.Writer, options *runtimeOptions, ops prerequisiteCommandOps) int {
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	backend := f.String("backend", "", "")
	mode := f.String("encapsulation", "", "")
	release := f.String("kernel-release", "", "")
	ingress := f.Bool("manage-ingress", false, "")
	confirm := f.String("confirm", "", "")
	jsonOutput := f.Bool("json", false, "")
	apply := action == "prepare-prerequisites"
	operation := "link_prerequisites"
	if apply {
		operation = "link_prepare_prerequisites"
	}
	fail := func(code stlerr.Code, reason, detail, next string) int {
		e := stlerr.New(code, operation, "", "", detail)
		e.ReasonCode = reason
		e.NextStep = next
		return readCommandPublicError(out, errOut, slices.Contains(args, "--json"), e)
	}
	if f.Parse(args) != nil || f.NArg() != 0 || !*jsonOutput || (apply != (*confirm != "")) ||
		(*release != "" && !kernelReleaseIdentity.MatchString(*release)) {
		return fail(stlerr.CodeInvalid, "invalid_prerequisite_selection", "Select an exact supported backend, encapsulation and optional installed kernel; prepare requires the preview confirmation.", "stl help")
	}
	sel := tunnelOption{backend: domain.Backend(*backend), mode: domain.Encapsulation(*mode), managedIngress: *ingress}
	if !validPrerequisiteSelection(sel) {
		return fail(stlerr.CodeInvalid, "invalid_prerequisite_selection", "Unsupported selected mode or ingress option.", "stl link capabilities --json")
	}
	preview := func() (selectedPackagePreview, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		return ops.preview(ctx, sel, *release)
	}
	inventory, err := preview()
	if err != nil {
		reason, next := packageInventoryGuidance(err)
		return fail(stlerr.CodeInspect, reason, "Selected prerequisite inventory could not be verified.", next)
	}
	if inventory.kernelRelease == "" || len(inventory.modules) == 0 {
		return fail(stlerr.CodeInspect, "kernel_inventory_unverified", "Exact selected kernel inventory is missing.", "Inspect the canonical installer and selected kernel.")
	}
	observe := func(inv selectedPackagePreview) prerequisitePlan {
		var report linux.CapabilityReport
		if inv.kernelScope == "running" && (len(plainRequiredModules(sel)) != 0 || sel.backend == domain.BackendWireGuard) {
			report = ops.snapshot(options)
		}
		return makePrerequisitePlan(sel, inv, report)
	}
	plan := observe(inventory)
	if !apply {
		if json.NewEncoder(out).Encode(plan) != nil {
			return 1
		}
		return 0
	}
	if *confirm != plan.Confirmation {
		return fail(stlerr.CodeConflict, "prerequisite_plan_changed", "Selected prerequisite plan differs from the supplied confirmation; nothing prepared.", "Obtain a fresh selected prerequisites preview.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := ops.prepare(ctx, sel, inventory); err != nil {
		reason, next := packageInventoryGuidance(err)
		if reason == "requirements_inventory_unverified" {
			reason = "package_preparation_incomplete"
			next = "Inspect dpkg --audit and current package inventory before a new preview; do not retry blindly."
		}
		return fail(stlerr.CodeApply, reason, "Canonical package preparation did not complete or was not admitted; package effects may persist.", next)
	}
	after, err := preview()
	if err != nil || after.missing != "" || after.kernelRelease != inventory.kernelRelease || after.kernelScope != inventory.kernelScope {
		return fail(stlerr.CodeVerify, "post_package_inventory_unverified", "Selected package/kernel inventory was not verified after preparation.", "Inspect the exact selected kernel and package state; prepare again only from a fresh preview.")
	}
	result := observe(after)
	if result.KernelScope == "running" && len(plainRequiredModules(sel)) != 0 && result.RuntimeStatus != "observed_available" {
		// The confirmed plan names all possible modules for this selection.
		// If preflight changes from a verified-ready state, get fresh consent.
		if len(plan.PossibleModuleLoads) == 0 {
			return fail(stlerr.CodeConflict, "kernel_plan_changed", "Runtime observation changed; no module load attempted.", "Obtain a fresh selected prerequisites preview.")
		}
		latest := ops.modules.snapshot(options)
		check, done := context.WithTimeout(context.Background(), 8*time.Second)
		modules, reason := plainModuleCandidates(sel, latest, func(m string) linux.KernelModuleState { return ops.modules.observe(check, m) })
		done()
		if reason != "" || len(modules) == 0 {
			return fail(stlerr.CodeVerify, "kernel_runtime_unverified", "Selected package preparation completed, but the runtime failure is not proven repairable by module loading.", "Inspect the selected kernel/module capability; no Link was created.")
		}
		for _, m := range modules {
			if !slices.Contains(plan.PossibleModuleLoads, m) {
				return fail(stlerr.CodeConflict, "kernel_plan_changed", "Unconfirmed module plan; no module loaded.", "Obtain a fresh selected prerequisites preview.")
			}
		}
		report, failure := applySelectedModulePlan(options, sel, modules, ops.modules)
		if failure != nil {
			return fail(stlerr.CodeVerify, failure.reason, failure.message, "Inspect selected kernel modules and runtime before retrying; no Link was created.")
		}
		after, err = preview()
		if err != nil {
			return fail(stlerr.CodeVerify, "post_module_inventory_unverified", "Module load completed but inventory is unverified.", "Inspect the selected kernel and refresh prerequisites.")
		}
		result = makePrerequisitePlan(sel, after, report)
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 1
	}
	// For a non-running kernel, no runtime readiness claim is possible.
	// Explicit artifact preparation succeeds only if all selected artifacts
	// are verified, not merely because APT exited zero.
	if result.PackageStatus != "verified" || result.ArtifactStatus != "verified" {
		return 4
	}
	return 0
}
