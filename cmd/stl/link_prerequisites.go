package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	RuntimePreparation  *runtimePreparation         `json:"runtime_preparation,omitempty"`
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
	p.ArtifactStatus = selectedArtifactStatus(p.Modules)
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
			p.NextStep = "Use the advertised --runtime prerequisite plan for STL-private IPsec service preparation; foreign service STOP remains separate."
		case domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
			p.NextStep = "Use the advertised --runtime prerequisite plan for the selected pinned companion; managed Link admission remains independent."
		case domain.BackendMASQUE, domain.BackendSpoof:
			p.NextStep = "Verify systemd and TUN runtime; selected Link admission remains independent."
		}
	}
	// The digest binds selection, kernel release/scope, observed artifacts,
	// exact signed package/dependency plan and possible runtime effects.
	bindPrerequisitePlan(&p)
	return p
}

func bindPrerequisitePlan(p *prerequisitePlan) {
	p.Confirmation = ""
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.Confirmation = hex.EncodeToString(sum[:])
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
	preview        func(context.Context, tunnelOption, string) (selectedPackagePreview, error)
	snapshot       func(context.Context, *runtimeOptions) linux.CapabilityReport
	prepare        func(context.Context, tunnelOption, selectedPackagePreview) error
	modules        menuKernelPreparationOps
	runtimeObserve func(context.Context, tunnelOption, selectedPackagePreview, string) runtimePreparation
	runtimeApply   func(context.Context, tunnelOption, runtimePreparation) *runtimePreparationFailure
}

func verifyInstalledPreparationIdentity() error {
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
	return nil
}

func productionPrerequisiteOps(options *runtimeOptions) prerequisiteCommandOps {
	return prerequisiteCommandOps{
		preview: func(ctx context.Context, sel tunnelOption, release string) (selectedPackagePreview, error) {
			return readSelectedPackagePreviewForKernel(ctx, sel, release, runEmbeddedInstaller, nil)
		},
		snapshot: menuCapabilitySnapshotContext,
		prepare: func(ctx context.Context, sel tunnelOption, p selectedPackagePreview) error {
			// Machine confirmation is explicit and noninteractive; ownership
			// is the same canonical installed identity as the menu, not TTY.
			if err := verifyInstalledPreparationIdentity(); err != nil {
				return &packagePreviewIssue{reason: "installed_identity_unverified", next: "Run the currently installed root STL executable and obtain a fresh preview."}
			}
			if p.missing == "" {
				return nil
			}
			// Raw subprocess output may contain private repository data.
			// Retain the canonical typed reason, not arbitrary stderr.
			diag := &packagePreviewDiagnostics{}
			err := runConfirmedPreparationInstaller(ctx, io.Discard, diag, selectedPackagePrepareArgs(sel, p)...)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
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
		modules:        productionMenuKernelOps(options),
		runtimeObserve: observeRuntimePreparation,
		runtimeApply:   applyRuntimePreparation,
	}
}

func linkPrerequisiteCommand(action string, args []string, out, errOut io.Writer, options *runtimeOptions) int {
	return linkPrerequisiteCommandWithOps(action, args, out, errOut, options, productionPrerequisiteOps(options))
}

func linkPrerequisiteCommandWithOps(action string, args []string, out, errOut io.Writer, options *runtimeOptions, ops prerequisiteCommandOps) int {
	// Keep the same signal registration through the final JSON response.
	// Individual phases retain their own deadlines; cancellation never
	// authorizes another mutation or a destructive rollback.
	operationCtx, stop := signalOperationContext(0)
	defer stop()
	return linkPrerequisiteCommandWithContext(operationCtx, action, args, out, errOut, options, ops)
}

func linkPrerequisiteCommandWithContext(operationCtx context.Context, action string, args []string, out, errOut io.Writer, options *runtimeOptions, ops prerequisiteCommandOps) int {
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	backend := f.String("backend", "", "")
	mode := f.String("encapsulation", "", "")
	release := f.String("kernel-release", "", "")
	ingress := f.Bool("manage-ingress", false, "")
	fullRuntime := f.Bool("runtime", false, "")
	companionSource := f.String("companion-source", "", "")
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
	// Track the furthest phase actually entered, not merely planned effects.
	// An interruption never implies that an effectful phase was rolled back.
	type preparationPhase int
	const (
		inspection preparationPhase = iota
		packageApply
		packageVerify
		moduleApply
		moduleVerify
		runtimeVerify
	)
	phase := inspection
	interrupted := func() int {
		var code stlerr.Code
		var reason, effects, next string
		switch phase {
		case packageApply:
			code, reason = stlerr.CodeApply, "package_preparation_interrupted"
			effects = "Package or transaction-owned service effects may remain."
			next = "Inspect active APT processes and dpkg --audit, reconcile any partial transaction, then obtain a fresh selected preview."
		case packageVerify:
			code, reason = stlerr.CodeVerify, "post_package_verification_interrupted"
			effects = "Earlier package or transaction-owned service effects may remain; selected prerequisites were not fully verified."
			next = "Inspect current package/kernel inventory and dpkg --audit before a fresh preview."
		case moduleApply, moduleVerify:
			code, reason = stlerr.CodeApply, "kernel_preparation_interrupted"
			if phase == moduleVerify {
				code, reason = stlerr.CodeVerify, "post_module_verification_interrupted"
			}
			effects = "Earlier package and selected kernel module effects may remain."
			next = "Inspect current selected package and module inventory, then obtain a fresh preview."
		case runtimeVerify:
			code, reason = stlerr.CodeVerify, "runtime_preparation_postflight_interrupted"
			effects = "Package and shared service/companion effects may remain; final readiness was not verified."
			next = "Inspect the current selected runtime and package inventory, then obtain a fresh preview. Do not reinstall or restart blindly."
		default:
			code, reason = stlerr.CodeInspect, "prerequisite_preparation_cancelled"
			effects = "No preparation action was started."
			next = "Obtain a fresh selected prerequisites preview when ready."
		}
		return fail(code, reason, "Selected prerequisite preparation was interrupted. "+effects+" No Link was created.", next)
	}
	if f.Parse(args) != nil || f.NArg() != 0 || !*jsonOutput || (apply != (*confirm != "")) ||
		(*release != "" && !kernelReleaseIdentity.MatchString(*release)) {
		return fail(stlerr.CodeInvalid, "invalid_prerequisite_selection", "Select an exact supported backend, encapsulation and optional installed kernel; prepare requires the preview confirmation.", "stl help")
	}
	sel := tunnelOption{backend: domain.Backend(*backend), mode: domain.Encapsulation(*mode), managedIngress: *ingress}
	if !validPrerequisiteSelection(sel) {
		return fail(stlerr.CodeInvalid, "invalid_prerequisite_selection", "Unsupported selected mode or ingress option.", "stl link capabilities --json")
	}
	kind := runtimePreparationKind(sel.backend)
	if (*fullRuntime && (kind == "" || ops.runtimeObserve == nil || ops.runtimeApply == nil)) ||
		(*companionSource != "" && (!*fullRuntime || kind != "companion" || (*companionSource != "online" && *companionSource != "local"))) {
		return fail(stlerr.CodeInvalid, "invalid_runtime_preparation_selection", "Select an advertised shared runtime preparation and, for companions, online or local source.", "stl link capabilities --json")
	}
	if *fullRuntime && kind == "companion" && *companionSource == "" {
		*companionSource = "online"
	}
	preview := func() (selectedPackagePreview, error) {
		ctx, cancel := context.WithTimeout(operationCtx, 12*time.Second)
		defer cancel()
		if err := ctx.Err(); err != nil {
			return selectedPackagePreview{}, err
		}
		inv, err := ops.preview(ctx, sel, *release)
		if err == nil {
			err = ctx.Err()
		}
		return inv, err
	}
	inventory, err := preview()
	if operationCtx.Err() != nil {
		return interrupted()
	}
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
			report = ops.snapshot(operationCtx, options)
		}
		p := makePrerequisitePlan(sel, inv, report)
		if *fullRuntime && inv.kernelScope == "running" {
			ctx, cancel := context.WithTimeout(operationCtx, 12*time.Second)
			runtime := ops.runtimeObserve(ctx, sel, inv, *companionSource)
			if ctx.Err() != nil {
				runtime.Status = preparationUnknown
				runtime.Reason = "runtime_preparation_observation_interrupted"
				runtime.NextStep = "Obtain a fresh selected prerequisite preview after current host inspection completes."
			}
			cancel()
			p.RuntimePreparation = &runtime
			p.NextStep = "Inspect the selected runtime_preparation state; actual Link admission remains independent."
			bindPrerequisitePlan(&p)
		}
		return p
	}
	if *fullRuntime && inventory.kernelScope != "running" {
		return fail(stlerr.CodeInvalid, "runtime_requires_running_kernel", "Shared live runtime preparation is independent of non-running kernel artifact preparation.", "Use artifact-only preparation for the selected installed kernel.")
	}
	plan := observe(inventory)
	if operationCtx.Err() != nil {
		return interrupted()
	}
	if !apply {
		if json.NewEncoder(out).Encode(plan) != nil {
			return 1
		}
		return 0
	}
	if *confirm != plan.Confirmation {
		return fail(stlerr.CodeConflict, "prerequisite_plan_changed", "Selected prerequisite plan differs from the supplied confirmation; nothing prepared.", "Obtain a fresh selected prerequisites preview.")
	}
	if p := plan.RuntimePreparation; p != nil && p.Status != preparationReady && p.Status != preparationNeeded && p.Status != preparationAfterPackages {
		return fail(stlerr.CodeConflict, p.Reason, "Selected runtime preparation is blocked or unverified; no preparation attempted.", p.NextStep)
	}
	// Do not dispatch a new effectful phase after a cancellation.
	if operationCtx.Err() != nil {
		return interrupted()
	}
	if inventory.missing != "" {
		phase = packageApply
	}
	ctx, cancel := context.WithTimeout(operationCtx, 15*time.Minute)
	err = ops.prepare(ctx, sel, inventory)
	phaseInterrupted := ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	cancel()
	if phaseInterrupted || operationCtx.Err() != nil {
		return interrupted()
	}
	if err != nil {
		reason, next := packageInventoryGuidance(err)
		if reason == "requirements_inventory_unverified" {
			reason = "package_preparation_incomplete"
			next = "Inspect dpkg --audit and current package inventory before a new preview; do not retry blindly."
		}
		return fail(stlerr.CodeApply, reason, "Canonical package preparation did not complete or was not admitted; package effects may persist.", next)
	}
	if phase == packageApply {
		phase = packageVerify
	}
	after, err := preview()
	if operationCtx.Err() != nil {
		return interrupted()
	}
	if err != nil || after.missing != "" || after.kernelRelease != inventory.kernelRelease || after.kernelScope != inventory.kernelScope {
		return fail(stlerr.CodeVerify, "post_package_inventory_unverified", "Selected package/kernel inventory was not verified after preparation.", "Inspect the exact selected kernel and package state; prepare again only from a fresh preview.")
	}
	result := observe(after)
	if operationCtx.Err() != nil {
		return interrupted()
	}
	if result.KernelScope == "running" && len(plainRequiredModules(sel)) != 0 && result.RuntimeStatus != "observed_available" {
		// The confirmed plan names all possible modules for this selection.
		// If preflight changes from a verified-ready state, get fresh consent.
		if len(plan.PossibleModuleLoads) == 0 {
			return fail(stlerr.CodeConflict, "kernel_plan_changed", "Runtime observation changed; no module load attempted.", "Obtain a fresh selected prerequisites preview.")
		}
		latest := ops.modules.snapshot(operationCtx, options)
		check, done := context.WithTimeout(operationCtx, 8*time.Second)
		modules, reason := plainModuleCandidates(sel, latest, func(m string) linux.KernelModuleState { return ops.modules.observe(check, m) })
		done()
		if operationCtx.Err() != nil {
			return interrupted()
		}
		if reason != "" || len(modules) == 0 {
			return fail(stlerr.CodeVerify, "kernel_runtime_unverified", "Selected package preparation completed, but the runtime failure is not proven repairable by module loading.", "Inspect the selected kernel/module capability; no Link was created.")
		}
		for _, m := range modules {
			if !slices.Contains(plan.PossibleModuleLoads, m) {
				return fail(stlerr.CodeConflict, "kernel_plan_changed", "Unconfirmed module plan; no module loaded.", "Obtain a fresh selected prerequisites preview.")
			}
		}
		if operationCtx.Err() != nil {
			return interrupted()
		}
		phase = moduleApply
		report, failure := applySelectedModulePlan(operationCtx, options, sel, modules, ops.modules)
		if operationCtx.Err() != nil {
			return interrupted()
		}
		if failure != nil {
			return fail(stlerr.CodeVerify, failure.reason, failure.message, "Inspect selected kernel modules and runtime before retrying; no Link was created.")
		}
		phase = moduleVerify
		after, err = preview()
		if operationCtx.Err() != nil {
			return interrupted()
		}
		if err != nil {
			return fail(stlerr.CodeVerify, "post_module_inventory_unverified", "Module load completed but inventory is unverified.", "Inspect the selected kernel and refresh prerequisites.")
		}
		result = makePrerequisitePlan(sel, after, report)
	}
	if plan.RuntimePreparation != nil {
		if result.PackageStatus != "verified" || result.ArtifactStatus != "verified" || result.RuntimePreparation == nil {
			return fail(stlerr.CodeVerify, "runtime_prerequisite_inventory_unverified", "Selected packages or kernel artifacts remain unverified; no shared runtime preparation attempted.", "Inspect current package/kernel inventory; earlier package effects may remain.")
		}
		before, current := *plan.RuntimePreparation, *result.RuntimePreparation
		if !runtimePreparationTransitionAllowed(before, current) {
			reason, next := current.Reason, current.NextStep
			if current.Status != preparationBlocked && current.Status != preparationUnknown || reason == "" {
				reason, next = "runtime_preparation_plan_changed", "Obtain a fresh selected runtime preview."
			}
			return fail(stlerr.CodeConflict, reason, "Selected runtime preparation changed or is blocked after package checks; no shared runtime action attempted. Earlier package effects may remain.", next)
		}
		if current.Status != preparationReady {
			// A companion download retains its existing configurable
			// transfer deadline, not the APT transaction's deadline.
			if operationCtx.Err() != nil {
				return interrupted()
			}
			failure := ops.runtimeApply(operationCtx, sel, current)
			if failure != nil {
				// Preserve the more specific native/companion stage, including
				// an acquisition cancellation that published no helper.
				detail := failure.detail
				if inventory.missing != "" {
					detail += " Earlier package effects may remain."
				}
				return fail(failure.code, failure.reason, detail, failure.next)
			}
			phase = runtimeVerify
			if operationCtx.Err() != nil {
				return interrupted()
			}
			final, err := preview()
			if operationCtx.Err() != nil {
				return interrupted()
			}
			if err != nil || final.missing != "" || final.kernelRelease != after.kernelRelease ||
				final.kernelScope != after.kernelScope || selectedArtifactStatus(final.modules) != "verified" {
				return fail(stlerr.CodeVerify, "runtime_postflight_inventory_unverified", "Shared runtime preparation ran, but final package/kernel inventory is unverified; retained effects may exist.", "Inspect the current selected prerequisites and obtain a fresh preview.")
			}
			result = observe(final)
			if operationCtx.Err() != nil {
				return interrupted()
			}
			if result.RuntimePreparation == nil || result.RuntimePreparation.Status != preparationReady ||
				!sameRuntimePreparationTarget(current, *result.RuntimePreparation) ||
				(current.Kind == "ipsec_private_service" && result.RuntimePreparation.BootEnablement != "verified") {
				return fail(stlerr.CodeVerify, "runtime_preparation_postflight_unverified", "Shared runtime preparation did not pass independent postflight; retained effects may exist. No Link created.", "Inspect the current selected runtime and obtain a fresh preview.")
			}
		}
	}
	if operationCtx.Err() != nil {
		return interrupted()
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
