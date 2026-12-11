package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"time"

	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/carrier/wss"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// This describes preparation of a shared backend resource, not a Link or
// permission to use a peer. A verified companion is not carrier admission.
type runtimePreparation struct {
	Kind           string `json:"kind"`
	Status         string `json:"status"`
	Reason         string `json:"reason_code,omitempty"`
	NextStep       string `json:"next_step,omitempty"`
	Source         string `json:"source,omitempty"`
	Component      string `json:"component,omitempty"`
	Version        string `json:"version,omitempty"`
	Asset          string `json:"asset,omitempty"`
	AssetSHA256    string `json:"asset_sha256,omitempty"`
	OfficialURL    string `json:"official_url,omitempty"`
	LocalAsset     string `json:"local_asset,omitempty"`
	BootEnablement string `json:"boot_enablement,omitempty"`
}

const (
	preparationReady         = "ready"
	preparationNeeded        = "needs_prepare"
	preparationAfterPackages = "requires_packages"
	preparationBlocked       = "blocked"
	preparationUnknown       = "unverified"
)

func runtimePreparationKind(backend domain.Backend) string {
	switch backend {
	case domain.BackendIPsec:
		return "ipsec_private_service"
	case domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
		return "companion"
	default:
		return ""
	}
}

// Use the same pinned release spec and executable/record admission as the
// guided Create/Import. There is no independent installer or helper registry.
func selectedCompanion(backend domain.Backend) (menuCompanionSpec, menuCompanionOps, bool) {
	var kind menuCompanionKind
	var inspect func() error
	switch backend {
	case domain.BackendWireGuardWSS:
		kind = menuCompanionWSS
		inspect = func() error {
			_, err := wss.InspectPinnedExecutableForOperator(wss.Host{})
			return err
		}
	case domain.BackendWireGuardQUIC:
		kind = menuCompanionQUIC
		inspect = func() error {
			_, err := quic.InspectPinnedHysteria(quic.DefaultExecutable)
			return err
		}
	default:
		return menuCompanionSpec{}, menuCompanionOps{}, false
	}
	spec, ok := menuPinnedCompanion(kind, runtime.GOARCH)
	if !ok {
		return menuCompanionSpec{}, menuCompanionOps{}, false
	}
	return spec, productionMenuCompanionOps(inspect, spec), true
}

func observeRuntimePreparation(ctx context.Context, selected tunnelOption, inventory selectedPackagePreview, source string) runtimePreparation {
	p := runtimePreparation{Kind: runtimePreparationKind(selected.backend), Status: preparationUnknown}
	switch p.Kind {
	case "companion":
		p.Source = source
		spec, ops, ok := selectedCompanion(selected.backend)
		if !ok {
			p.Status, p.Reason = preparationBlocked, "companion_architecture_unsupported"
			p.NextStep = "Select a supported companion architecture."
			return p
		}
		p.Component, p.Version, p.Asset, p.AssetSHA256 = spec.label, spec.version, spec.asset, spec.digest
		p.OfficialURL, p.LocalAsset = spec.url, ops.localFile
		if os.Geteuid() != 0 {
			p.Reason, p.NextStep = "companion_owner_inspection_unverified", "Run the read-only preparation preview as root to verify the private installer record."
		} else if ops.inspect() == nil {
			p.Status = preparationReady
		} else if menuCompanionAbsent(spec) {
			p.Status, p.Reason = preparationNeeded, "companion_not_installed"
			p.NextStep = "Prepare the selected pinned companion from the confirmed source."
		} else {
			p.Status, p.Reason = preparationBlocked, "companion_identity_unverified"
			p.NextStep = "Inspect the existing helper and ownership record; reconcile before obtaining a fresh preview."
		}
	case "ipsec_private_service":
		if os.Geteuid() != 0 {
			p.Reason, p.NextStep = "ipsec_provisioning_host_unverified", "Run the read-only preparation preview as root on the selected systemd host."
			return p
		}
		admission := ipsecbackend.NewNativeRuntimeAdmission()
		err := admission.Authorize(ctx)
		if err == nil {
			p.Status = preparationReady
			p.BootEnablement = "unverified"
			if ipsecbackend.NativeBootEnablementVerified() {
				p.BootEnablement = "verified"
			} else {
				p.Reason = "ipsec_boot_enablement_unverified"
				p.NextStep = "The existing live service is admitted; verify its boot enablement separately. No restart or automatic change is requested."
			}
			return p
		}
		if errors.Is(err, ipsecbackend.ErrNativeExecutableStale) {
			p.Status, p.Reason = preparationBlocked, "ipsec_native_executable_stale"
			p.NextStep = "Inspect stl doctor ipsec --json and arrange maintenance for the existing service; no automatic restart."
			return p
		}
		err = ipsecbackend.NativeProvisionReadiness(ctx)
		if err == nil {
			p.Status, p.Reason = preparationNeeded, "ipsec_private_service_not_provisioned"
			p.NextStep = "Prepare the STL-private service; foreign service interruption is not included."
			return p
		}
		check := ipsecReadinessCheck(err)
		p.Status, p.Reason, p.NextStep = preparationBlocked, check.ReasonCode, check.NextStep
		// The package installer owns clean-host admission and exact APT
		// effects. With missing charon, defer service eligibility until
		// after that selected transaction; never infer a ready service.
		if check.ReasonCode == "ipsec_provisioning_executable_unverified" &&
			slices.Contains(fieldsOrEmpty(inventory.missing), "charon-systemd") {
			p.Status = preparationAfterPackages
			p.NextStep = "Verify selected package preparation, then recheck native private-service eligibility before publication."
		} else if check.ReasonCode == "ipsec_provisioning_executable_unverified" && inventory.kernelRelease == "" {
			p.Status = preparationUnknown
			p.NextStep = "Obtain the exact selected package and runtime prerequisite plan to distinguish missing packages from an unverified installed executable."
		} else if check.ReasonCode == "ipsec_provisioning_host_unverified" {
			p.Status = preparationUnknown
		}
	}
	return p
}

type runtimePreparationFailure struct {
	code                 stlerr.Code
	reason, detail, next string
}

// Map the canonical provisioner's stages rather than interpreting nested
// error prose. Preflight failures do not imply private publication; later
// stages explicitly retain evidence for operator reconciliation.
func ipsecPreparationFailure(ctx context.Context, err error) *runtimePreparationFailure {
	var staged *ipsecbackend.NativeProvisionError
	if errors.As(err, &staged) {
		return ipsecProvisionStageFailure(staged.Stage, staged.Unwrap(), ctx != nil && ctx.Err() != nil)
	}
	return ipsecProvisionStageFailure("", err, false)
}

func ipsecProvisionStageFailure(stage ipsecbackend.NativeProvisionStage, cause error, interrupted bool) *runtimePreparationFailure {
	failure := &runtimePreparationFailure{stlerr.CodeApply, "ipsec_provisioning_incomplete", "Private service publication or admission did not complete; retained effects may exist. No Link was created.", "Inspect stl doctor ipsec --json and existing private artifacts before a new preview."}
	switch stage {
	case ipsecbackend.NativeProvisionGate:
		failure.code, failure.reason = stlerr.CodeConflict, "ipsec_provisioning_gate_unavailable"
		failure.detail = "Installed maintenance gate was not acquired; no private service publication attempted."
		failure.next = "Verify the installed Core and maintenance operation, then obtain a fresh preview."
	case ipsecbackend.NativeProvisionPreflight:
		check := ipsecReadinessCheck(cause)
		failure.code, failure.reason, failure.detail, failure.next = stlerr.CodeConflict, check.ReasonCode, check.Summary, check.NextStep
	case ipsecbackend.NativeProvisionConfig:
		failure.reason = "ipsec_config_publication_incomplete"
	case ipsecbackend.NativeProvisionUnit:
		failure.reason = "ipsec_unit_publication_incomplete"
	case ipsecbackend.NativeProvisionReload:
		failure.reason = "ipsec_systemd_reload_incomplete"
	case ipsecbackend.NativeProvisionPreStart:
		failure.code, failure.reason = stlerr.CodeVerify, "ipsec_pre_start_admission_denied"
		failure.detail = "Effective unit admission failed; the private service was not started and no boot edge was enabled. Published artifacts may remain."
	case ipsecbackend.NativeProvisionStart:
		failure.reason = "ipsec_service_start_incomplete"
	case ipsecbackend.NativeProvisionAdmission:
		failure.code, failure.reason = stlerr.CodeVerify, "ipsec_first_start_unverified"
	case ipsecbackend.NativeProvisionBoot:
		failure.reason = "ipsec_boot_enablement_incomplete"
	case ipsecbackend.NativeProvisionFinal:
		failure.code, failure.reason = stlerr.CodeVerify, "ipsec_final_admission_unverified"
	}
	if interrupted {
		// Preserve the effectful stage as the reason. Interruption before
		// publication is distinguishable without losing that stage.
		if stage == ipsecbackend.NativeProvisionGate || stage == ipsecbackend.NativeProvisionPreflight {
			failure.reason = "ipsec_provisioning_interrupted_before_publication"
			failure.detail = "The operation was interrupted before private service publication was attempted."
		} else {
			failure.detail += " The operation was interrupted or timed out."
		}
	}
	return failure
}

func applyRuntimePreparation(ctx context.Context, selected tunnelOption, plan runtimePreparation) *runtimePreparationFailure {
	if ctx.Err() != nil {
		return &runtimePreparationFailure{stlerr.CodeApply, "runtime_preparation_cancelled", "Selected shared runtime preparation was cancelled before it started. No runtime action was attempted.", "Obtain a fresh selected preview."}
	}
	if err := verifyInstalledPreparationIdentity(); err != nil {
		return &runtimePreparationFailure{stlerr.CodeConflict, "installed_identity_changed", "Installed STL identity is not verified; no runtime preparation attempted.", "Run the currently installed STL executable and obtain a fresh preview."}
	}
	switch plan.Kind {
	case "ipsec_private_service":
		provisionCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
		defer cancel()
		// The existing provisioner owns the maintenance lease, fresh
		// native preflight, publication, start and boot enablement.
		if err := ipsecbackend.ProvisionNativeExclusive(provisionCtx); err != nil {
			return ipsecPreparationFailure(provisionCtx, err)
		}
	case "companion":
		spec, ops, ok := selectedCompanion(selected.backend)
		if !ok || spec.digest != plan.AssetSHA256 || spec.asset != plan.Asset {
			return &runtimePreparationFailure{stlerr.CodeConflict, "companion_plan_changed", "Selected pinned companion changed; nothing installed.", "Obtain a fresh selected preview."}
		}
		// The embedded canonical installer binds the running core's SHA-256
		// and verifies it under its exclusive maintenance lock, even after
		// an intervening core update during acquisition.
		ops.install = runConfirmedPreparationInstaller
		var child menuInstallerOutput
		out, errOut := child.streams()
		result := prepareSelectedCompanion(ctx, spec, ops, plan.Source, ctx, out, errOut, nil)
		switch result.stage {
		case "ready":
			return nil
		case "identity_changed":
			return &runtimePreparationFailure{stlerr.CodeConflict, "companion_identity_changed", "Selected companion identity changed; no installation attempted.", "Inspect the current helper and record, then obtain a fresh preview."}
		case "staging":
			return &runtimePreparationFailure{stlerr.CodeApply, "companion_staging_unverified", "Private acquisition staging unavailable; no installer was started.", "Inspect private storage and free space."}
		case "acquisition":
			reason, detail := menuCompanionFailure(result.err)
			return &runtimePreparationFailure{stlerr.CodeApply, reason, detail + " No installer was started.", "Check the selected source or obtain a new preview for the alternate source."}
		case "postflight":
			return &runtimePreparationFailure{stlerr.CodeVerify, "companion_postflight_unverified", "Installer returned success but the helper and record are not verified; effects may remain.", "Inspect retained installer identity before obtaining a fresh preview."}
		case "installation":
			if result.installInterrupted {
				return &runtimePreparationFailure{stlerr.CodeApply, "companion_installation_interrupted", "Companion installation was interrupted; effects may remain.", "Inspect retained installer identity before obtaining a fresh preview."}
			}
			if child.reason == "installed_identity_changed" {
				return &runtimePreparationFailure{stlerr.CodeConflict, child.reason, "Installed Core changed during companion preparation; no helper published by this attempt.", "Run the installed STL executable and obtain a fresh preview."}
			}
			return &runtimePreparationFailure{stlerr.CodeApply, "companion_installation_incomplete", "Companion installation was denied or incomplete; effects may remain.", "Inspect retained installer identity before obtaining a fresh preview."}
		default:
			return &runtimePreparationFailure{stlerr.CodeInternal, "companion_preparation_unverified", "The shared preparation outcome is unknown.", "Inspect the current helper and ownership record."}
		}
	default:
		return &runtimePreparationFailure{stlerr.CodeUnsupported, "runtime_preparation_unsupported", "No selected shared runtime preparation operation is available.", "Use the advertised selected prerequisite workflow."}
	}
	return nil
}

func sameRuntimePreparationTarget(a, b runtimePreparation) bool {
	a.Status, a.Reason, a.NextStep, a.BootEnablement = "", "", "", ""
	b.Status, b.Reason, b.NextStep, b.BootEnablement = "", "", "", ""
	return a == b
}

func runtimePreparationTransitionAllowed(before, after runtimePreparation) bool {
	if !sameRuntimePreparationTarget(before, after) {
		return false
	}
	switch before.Status {
	case preparationReady:
		return after.Status == preparationReady && (before.BootEnablement != "verified" || after.BootEnablement == "verified")
	case preparationNeeded, preparationAfterPackages:
		return after.Status == preparationReady || after.Status == preparationNeeded
	}
	return false
}
