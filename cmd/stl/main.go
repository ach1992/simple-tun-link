package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	grebackend "github.com/ach1992/simple-tun-link/internal/backend/gre"
	ipipbackend "github.com/ach1992/simple-tun-link/internal/backend/ipip"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	l2tpbackend "github.com/ach1992/simple-tun-link/internal/backend/l2tpv3"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	wgbackend "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/carrier/wss"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"github.com/ach1992/simple-tun-link/internal/managedmtu"
	"github.com/ach1992/simple-tun-link/internal/masquehost"
	"github.com/ach1992/simple-tun-link/internal/quichelper"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/version"
)

const usage = "simple-tun-link (stl)\n\nUsage:\n  stl help\n  stl menu\n  stl update (--local /root/stl/FILENAME | --mirror https://trusted.example/install.sh) --sha256 TRUSTED_SHA256\n  stl update --signed-mirror https://trusted.example/install.sh\n  stl update --url https://trusted.example/path/stl_vX.Y.Z_linux_ARCH_local-install.sh\n  stl mirror-key enroll --file /root/stl/publisher.pem --fingerprint TRUSTED_SHA256 [--rotate]\n  stl version [--json]\n  stl license\n  stl link list [--json]\n  stl link intent <link-id> --json\n  stl link capabilities [--local] --json\n  stl link prerequisites --backend BACKEND --encapsulation MODE [--kernel-release RELEASE] [--manage-ingress] [--runtime [--companion-source online|local]] --json\n  stl link prepare-prerequisites --backend BACKEND --encapsulation MODE [--kernel-release RELEASE] [--manage-ingress] [--runtime [--companion-source online|local]] --confirm PLAN_SHA256 --json\n  stl link status <link-id> [--sample <duration>] [--json]\n  stl link diagnose <link-id> [--mtu <bytes> | --sample-inner-mtu] [--json]\n  stl link diagnose --all [--timeout <duration>] [--parallel <positive-count>] [--json]\n  " + throughputUsage + "\n  " + throughputReportUsage + "\n  " + throughputCapabilitiesUsage + "\n  stl link preview --stdin [--json]\n  stl link import --stdin --confirm <preview-token> [--json]\n  stl link export <link-id> [--json]\n  stl link create-wireguard --stdin --output <private-file> [--expected-absent] [--json]\n  stl link create-wss --stdin --output <private-file> [--json]\n  stl link create-quic --stdin --output <private-file> [--json]\n  stl link create-masque --stdin --output <private-file> [--certificate-file PATH --private-key-file PATH] [--web-origin URL] [--json]\n  stl link review-spoof --allocate-id --json\n  stl link review-spoof --setup PRIVATE-FILE --json [--role creator|recipient] [--link-id ID] [--recipient IPv4:PORT] [--phase PHASE] [--revision REV] [--incarnation INC]\n  stl link create-spoof [--link-id ID] --creator IPv4:PORT --recipient IPv4:PORT --creator-private IPv4 --recipient-private IPv4 --sources FILE --output PRIVATE-FILE [--device IFACE] [--json]\n  stl link import-spoof --setup PRIVATE-FILE --sources FILE [--confirm SHA256] [--device IFACE] [--json]\n  stl link resume-spoof --setup PRIVATE-FILE --sources FILE [--confirm SHA256] [--device IFACE] [--json]\n  stl link spoof-status <link-id> [--json]\n  stl link rp-filter plan <link-id> --mode (loose|off) [--interface NIC] [--json]\n  stl link rp-filter apply <link-id> --mode (loose|off) --confirm <link-id> [--interface NIC] [--json]\n  stl link rp-filter restore <link-id> --confirm <link-id> [--json]\n  stl link retire-spoof <link-id> --confirm <link-id> [--json]\n  stl link preview-masque --stdin [--json]\n  stl link import-masque --stdin --confirm <preview-sha256> [--certificate-file PATH --private-key-file PATH] [--web-origin URL] [--json]\n  stl link resume-masque --stdin --confirm <preview-sha256> [--json]\n  stl link reconcile-masque <link-id> --confirm <link-id> [--json]\n  stl link retire-masque <link-id> --confirm <link-id> [--json]\n  stl link preview-quic --stdin [--json]\n  stl link import-quic --stdin --confirm <preview-sha256> [--json]\n  stl link resume-quic --stdin --confirm <preview-sha256> [--json]\n  stl link diagnose-quic <link-id> [--json]\n  stl link diagnose-masque <link-id> [--json]\n  stl link retire-quic <link-id> --confirm <link-id> [--json]\n  stl link reconcile-quic-original <link-id> --confirm <link-id> [--json]\n  stl link reconcile-quic-cold-boot <link-id> --confirm <link-id> [--json]\n  stl link preview-wss --stdin [--json]\n  stl link diagnose-wss <link-id> [--json]\n  stl link plan-wss-replacement <old-link-id> [--json]\n  stl link supersede-wss <old-id> --replacement <new-id> --confirm <old-id> [--json]\n  stl link retire-wss <link-id> --confirm <link-id> [--json]\n  stl link reconcile-wss-vacant <link-id> --confirm <link-id> [--json]\n  stl link reconcile-wss-removed <link-id> --confirm <link-id> [--json]\n  stl link reconcile-wss-repair-vacant <link-id> --confirm <link-id> [--json]\n  stl link reconcile-wss-original <link-id> --confirm <link-id> [--json]\n  stl link arm-wss-cold-boot <link-id> --confirm <link-id> [--json]\n  stl link reconcile-wss-cold-boot <link-id> --confirm <link-id> [--json]\n  stl link import-wss --stdin --confirm <preview-sha256> [--json]\n  stl link resume-wss --stdin --confirm <preview-sha256> [--json]\n  stl link create-ipsec --stdin --output <private-file> [--json]\n  stl link activate-ipsec <link-id> --confirm <link-id> [--json]\n  stl link connect-ipsec <link-id> --confirm <link-id> [--json]\n  stl link retire-ipsec <link-id> --confirm <link-id> [--json]\n  stl link reconcile-ipsec <link-id> --confirm <link-id> [--json]\n  stl link reconcile-xfrm-ipsec <link-id> --confirm <link-id> [--json]\n  stl link resume-wireguard --stdin --confirm <setup-digest> [--json]\n  stl link verify-handoff --backend BACKEND --stdin --confirm SHA256 [--json]\n  stl link recover-handoff --source <private-temp> --output <private-file> --confirm <link-id> [--json]\n  stl link credential retire <link-id> --confirm <link-id> --public-key <local-public-key> [--json]\n  stl link ensure --stdin [--json]\n  stl link repair <link-id> --confirm <link-id> [--json]\n  " + replacementUsage + "\n  stl link pause <link-id> --confirm <link-id> [--allow-dependent] [--json]\n  stl link resume <link-id> --confirm <link-id> [--json]\n  stl link restart <link-id> --confirm <link-id> [--allow-dependent] [--json]\n  stl link set-mtu <link-id> <auto|unmanaged|bytes> --confirm <link-id> [--json]\n  stl link set-tx-queue <link-id> <unmanaged|packets> --preview [--json]\n  stl link set-tx-queue <link-id> <unmanaged|packets> --confirm <link-id> [--allow-dependent] [--json]\n  stl link remove <link-id> --confirm <link-id> [--json]\n  stl link restore --all\n  stl doctor ipsec [--json]\n  stl maintenance pre-uninstall --json\n\nAdditional Link commands will be added through tracked GitHub Issues.\n"

const jsonSchemaVersion = 1

type runtimeOptions struct {
	stateRoot             string
	stateStore            state.Store // test-only publication failure injection
	localEffectTracking   bool        // canonical assembly only
	backends              []backend.Backend
	ipsecAdmissionFailure error // only a recognized, read-only diagnostic; never authority
	probeRunner           linux.Runner
	// Test-only owner-scoped WSS host observation seam. Nil uses real nft,
	// systemd and kernel WireGuard readback after exact saved-State admission.
	wssObserver func(context.Context, string, linux.BoundedRunner, domain.Link) (WSSLinkDiagnostics, error)
	// Test-only read-only observation seam. Production always calls the
	// canonical Engine's locked, generation-bound QUIC inspection.
	quicObserver func(context.Context, domain.LinkID) (app.QUICInspection, error)
	// Test-only helper diagnostic source; nil uses attributed native Host.Diagnose.
	quicHelperObserver   func(context.Context, domain.Link) (quichelper.HelperDiagnostics, error)
	quicRetirementHost   quicRetirementHost
	masqueRetirementHost app.MASQUERetirementStore
	spoofRetirementHost  *spoofhost.Host
	// Test-only assembly hook; production never receives a caller-selected Engine policy.
	configureEngine func(*app.Engine)
	// Test-only module observation seam. Production uses the real read-only
	// sysfs/modinfo probe; never expose this through CLI input.
	moduleObserve func(context.Context, string) linux.KernelModuleState
	// Test-only package inventory seam. Nil uses the canonical embedded
	// requirements check in production. PREPARE and its consent/installer
	// actions are never overridden by this preview callback.
	packagePreview func(context.Context, tunnelOption) (selectedPackagePreview, error)
	// Explicit throughput is never invoked by ordinary read-only diagnose.
	throughputRunner   linux.BoundedRunner
	mtuManager         app.MTUManager
	restorePersistence app.RestorePersistence
	executable         string
	// Test-only deterministic identity seam; nil uses crypto-random Link IDs.
	createLinkID func() (domain.LinkID, error)
	// Test seam for a failure immediately after final handoff publication.
	// Production always uses the real protected, no-clobber writer.
	writeHandoff func(string, []byte) error
	// Only a freshly confirmed guided Create receives this scoped menu-owned
	// handoff identity. Public CLI --output never acquires menu provenance.
	menuHandoffID domain.LinkID
	// Test-only read-only official release catalogue; nil uses bounded GitHub HTTPS.
	menuReleases func(context.Context) ([]menuOfficialRelease, error)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithRuntime(args, stdout, stderr, nil)
}

// runWithRuntime keeps the production CLI and tests on the same assembly path.
// Broader lifecycle CLI/JSON ergonomics belong to Issue #10.
func runWithRuntime(args []string, stdout, stderr io.Writer, options *runtimeOptions) int {
	return runWithRuntimeInput(args, os.Stdin, stdout, stderr, options)
}

// Stdin is explicit for data-only desired Link JSON and for sensitive,
// read-only pairing previews. Existing Engine/restore paths remain shared.
func runWithRuntimeInput(args []string, input io.Reader, stdout, stderr io.Writer, options *runtimeOptions) int {
	if len(args) == 0 {
		// With no terminal attached, preserve deterministic help output.
		stdinFile, stdinOK := input.(*os.File)
		stdoutFile, stdoutOK := stdout.(*os.File)
		if stdinOK && stdoutOK && terminalIsInteractive(stdinFile) && terminalIsInteractive(stdoutFile) {
			return menuCommand(input, stdout, stderr, options)
		}
		fmt.Fprint(stdout, usage)
		return 0
	}
	if args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stdout, usage)
		return 0
	}

	switch args[0] {
	case "update":
		if len(args) > 1 && args[1] == "--signed-mirror" {
			return signedMirrorUpdateCommand(args[1:], stdout, stderr)
		}
		return verifiedUpdateCommand(args[1:], stdout, stderr)
	case "mirror-key":
		return mirrorPublisherEnrollmentCommand(args[1:], stdout, stderr)
	case "maintenance":
		if isMaintenanceTransition(args[1:]) {
			return maintenanceTransitionCommand(args[1:], stdout, stderr)
		}
		return uninstallPreflightCommand(args[1:], stdout, stderr)
	case "doctor":
		return ipsecDoctorCommand(args[1:], stdout, stderr, options)
	case "menu":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: stl menu")
			return 2
		}
		return menuCommand(input, stdout, stderr, options)
	case "masque-helper":
		return masqueHelperCommand(args[1:], stdout, stderr)
	case "spoof-helper":
		return spoofHelperCommand(args[1:], stdout, stderr)
	case "license":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: stl license")
			return 2
		}
		fmt.Fprintln(stdout, "Simple Tun Link (STL)")
		fmt.Fprintln(stdout, "Copyright (c) 2026 ach1992")
		fmt.Fprintln(stdout, "GNU Affero General Public License version 3 only (AGPL-3.0-only)")
		fmt.Fprintln(stdout, "No warranty. You may redistribute and modify STL under the AGPLv3 terms.")
		fmt.Fprintln(stdout, "Complete terms: https://www.gnu.org/licenses/agpl-3.0.html")
		fmt.Fprintln(stdout, "Corresponding source: https://github.com/ach1992/simple-tun-link")
		fmt.Fprintln(stdout, "Third-party notices: https://github.com/ach1992/simple-tun-link/blob/main/THIRD-PARTY-NOTICES.txt")
		return 0
	case "version":
		if len(args) == 2 && args[1] == "--json" {
			payload := struct {
				SchemaVersion int    `json:"schema_version"`
				Version       string `json:"version"`
				Commit        string `json:"commit"`
				Date          string `json:"date"`
			}{
				SchemaVersion: jsonSchemaVersion,
				Version:       version.Version,
				Commit:        version.Commit,
				Date:          version.Date,
			}
			if err := json.NewEncoder(stdout).Encode(payload); err != nil {
				fmt.Fprintf(stderr, "encode version: %v\n", err)
				return 1
			}
			return 0
		}
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: stl version [--json]")
			return 2
		}
		fmt.Fprintf(stdout, "stl %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
		return 0
	case "link":
		if len(args) >= 2 && args[1] == "capabilities" {
			return linkCapabilitiesCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "prerequisites" || args[1] == "prepare-prerequisites") {
			return linkPrerequisiteCommand(args[1], args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "intent" {
			return linkIntentCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "replace" {
			return linkReplacementCommand(args[2:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "list" || args[1] == "status") {
			return linkReadCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "arm-wss-cold-boot" {
			return linkWSSColdBootArmCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-wss-cold-boot" {
			return linkWSSColdBootReconcileCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-wss-vacant" {
			return linkWSSCrashVacantCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-wss-original" {
			return linkWSSCrashOriginalCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-wss-repair-vacant" {
			return linkWSSCrashRepairVacantCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-wss-removed" {
			return linkWSSCrashRemovedCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-quic-original" {
			return linkQUICReconcileCommand(args[2:], stdout, stderr, options, true)
		}
		if len(args) >= 2 && args[1] == "reconcile-quic-cold-boot" {
			return linkQUICColdBootReconcileCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "retire-quic" {
			return linkQUICRetireCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "retire-wss" {
			return linkWSSRetireCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "supersede-wss" {
			return linkWSSSupersedeCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "plan-wss-replacement" {
			return linkWSSReplacementPlanCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "diagnose-quic" {
			return linkQUICDiagnoseCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "diagnose-masque" {
			return linkMASQUEDiagnoseCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "retire-masque" {
			return linkMASQUERetirementCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "reconcile-masque" {
			return linkMASQUEReconcileCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "rp-filter" {
			return linkSpoofRPFilterCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "retire-spoof" {
			return linkSpoofRetirementCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "review-spoof" {
			return reviewSpoof(args[2:], stdout, options)
		}
		if len(args) >= 2 && (args[1] == "create-spoof" || args[1] == "import-spoof" || args[1] == "resume-spoof" || args[1] == "spoof-status") {
			return linkSpoofCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "create-masque" || args[1] == "preview-masque" ||
			args[1] == "import-masque" || args[1] == "resume-masque") {
			return linkMASQUECommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "create-quic" || args[1] == "preview-quic" ||
			args[1] == "import-quic" || args[1] == "resume-quic") {
			return linkQUICCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "diagnose-wss" {
			return linkWSSDiagnoseCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "diagnose" {
			return linkDiagnoseCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "throughput-capabilities" {
			return throughputCapabilitiesCommand(args[2:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "throughput-report" {
			return throughputReportCommand(args[2:], input, stdout, stderr)
		}
		if len(args) >= 2 && args[1] == "throughput" {
			return linkThroughputCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "ensure" || args[1] == "remove" || args[1] == "repair" || args[1] == "set-mtu" || args[1] == "set-tx-queue" || args[1] == "pause" || args[1] == "resume" || args[1] == "restart") {
			return linkLifecycleCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "preview" {
			return linkPreviewCommand(args[1:], input, stdout, stderr)
		}
		if len(args) >= 2 && args[1] == "import" {
			return linkImportCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "create-wss" || args[1] == "preview-wss" ||
			args[1] == "import-wss" || args[1] == "resume-wss") {
			return linkWSSCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "create-wireguard" {
			return linkCreateWireGuardCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "create-ipsec" {
			return linkCreateIPsecCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && (args[1] == "activate-ipsec" || args[1] == "connect-ipsec" || args[1] == "retire-ipsec" || args[1] == "reconcile-ipsec" || args[1] == "reconcile-xfrm-ipsec") {
			return linkIPsecLifecycleCommand(args[1:], stdout, stderr, options)
		}

		if len(args) >= 2 && args[1] == "credential" {
			return linkCredentialCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "verify-handoff" {
			return linkVerifyHandoffCommand(args[2:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "recover-handoff" {
			return linkRecoverHandoffCommand(args[1:], stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "resume-wireguard" {
			return linkResumeWireGuardCommand(args[1:], input, stdout, stderr, options)
		}
		if len(args) >= 2 && args[1] == "export" {
			return linkExportCommand(args[1:], stdout, stderr, options)
		}
		// Unknown Link operations must never be misreported as a malformed
		// restore request. Preserve the versioned JSON error contract for
		// clients explicitly requesting --json, without touching host State.
		jsonOutput := false
		for _, arg := range args[1:] {
			if arg == "--json" {
				jsonOutput = true
				break
			}
		}
		if len(args) < 2 || args[1] != "restore" {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link",
				"unknown or missing link subcommand; run stl help for supported Link commands")
		}
		if len(args) != 3 || args[2] != "--all" {
			return readCommandError(stdout, stderr, jsonOutput, stlerr.CodeInvalid, "link_restore",
				"usage: stl link restore --all")
		}
		if options == nil {
			var err error
			options, err = productionRuntimeOptions()
			if err != nil {
				fmt.Fprintln(stderr, "restore runtime unavailable")
				return 1
			}
		}
		ctx, cancel := restoreRunContext()
		defer cancel()
		return restoreWithContext(ctx, *options, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

// Assemble the same registered backends for restore and normal lifecycle CLI.
// Missing backends fail explicitly, not silently.
func productionRuntimeOptions() (*runtimeOptions, error) {
	return assembleRuntimeOptions(state.DefaultRoot)
}

// assembleRuntimeOptions preserves the exact production backend wiring while
// allowing isolated Go E2E tests to inject an independent StateRoot.
func assembleRuntimeOptions(stateRoot string) (*runtimeOptions, error) {
	return assembleRuntimeOptionsForBackend(stateRoot, "")
}

// assembleRuntimeOptionsForBackend builds only the saved Link's backend
// for a Remove. An unrelated unavailable helper, credential store or
// optional runtime cannot prevent cleanup of an independently owned Link.
// A missing selected backend still fails closed in the canonical Engine.
func assembleRuntimeBackendOptions(stateRoot string, selectedBackends ...domain.Backend) (*runtimeOptions, error) {
	return assembleRuntimeBackendOptionsMode(stateRoot, false, selectedBackends...)
}

// The removal-only constructor may register the exact selected IPsec
// adapter even when live daemon admission fails. Its backend still requires
// live admission for any VICI/kernel effect, or positive complete vacancy
// inside canonical Remove. Other runtime/capability consumers remain unchanged.
func assembleRuntimeBackendOptionsMode(stateRoot string, allowIPsecRemoval bool, selectedBackends ...domain.Backend) (*runtimeOptions, error) {
	for _, selected := range selectedBackends {
		if selected == "" {
			continue
		}
		switch selected {
		case domain.BackendGRE, domain.BackendIPIP, domain.BackendL2TPv3,
			domain.BackendWireGuard, domain.BackendWireGuardWSS,
			domain.BackendWireGuardQUIC, domain.BackendIPsec,
			domain.BackendMASQUE, domain.BackendSpoof:
		default:
			return nil, runtimeInitFailure(runtimeInitSelection, fmt.Errorf("unknown saved backend"))
		}
	}
	wants := func(kind domain.Backend) bool {
		return len(selectedBackends) == 0 || slices.Contains(selectedBackends, "") || slices.Contains(selectedBackends, kind)
	}
	options := &runtimeOptions{stateRoot: stateRoot, localEffectTracking: true}
	runner := linux.ExecRunner{}
	options.mtuManager = managedmtu.HostMTUManager{Runner: runner, SetByIndex: linux.SetLinkMTUByIndex}
	locks := state.NewLockManager(options.stateRoot)
	routes := linux.RouteResolver{Runner: runner}
	firewall := linux.IPTablesFirewall{Runner: runner, Locks: locks}
	collisions := linux.CollisionInspector{Snapshotter: linux.HostSnapshotter{Runner: runner}}
	if wants(domain.BackendGRE) {
		gre, err := grebackend.New(grebackend.Options{
			Runner: runner, Routes: routes, Firewall: firewall, Collisions: collisions,
		})
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize GRE backend: %w", err))
		}
		options.backends = append(options.backends, gre)
	}
	if wants(domain.BackendIPIP) {
		ipip, err := ipipbackend.New(ipipbackend.Options{
			Runner: runner, Routes: routes, Firewall: firewall, Collisions: collisions,
		})
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize IPIP backend: %w", err))
		}
		options.backends = append(options.backends, ipip)
	}
	if wants(domain.BackendL2TPv3) {
		l2tp, err := l2tpbackend.New(l2tpbackend.Options{
			Runner: runner, Routes: routes, Firewall: firewall, Collisions: collisions,
		})
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize L2TPv3 backend: %w", err))
		}
		options.backends = append(options.backends, l2tp)
	}
	if wants(domain.BackendWireGuard) || wants(domain.BackendWireGuardWSS) || wants(domain.BackendWireGuardQUIC) {
		keys, err := wgbackend.NewKeyStore(options.stateRoot)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitCredentials, fmt.Errorf("initialize selected WireGuard credentials: %w", err))
		}
		if wants(domain.BackendWireGuard) {
			wg, err := wgbackend.New(wgbackend.Options{
				Runner: runner, Routes: routes, Firewall: firewall, Collisions: collisions, Keys: keys,
			})
			if err != nil {
				return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize WireGuard backend: %w", err))
			}
			options.backends = append(options.backends, wg)
		}
		if wants(domain.BackendWireGuardWSS) {
			wssWG, err := wgbackend.NewWSS(wgbackend.Options{
				Runner: runner, Routes: routes, Firewall: firewall, Collisions: collisions, Keys: keys,
				WSSHost: wss.Host{StateRoot: options.stateRoot},
			})
			if err != nil {
				return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize WSS WireGuard backend: %w", err))
			}
			options.backends = append(options.backends, wssWG)
		}
		if wants(domain.BackendWireGuardQUIC) {
			quicHost, err := quichelper.NewHost(options.stateRoot, state.NewFileStore(options.stateRoot))
			if err != nil {
				return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize QUIC host adapter: %w", err))
			}
			quicWG, err := wgbackend.NewQUIC(wgbackend.Options{
				Runner: runner, Routes: routes, Firewall: firewall, Collisions: collisions, Keys: keys,
				QUICHost: quicHost,
			})
			if err != nil {
				return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize QUIC WireGuard backend: %w", err))
			}
			options.quicRetirementHost = quicHost
			options.backends = append(options.backends, quicWG)
		}
	}

	if wants(domain.BackendSpoof) {
		executable, err := os.Executable()
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitExecutable, err)
		}
		executable, err = canonicalSTLExecutable(executable)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitExecutable, err)
		}
		host, err := spoofhost.New(options.stateRoot, executable)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, err)
		}
		impl, err := spoofbackend.New(host)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, err)
		}
		options.backends = append(options.backends, impl)
		options.spoofRetirementHost = host
	}
	if wants(domain.BackendMASQUE) {
		executable, err := os.Executable()
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitExecutable, fmt.Errorf("resolve MASQUE-owning STL executable: %w", err))
		}
		executable, err = canonicalSTLExecutable(executable)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitExecutable, err)
		}
		host, err := masquehost.New(options.stateRoot, executable)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, fmt.Errorf("initialize MASQUE host adapter: %w", err))
		}
		implementation, err := masquebackend.New(host)
		if err != nil {
			return nil, runtimeInitFailure(runtimeInitBackend, err)
		}
		options.backends = append(options.backends, implementation)
		options.masqueRetirementHost = host
	}

	// Runtime activation is read-only admission followed by registration.
	// The unverified/missing native-exclusive service blocks IPsec ONLY;
	// GRE/IPIP/WireGuard assembly and behavior must stay independent.
	// Never start, adopt or configure strongSwan from this constructor.
	if wants(domain.BackendIPsec) {
		nativeAdmission := ipsecbackend.NewNativeRuntimeAdmission()
		gateCtx, gateCancel := context.WithTimeout(context.Background(), 8*time.Second)
		admissionErr := nativeAdmission.Authorize(gateCtx)
		gateCancel()
		if errors.Is(admissionErr, ipsecbackend.ErrNativeExecutableStale) {
			options.ipsecAdmissionFailure = ipsecbackend.ErrNativeExecutableStale
		}
		if admissionErr == nil || allowIPsecRemoval {
			protectedKeys, keyErr := ipsecbackend.NewPSKStore(options.stateRoot)
			writer, writerErr := ipsecbackend.NewScopedWriter(ipsecbackend.NativeExclusiveVICIPath)
			if keyErr == nil && writerErr == nil {
				operational, opErr := ipsecbackend.NewOperationalBackend(ipsecbackend.OperationalOptions{
					Admission: nativeAdmission, Runner: ipsecbackend.BoundedExecRunner{}, Keys: protectedKeys,
					Routes: ipsecbackend.HostRouteResolveFunc(func(ctx context.Context, peer netip.Addr) (ipsecbackend.HostRoute, error) {
						resolved, err := routes.Resolve(ctx, peer)
						if err != nil {
							return ipsecbackend.HostRoute{}, err
						}
						return ipsecbackend.HostRoute{Source: resolved.Source, Device: resolved.Device}, nil
					}),
					Writer: writer, XFRM: ipsecbackend.NewXFRMVacancyInspector("ip"),
					SetAlias: linux.SetLinkAliasByIndex, AddAddr: linux.AddIPv4AddressByIndex,
					SetUp: linux.SetLinkUpByIndex, SetAdmin: linux.SetLinkAdminByIndex, Delete: linux.DeleteLinkByIndex,
				})
				if opErr == nil {
					options.backends = append(options.backends, operational)
				}
			}
		}
	}
	return options, nil
}

func assembleRuntimeOptionsForBackend(stateRoot string, selected domain.Backend) (*runtimeOptions, error) {
	return assembleRuntimeOptionsForBackends(stateRoot, selected)
}

func assembleRuntimeOptionsForBackends(stateRoot string, selected ...domain.Backend) (*runtimeOptions, error) {
	return assembleRuntimeOptionsForBackendsMode(stateRoot, false, selected...)
}

func assembleRuntimeOptionsForBackendsMode(stateRoot string, allowIPsecRemoval bool, selected ...domain.Backend) (*runtimeOptions, error) {
	options, err := assembleRuntimeBackendOptionsMode(stateRoot, allowIPsecRemoval, selected...)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat("/run/systemd/system")
	switch {
	case err == nil && info.IsDir():
		executable, execErr := os.Executable()
		if execErr != nil {
			return nil, runtimeInitFailure(runtimeInitExecutable, fmt.Errorf("locate STL executable: %w", execErr))
		}
		executable, execErr = canonicalSTLExecutable(executable)
		if execErr != nil {
			return nil, runtimeInitFailure(runtimeInitExecutable, execErr)
		}
		options.restorePersistence = linux.SystemdPersistence{Runner: linux.ExecRunner{}}
		options.executable = executable
	case errors.Is(err, os.ErrNotExist):
		// Manual restore is still available without systemd.
	case err != nil:
		return nil, runtimeInitFailure(runtimeInitSystemd, fmt.Errorf("inspect systemd availability: %w", err))
	default:
		return nil, runtimeInitFailure(runtimeInitSystemd, fmt.Errorf("invalid systemd runtime directory"))
	}
	return options, nil
}

func buildRuntimeEngine(options runtimeOptions) (*app.Engine, error) {
	if options.stateRoot == "" {
		return nil, fmt.Errorf("state root is required")
	}
	registry, err := backend.NewRegistry(options.backends...)
	if err != nil {
		return nil, err
	}
	var store state.Store = state.NewFileStore(options.stateRoot)
	if options.stateStore != nil {
		store = options.stateStore
	}
	locks := state.NewLockManager(options.stateRoot)
	var engine *app.Engine
	if options.restorePersistence != nil {
		engine, err = app.NewWithRestorePersistence(registry, store, locks, options.restorePersistence, options.executable)
	} else {
		engine, err = app.New(registry, store, locks)
	}
	if err != nil {
		return nil, err
	}
	if options.localEffectTracking {
		engine.EnableLocalEffectTracking()
	}
	engine.SetMTUManager(options.mtuManager)
	engine.SetQueueIO(kernelQueueIO())
	if options.masqueRetirementHost != nil {
		engine.SetMASQUERetirementStore(options.masqueRetirementHost)
	}
	if options.spoofRetirementHost != nil {
		engine.SetSpoofRetirementStore(options.spoofRetirementHost)
		engine.SetSpoofRPFilterManager(spoofhost.ManagedRPFilter{Root: options.stateRoot})
	}
	if _, hasWSS := registry.Get(domain.BackendWireGuardWSS); hasWSS {
		keys, err := wgbackend.NewKeyStore(options.stateRoot)
		if err != nil {
			return nil, fmt.Errorf("initialize WSS retirement key store: %w", err)
		}
		runner := options.probeRunner
		if runner == nil {
			runner = linux.ExecRunner{}
		}
		bounded, ok := runner.(linux.BoundedRunner)
		if !ok {
			return nil, fmt.Errorf("WSS retirement requires bounded host inventory")
		}
		guard := wireGuardRetirementGuard{runner: runner,
			firewall: linux.IPTablesFirewall{Runner: runner}}
		engine.SetWSSRetirementStore(wssCredentialRetirement{
			root: options.stateRoot, host: wss.Host{StateRoot: options.stateRoot, Runner: bounded},
			keys: keys, guard: guard,
		})
	}
	if _, hasQUIC := registry.Get(domain.BackendWireGuardQUIC); hasQUIC {
		keys, err := wgbackend.NewKeyStore(options.stateRoot)
		if err != nil {
			return nil, fmt.Errorf("initialize QUIC retirement key store: %w", err)
		}
		host := options.quicRetirementHost
		if host == nil {
			host, err = quichelper.NewHost(options.stateRoot, store)
			if err != nil {
				return nil, fmt.Errorf("initialize QUIC retirement host: %w", err)
			}
		}
		engine.SetQUICRetirementStore(quicCredentialRetirement{root: options.stateRoot, host: host, keys: keys})
	}
	// Reboot module restoration is permitted only for the canonical, root-owned
	// installed executable, not for tests, an offline binary, or any arbitrary
	// state root. Engine narrows execution further to saved committed Links
	// under its maintenance and per-Link ownership locks.
	if options.stateRoot == state.DefaultRoot && os.Geteuid() == 0 &&
		options.executable == "/usr/local/bin/stl" &&
		linux.VerifyTrustedSTLExecutable(options.executable) == nil {
		restorer := linux.CommittedTunnelModuleRestorer{Runner: linux.ExecRunner{}}
		engine.SetRestoreModuleBootstrap(restorer.Prepare)
		engine.SetRestoreAddressWait(linux.WaitForAssignedAddress)
		engine.SetRestoreRouteWait(linux.WaitForSourceRoute)
	}
	if options.stateRoot == state.DefaultRoot {
		// All default-root production mutations acquire a shared lock before
		// Link/resource locks. The installer holds its exclusive peer.
		engine.SetMaintenanceGuard(maintenance.NewInstalledGate())
	}
	if options.configureEngine != nil {
		options.configureEngine(engine)
	}
	return engine, nil
}

// An installer may expose the same executable under the stlink convenience
// alias. The owned unit must still reference the canonical installed stl
// identity, never a different or unproven sibling executable.
func canonicalSTLExecutable(executable string) (string, error) {
	if !filepath.IsAbs(executable) {
		return "", fmt.Errorf("STL executable path must be absolute")
	}
	if filepath.Base(executable) == "stl" {
		return executable, nil
	}
	canonical := filepath.Join(filepath.Dir(executable), "stl")
	source, err := os.Stat(executable)
	if err != nil {
		return "", fmt.Errorf("inspect executable identity: %w", err)
	}
	target, err := os.Stat(canonical)
	if err != nil || !os.SameFile(source, target) {
		return "", fmt.Errorf("restore requires a durable canonical stl executable beside its alias")
	}
	return canonical, nil
}

// A systemd stop or operator interrupt reaches the same graceful Engine
// cancellation. Restore has no aggregate deadline; each Link has its own.
func restoreRunContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func restoreWithContext(ctx context.Context, options runtimeOptions, stdout, stderr io.Writer) int {
	perLink, err := configuredOperationTimeout(restoreLinkTimeoutEnv, defaultRestoreLinkTimeout)
	if err != nil {
		return readCommandError(stdout, stderr, false, stlerr.CodeInvalid, "link_restore", err.Error())
	}
	engine, err := buildRuntimeEngine(options)
	if err != nil {
		public := stlerr.WithGuidance(stlerr.New(stlerr.CodeState, "restore_all", "", "",
			"cannot initialize restore runtime"))
		fmt.Fprintf(stderr, "%s\nReason: %s\nNext: %s\n", public, public.ReasonCode, public.NextStep)
		return 1
	}
	results, err := engine.RestoreAllWithLinkTimeout(ctx, perLink)
	if err != nil {
		// Keep progress and public code, never the underlying backend/tool
		// cause (which may include credentials or unexpected kernel output).
		public := stlerr.WithGuidance(stlerr.Public(err))
		fmt.Fprintf(stderr, "restore failed after %d link(s): %s\nReason: %s\nNext: %s\n",
			len(results), public, public.ReasonCode, public.NextStep)
		for _, failed := range restoreFailureSummaries(err) {
			fmt.Fprintf(stderr, "Link %s (%s): reason=%s; next=%s\n",
				failed.LinkID, failed.Backend, failed.Reason, failed.NextStep)
			if failed.Evidence != nil {
				fmt.Fprintf(stderr, "  Evidence: stage=%s host_mutation=%s desired_state=%s rollback=%s\n",
					failed.Evidence.Stage, failed.Evidence.HostMutation,
					failed.Evidence.DesiredState, failed.Evidence.Rollback)
				if failed.Evidence.InitiatingStage != "" {
					fmt.Fprintf(stderr, "  Initiating failure: stage=%s reason=%s\n",
						failed.Evidence.InitiatingStage, failed.Evidence.InitiatingReason)
				}
				if failed.Evidence.CredentialProvision != "" {
					fmt.Fprintf(stderr, "  Credential provision: %s; exact protected key identity requires reconciliation\n",
						failed.Evidence.CredentialProvision)
				}
			}
		}
		return 1
	}
	fmt.Fprintf(stdout, "restored %d link(s)\n", len(results))
	return 0
}
