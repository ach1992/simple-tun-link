package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"golang.org/x/sys/unix"
)

//go:embed canonical-installer.sh
var canonicalInstaller []byte

// The generated embedded shell is byte-identical to scripts/install.sh,
// the ONE canonical APT/ownership/locking implementation. CI enforces cmp.
// Neither a mutable GitHub tag nor caller-controlled PATH/source is executed.
// Internal package-only scope, deliberately not a domain/provider mode.
const receiverInspectionBackend domain.Backend = "receiver-inspection"

func selectedPackageBackends(selected tunnelOption) string {
	switch selected.backend {
	case receiverInspectionBackend:
		return "receiver-inspection"
	case domain.BackendGRE, domain.BackendIPIP, domain.BackendL2TPv3:
		return "native"
	case domain.BackendWireGuard:
		return "native,wireguard"
	case domain.BackendWireGuardWSS:
		return "native,wss"
	case domain.BackendWireGuardQUIC:
		return "native,quic"
	case domain.BackendIPsec:
		return "native,ipsec"
	case domain.BackendMASQUE:
		return "masque"
	case domain.BackendSpoof:
		if selected.managedIngress {
			return "spoof-ingress"
		}
		return "spoof"
	default:
		return ""
	}
}

// Both inventory and execution use the same exact backend/mode selection.
// The installer independently observes the running kernel and resolves the
// distro provider; neither the menu nor caller supplies a package name.
func selectedKernelModules(selected tunnelOption) []string {
	switch selected.backend {
	case domain.BackendWireGuard, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
		return []string{"wireguard"}
	case domain.BackendMASQUE, domain.BackendSpoof:
		return []string{"tun"}
	case domain.BackendIPsec:
		return []string{"xfrm_user", "xfrm_interface", "esp4"}
	default:
		return plainRequiredModules(selected)
	}
}

func selectedPackageArgs(action string, selected tunnelOption) []string {
	return selectedPackageArgsForKernel(action, selected, "")
}

func selectedPackageArgsForKernel(action string, selected tunnelOption, release string) []string {
	args := []string{action, "--backends", selectedPackageBackends(selected)}
	if modules := selectedKernelModules(selected); len(modules) != 0 {
		args = append(args, "--kernel-modules", strings.Join(modules, ","))
		if release != "" {
			args = append(args, "--kernel-release", release)
		}
	}
	return args
}

var kernelReleaseIdentity = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._+~-]*$")
var ubuntuKernelPackageIdentity = regexp.MustCompile("^[a-z0-9][a-z0-9.+-]*$")

func runningKernelRelease() string {
	var kernel unix.Utsname
	if unix.Uname(&kernel) != nil {
		return ""
	}
	release := unix.ByteSliceToString(kernel.Release[:])
	if !kernelReleaseIdentity.MatchString(release) {
		return ""
	}
	return release
}

func selectedRunningKernelPackage(selected tunnelOption, distribution string) string {
	return selectedKernelPackage(selected, distribution, runningKernelRelease())
}

func selectedKernelPackage(selected tunnelOption, distribution, release string) string {
	if distribution != "ubuntu" || len(selectedKernelModules(selected)) == 0 || !ubuntuKernelPackageIdentity.MatchString(release) {
		return ""
	}
	return "linux-modules-extra-" + release
}

type selectedModuleObservation struct {
	Module string `json:"module"`
	Status string `json:"status"`
}

type selectedPackagePreview struct {
	missing       string
	packages      string
	aptInstall    string
	aptDigest     string
	kernelRelease string
	kernelScope   string
	modules       []selectedModuleObservation
}

// packagePreviewIssue is an authored operator reason and next step. Never
// expose APT stderr, package-source URLs or arbitrary subprocess details.
type packagePreviewIssue struct {
	reason string
	next   string
}

func (e *packagePreviewIssue) Error() string { return e.reason }

func packageInventoryFailure(stderr string, ctxErr error) error {
	issue := &packagePreviewIssue{}
	// APT diagnostics may contain private repository URLs and arbitrary
	// text. Only the final canonical installer FAILED line supplies a
	// reason; never classify a substring in raw APT output as STL evidence.
	message, aptReason := "", ""
	for _, line := range strings.Split(stderr, "\n") {
		if failed, ok := strings.CutPrefix(line, "stl installer [FAILED]: "); ok {
			message = failed
			_, aptReason = canonicalAPTOperatorFailure(line)
		}
	}
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		issue.reason = "requirements_check_timeout"
		issue.next = "The read-only check timed out. Check host load, then retry Create tunnel; no preparation was started."
	case ctxErr != nil:
		issue.reason = "requirements_check_interrupted"
		issue.next = "Read-only inspection was interrupted. Reopen Create tunnel when the host is ready."
	case strings.HasPrefix(message, "unsupported package-manager distribution:"),
		strings.HasPrefix(message, "OS release file is unreadable"),
		strings.HasPrefix(message, "invalid Ubuntu version"),
		strings.HasPrefix(message, "invalid Debian version"):
		issue.reason = "unsupported_or_unverified_os"
		issue.next = "Inspect /etc/os-release and docs/SUPPORTED-ENVIRONMENTS.md (read-only); do not change OS identity."
	case strings.HasPrefix(message, "cannot verify distribution archive signatures"):
		issue.reason = "distro_signature_verifier_missing"
		issue.next = "Restore a usable distribution-supported archive verifier (gpgv or sqv) using authenticated distribution APT or independently verified offline media, then retry the read-only inventory; STL does not bypass signature verification."
	case strings.HasPrefix(message, "APT plan would remove packages"),
		strings.HasPrefix(message, "APT plan would upgrade an installed package"):
		issue.reason = "apt_plan_would_modify_installed_packages"
		issue.next = "The APT simulation proposed removing or upgrading installed packages and was rejected. Inspect apt-cache policy and the configured signed sources (read-only); do not force this plan or start PREPARE."
	case aptReason == "apt_source_trust_unverified":
		issue.reason = "apt_source_trust_unverified"
		issue.next = "Inspect APT source configuration and apt-cache policy for the missing packages; do not bypass signature checks."
	case aptReason == "apt_dependency_plan_unverified":
		issue.reason = "apt_dependency_plan_unverified"
		issue.next = "Check apt-cache policy for selected packages and configured distribution sources (read-only); no packages changed."
	case aptReason == "apt_index_unverified":
		issue.reason = "apt_index_unverified"
		issue.next = "Inspect signed APT repositories, available indexes and apt-cache policy (read-only); no preparation was started."
	case strings.HasPrefix(message, "selected non-running kernel is not verified installed"):
		issue.reason = "kernel_release_not_verified_installed"
		issue.next = "Select an actual installed kernel release; inspect its image, configuration and module inventory. No boot setting or package changed."
	case strings.HasPrefix(message, "installed running-kernel module provider "),
		strings.HasPrefix(message, "installed installed-kernel module provider "):
		issue.reason = "kernel_module_provider_incomplete"
		issue.next = "Inspect uname -r, /boot/config for the running kernel, modinfo and the exact installed module provider package. Repair package integrity explicitly; no automatic reinstall or kernel upgrade."
	case strings.HasPrefix(message, "installed selected prerequisite ") && strings.Contains(message, " is unusable;"):
		issue.reason = "installed_prerequisite_unusable"
		issue.next = "A selected dependency is installed but its command could not pass a read-only availability check. Inspect the installed tool's normal --version / -V interface and root-controlled executable location; repair it explicitly if broken. STL will not reinstall or upgrade it automatically."
	case strings.HasPrefix(message, "dpkg has unfinished package configuration"):
		issue.reason = "dpkg_transaction_incomplete"
		issue.next = "Run dpkg --audit (read-only), then reconcile package state before starting a new PREPARE."
	default:
		issue.reason = "requirements_inventory_unverified"
		issue.next = "Check /etc/os-release and apt-cache policy for selected packages; retry the read-only inventory when host checks are available."
	}
	return issue
}

func packageInventoryGuidance(err error) (reason, next string) {
	var issue *packagePreviewIssue
	if errors.As(err, &issue) {
		return issue.reason, issue.next
	}
	return "requirements_inventory_unverified",
		"Inspect /etc/os-release and apt-cache policy for selected packages (read-only); no preparation was started."
}

// The read-only inventory is an internal, version-bound contract between
// STL and its embedded canonical installer. A broken response is not an APT
// repository problem and must never supply a PREPARE authorization plan.
func invalidPackageInventory() error {
	return &packagePreviewIssue{reason: "requirements_inventory_contract_invalid",
		next: "The canonical installer returned an invalid package inventory. Verify the STL executable and embedded installer provenance/version, then report the failed read-only check. Do not start PREPARE or change APT sources."}
}

func unavailablePackageInventory() error {
	return &packagePreviewIssue{reason: "requirements_capture_unavailable",
		next: "The private read-only inventory capture could not be read or created. Inspect temporary storage; no preparation was started."}
}

func missingStrongSwanPackages(missing string) bool {
	for _, pkg := range strings.Fields(missing) {
		switch pkg {
		case "charon-systemd", "strongswan-swanctl", "libstrongswan-standard-plugins":
			return true
		}
	}
	return false
}

func runEmbeddedInstaller(ctx context.Context, stdout, stderr io.Writer, args ...string) error {
	return runEmbeddedInstallerProcess(ctx, false, stdout, stderr, args...)
}

// A confirmed machine preparation already owns the exact authorized
// transaction. Ordinary operator cancellation stops at its boundary rather
// than killing Bash while APT/dpkg or companion publication still owns work.
// Keep the existing phase deadline; no additional timeout, retry or rollback.
// Isolate this child from terminal process-group signals so the parent owns
// cancellation. Standalone/guided installer execution is unchanged.
func runConfirmedPreparationInstaller(ctx context.Context, stdout, stderr io.Writer, args ...string) error {
	return runEmbeddedInstallerProcess(ctx, true, stdout, stderr, args...)
}

func runEmbeddedInstallerProcess(ctx context.Context, settleOnCancel bool, stdout, stderr io.Writer, args ...string) error {
	if ctx == nil || len(canonicalInstaller) == 0 {
		return errors.New("canonical installer unavailable")
	}
	if len(args) > 0 && (args[0] == "prepare" || args[0] == "companion-wss" || args[0] == "companion-quic") {
		running, err := os.Open("/proc/self/exe")
		if err != nil {
			return fmt.Errorf("running STL identity unavailable")
		}
		sum := sha256.New()
		_, copyErr := io.Copy(sum, running)
		closeErr := running.Close()
		if copyErr != nil || closeErr != nil {
			return fmt.Errorf("running STL digest unavailable")
		}
		args = append(append([]string(nil), args...), "--expected-installed-sha256", hex.EncodeToString(sum.Sum(nil)))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	childCtx := ctx
	if settleOnCancel {
		childCtx = context.WithoutCancel(ctx)
		if deadline, ok := ctx.Deadline(); ok {
			var stop context.CancelFunc
			childCtx, stop = context.WithDeadline(childCtx, deadline)
			defer stop()
		}
	}
	cmd := exec.CommandContext(childCtx, "/bin/bash", append([]string{"-s", "--"}, args...)...)
	if settleOnCancel {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Stdin = bytes.NewReader(canonicalInstaller)
	// Noninteractive root Bash must not inherit BASH_ENV, arbitrary PATH,
	// injected env hooks or user-controlled loader variables.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C", "HOME=/root"}
	if len(args) > 0 && args[0] == "update" {
		var err error
		cmd.Env, err = withDownloadTimeoutEnvironment(cmd.Env)
		if err != nil {
			return err
		}
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := ctx.Err(); err != nil {
		return err
	}
	err := cmd.Run()
	if settleOnCancel {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if childCtx.Err() != nil {
			return childCtx.Err()
		}
	}
	if err != nil {
		// Preserve typed process status for the redacted operator report,
		// but never forward child diagnostics via the returned error.
		return fmt.Errorf("canonical installer action failed or was interrupted: %w", err)
	}
	return nil
}

// APT can legitimately produce extensive resolver diagnostics even when the
// actual transaction is small. Keep only a short diagnostic tail for typed
// non-terminal errors and stream all bytes to a real local operator TTY.
// The separate, machine-readable inventory is spooled to a private file.
const packagePreviewDiagnosticTail = 32 * 1024

type packagePreviewDiagnostics struct {
	tail     []byte
	terminal io.Writer
}

func (d *packagePreviewDiagnostics) Write(p []byte) (int, error) {
	if len(p) >= packagePreviewDiagnosticTail {
		d.tail = append(d.tail[:0], p[len(p)-packagePreviewDiagnosticTail:]...)
	} else {
		drop := len(d.tail) + len(p) - packagePreviewDiagnosticTail
		if drop > 0 {
			d.tail = append(d.tail[:0], d.tail[drop:]...)
		}
		d.tail = append(d.tail, p...)
	}
	if d.terminal != nil {
		return d.terminal.Write(p)
	}
	return len(p), nil
}

func readSelectedPackagePreview(ctx context.Context, selected tunnelOption) (selectedPackagePreview, error) {
	return readSelectedPackagePreviewWithRunner(ctx, selected, runEmbeddedInstaller)
}

// Private runner seam for testing read-only output without host mutations.
func readSelectedPackagePreviewWithRunner(ctx context.Context, selected tunnelOption,
	runner func(context.Context, io.Writer, io.Writer, ...string) error) (selectedPackagePreview, error) {
	return readSelectedPackagePreviewWithDiagnostics(ctx, selected, runner, nil)
}

func readSelectedPackagePreviewWithDiagnostics(ctx context.Context, selected tunnelOption,
	runner func(context.Context, io.Writer, io.Writer, ...string) error,
	terminal io.Writer) (selectedPackagePreview, error) {
	return readSelectedPackagePreviewForKernel(ctx, selected, "", runner, terminal)
}

func readSelectedPackagePreviewForKernel(ctx context.Context, selected tunnelOption, release string,
	runner func(context.Context, io.Writer, io.Writer, ...string) error,
	terminal io.Writer) (selectedPackagePreview, error) {
	choice := selectedPackageBackends(selected)
	if choice == "" {
		return selectedPackagePreview{}, errors.New("unrecognized tunnel package selection")
	}
	stdout, err := os.CreateTemp("", "stl-apt-preview-")
	if err != nil {
		return selectedPackagePreview{}, unavailablePackageInventory()
	}
	defer func() { _ = stdout.Close(); _ = os.Remove(stdout.Name()) }()
	diagnostics := &packagePreviewDiagnostics{terminal: terminal}
	runErr := runner(ctx, stdout, diagnostics, selectedPackageArgsForKernel("requirements", selected, release)...)
	if runErr != nil {
		return selectedPackagePreview{}, packageInventoryFailure(string(diagnostics.tail), ctx.Err())
	}
	if _, err := stdout.Seek(0, io.SeekStart); err != nil {
		return selectedPackagePreview{}, unavailablePackageInventory()
	}
	var plan selectedPackagePreview
	var distribution, moduleInventory string
	seen := map[string]bool{}
	reader := bufio.NewReader(stdout)
	for {
		line, readErr := reader.ReadString('\n')
		if readErr == io.EOF && line == "" {
			break
		}
		if readErr != nil && readErr != io.EOF {
			return selectedPackagePreview{}, unavailablePackageInventory()
		}
		line = strings.TrimSuffix(line, "\n")
		key, value, ok := strings.Cut(line, "=")
		if !ok || seen[key] {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		seen[key] = true
		switch key {
		case "distribution", "version", "selected_backends", "packages",
			"missing_packages", "apt_install", "apt_install_sha256", "notice", "kernel_release", "kernel_scope", "kernel_modules":
		default:
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		if key == "selected_backends" && value != choice {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		switch key {
		case "distribution":
			distribution = value
		case "packages":
			plan.packages = value
		case "missing_packages":
			plan.missing = value
		case "apt_install":
			plan.aptInstall = value
		case "apt_install_sha256":
			plan.aptDigest = value
		case "kernel_release":
			plan.kernelRelease = value
		case "kernel_scope":
			plan.kernelScope = value
		case "kernel_modules":
			moduleInventory = value
		}
		if readErr == io.EOF {
			break
		}
	}
	if !seen["selected_backends"] || !seen["packages"] || !seen["missing_packages"] ||
		!seen["apt_install"] || !seen["apt_install_sha256"] ||
		!seen["distribution"] || !seen["version"] {
		return selectedPackagePreview{}, invalidPackageInventory()
	}
	allowed := map[string]bool{"iproute2": true, "iptables": true, "kmod": true,
		"wireguard-tools": true, "nftables": true, "charon-systemd": true,
		"strongswan-swanctl": true, "libstrongswan-standard-plugins": true}
	actualRelease := runningKernelRelease()
	if release != "" {
		actualRelease = release
	}
	// Production live inventory reports all three kernel fields together.
	// Existing isolated parser fixtures omit them for an OS-only inventory.
	if seen["kernel_release"] || seen["kernel_scope"] || seen["kernel_modules"] || release != "" {
		required := selectedKernelModules(selected)
		if len(required) == 0 || !seen["kernel_release"] || !seen["kernel_scope"] || !seen["kernel_modules"] ||
			!kernelReleaseIdentity.MatchString(plan.kernelRelease) || plan.kernelRelease != actualRelease {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		expectedScope := "running"
		if actualRelease != runningKernelRelease() {
			expectedScope = "installed"
		}
		if plan.kernelScope != expectedScope {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		terms := strings.Fields(moduleInventory)
		if len(terms) != len(required) {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		for i, term := range terms {
			module, status, ok := strings.Cut(term, ":")
			if !ok || module != required[i] {
				return selectedPackagePreview{}, invalidPackageInventory()
			}
			switch status {
			case "loaded":
				if expectedScope != "running" {
					return selectedPackagePreview{}, invalidPackageInventory()
				}
			case "builtin", "installed_artifact", "artifact_unindexed", "inspection_tool_missing", "missing_modular_artifact", "not_configured", "unknown":
			default:
				return selectedPackagePreview{}, invalidPackageInventory()
			}
			plan.modules = append(plan.modules, selectedModuleObservation{module, status})
		}
	}
	if name := selectedKernelPackage(selected, distribution, actualRelease); name != "" {
		// A selected provider is permitted only with positively observed
		// missing modular artifacts for this exact selected kernel.
		for _, module := range plan.modules {
			if module.Status == "missing_modular_artifact" {
				allowed[name] = true
				break
			}
		}
	}
	if selected.backend == receiverInspectionBackend && (plan.packages != "iproute2" ||
		(plan.missing != "" && plan.missing != "iproute2")) {
		return selectedPackagePreview{}, invalidPackageInventory()
	}
	for _, name := range strings.Fields(plan.packages) {
		if !allowed[name] {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
	}
	for _, name := range strings.Fields(plan.missing) {
		if !allowed[name] || !strings.Contains(" "+plan.packages+" ", " "+name+" ") {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
	}
	identity := regexp.MustCompile("^[a-z0-9][a-z0-9.+:-]*=[0-9][a-zA-Z0-9:.+~_-]*$")
	seenAPT := map[string]bool{}
	for _, term := range strings.Fields(plan.aptInstall) {
		packageName := strings.SplitN(term, "=", 2)[0]
		if !identity.MatchString(term) || seenAPT[packageName] {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
		seenAPT[packageName] = true
	}
	if (plan.missing == "") != (plan.aptInstall == "") {
		return selectedPackagePreview{}, invalidPackageInventory()
	}
	for _, term := range strings.Fields(plan.missing) {
		if !seenAPT[term] {
			return selectedPackagePreview{}, invalidPackageInventory()
		}
	}
	sum := sha256.Sum256([]byte(plan.aptInstall))
	actualDigest := hex.EncodeToString(sum[:])
	if plan.aptDigest != actualDigest {
		return selectedPackagePreview{}, invalidPackageInventory()
	}
	return plan, nil
}

func selectedArtifactStatus(modules []selectedModuleObservation) string {
	if len(modules) == 0 {
		return "unverified"
	}
	status := "verified"
	for _, m := range modules {
		switch m.Status {
		case "loaded", "builtin", "installed_artifact":
		case "missing_modular_artifact":
			return "missing"
		default:
			status = "unverified"
		}
	}
	return status
}

func selectedTUNArtifactUnverified(sel tunnelOption, plan selectedPackagePreview) bool {
	return (sel.backend == domain.BackendMASQUE || sel.backend == domain.BackendSpoof) &&
		selectedArtifactStatus(plan.modules) != "verified"
}

// Only unknown metadata for the current running kernel may be supplemented
// by positive live evidence, and only when no package preparation is needed.
// A damaged, missing, unindexed or explicitly unsupported artifact is not
// the same observation. Never use this exception in explicit PREPARE.
func canObserveRunningTUN(sel tunnelOption, plan selectedPackagePreview) bool {
	return selectedTUNArtifactUnverified(sel, plan) && plan.missing == "" &&
		plan.kernelScope == "running" && plan.kernelRelease != "" &&
		plan.kernelRelease == runningKernelRelease() &&
		len(plan.modules) == 1 && plan.modules[0] == (selectedModuleObservation{Module: "tun", Status: "unknown"})
}

// A read-only witness is not a second admission engine. For Repair observe
// only the selected, still-committed Link; for Create/Import any committed
// live TUN can establish the running kernel facility, not the new Link's
// ownership, credentials or readiness. The ordinary Engine revalidates
// all operation-specific conditions after independent consent.
func observeRunningTUN(ctx context.Context, options *runtimeOptions, saved *state.LinkRecord) bool {
	snapshot, err := state.NewFileStore(createStateRoot(options)).Load(ctx)
	if err != nil {
		return false
	}
	records := snapshot.Links
	if saved != nil {
		fresh, ok := snapshot.Find(saved.Desired.ID)
		if !ok || fresh.Desired != saved.Desired || fresh.Paused {
			return false
		}
		records = []state.LinkRecord{fresh}
	}
	for _, record := range records {
		if ctx.Err() != nil {
			return false
		}
		kind := record.Desired.Backend
		if record.Paused || (kind != domain.BackendMASQUE && kind != domain.BackendSpoof) {
			continue
		}
		resolved := options
		if resolved == nil {
			// Assemble only the observed backend, without service
			// provisioning, credential creation or restore registration.
			resolved, err = assembleRuntimeBackendOptions(state.DefaultRoot, kind)
			if err != nil {
				continue
			}
		}
		impl := selectReadBackend(resolved, kind)
		var seen backend.LocalActivation
		if kind == domain.BackendSpoof {
			// Spoof's passive status alone is not the exclusive TUN fd
			// witness. Reuse its stronger read-only queue-target observer.
			observer, ok := impl.(backend.LocalQueueObserver)
			if !ok {
				continue
			}
			seen, err = observer.ObserveLocalQueue(ctx, record.Desired, record.OwnedResources)
			if err != nil {
				continue
			}
		} else {
			seen = observeSavedLocalActivation(ctx, record, impl)
		}
		if ctx.Err() == nil && seen.State == "up" && seen.IfIndex > 0 {
			return true
		}
	}
	return false
}

func menuTUNArtifactFailure(out io.Writer, plan selectedPackagePreview) {
	menuNotice(out, "WARNING", "Selected TUN kernel artifact is not verified; package presence alone is not readiness.")
	for _, m := range plan.modules {
		menuField(out, "Kernel artifact", m.Module+": "+m.Status)
	}
	menuField(out, "NEXT ACTION", "Inspect the exact kernel config, modinfo and module inventory; obtain a fresh selected prerequisite preview.")
}

// A fresh, successful package PREPARE may also authorize qualified module
// preparation for the SAME GRE/IPIP selection. A ready path without a
// confirmation never conveys that permission.
type menuPackagePreparation struct {
	canContinue          bool
	approvedSelectedPlan bool
	selected             tunnelOption
}

// Preparation approval applies only to the exact previewed backend/mode.
func (p menuPackagePreparation) approvedFor(selected tunnelOption) bool {
	return p.canContinue && p.approvedSelectedPlan && p.selected == selected
}

// Private typed test seam. Production always uses canonical APT planning,
// installed root/TTY admission, and the embedded installer.
type menuPackagePreparationOps struct {
	preview           func(context.Context, tunnelOption) (selectedPackagePreview, error)
	canPrepare        func(io.Reader, io.Writer) bool
	install           func(context.Context, io.Writer, io.Writer, ...string) error
	observeRunningTUN func(context.Context) bool
}

func productionMenuPackageOps() menuPackagePreparationOps {
	return menuPackagePreparationOps{
		preview: readSelectedPackagePreview, canPrepare: menuCanUpdateNow,
		install: runEmbeddedInstaller,
	}
}

// One explicit PREPARE covers the selected package/dependency plan AND, for
// IPsec, qualified private-service admission. Actual Link Create has its own
// separate YES. Inspecting or cancelling always remains read-only.
// Raw APT diagnostics are only permitted when BOTH the human session and
// the actual diagnostic destination are real TTYs. In particular, an
// interactive stdout does not authorize writing secrets to redirected stderr.
func selectedPackagePreviewForStreams(out, errOut io.Writer,
	runner func(context.Context, io.Writer, io.Writer, ...string) error) func(context.Context, tunnelOption) (selectedPackagePreview, error) {
	var terminal io.Writer
	if _, stdoutTTY := menuTerminal(out); stdoutTTY {
		if _, stderrTTY := menuTerminal(errOut); stderrTTY {
			terminal = errOut
		}
	}
	return func(ctx context.Context, selected tunnelOption) (selectedPackagePreview, error) {
		return readSelectedPackagePreviewWithDiagnostics(ctx, selected, runner, terminal)
	}
}

func menuPrepareSelectedPackages(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	selected tunnelOption, options *runtimeOptions) menuPackagePreparation {
	return menuPrepareSelectedPackagesForLink(input, reader, out, errOut, selected, options, nil)
}

func menuPrepareSelectedPackagesForLink(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	selected tunnelOption, options *runtimeOptions, saved *state.LinkRecord) menuPackagePreparation {
	ops := productionMenuPackageOps()
	ops.observeRunningTUN = func(ctx context.Context) bool {
		return observeRunningTUN(ctx, options, saved)
	}
	ops.preview = selectedPackagePreviewForStreams(out, errOut, runEmbeddedInstaller)
	if options != nil && options.packagePreview != nil {
		ops.preview = options.packagePreview
	}
	return menuPrepareSelectedPackagesWithOps(input, reader, out, errOut, selected, options, ops)
}

func menuPrepareSelectedPackagesWithOps(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	selected tunnelOption, options *runtimeOptions, ops menuPackagePreparationOps) menuPackagePreparation {
	if ops.preview == nil || ops.canPrepare == nil || ops.install == nil {
		return menuPackagePreparation{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	plan, err := ops.preview(ctx, selected)
	cancel()
	if err != nil {
		reason, next := packageInventoryGuidance(err)
		menuSection(out, "Selected tunnel / package check")
		menuField(out, "STATUS", "Unverified (read-only check; no preparation attempted)")
		menuField(out, "Reason", reason)
		menuField(out, "NEXT ACTION", next)
		if selected.backend == domain.BackendIPsec {
			menuField(out, "IPsec check", "stl doctor ipsec --json (read-only)")
		}
		// Both IPsec and MASQUE need positively verified prerequisites
		// before guided Create/Import may reach Link or credential effects.
		// Keep the existing advisory failure behavior for other backends.
		return menuPackagePreparation{canContinue: selected.backend != domain.BackendIPsec && selected.backend != domain.BackendMASQUE && selected.backend != receiverInspectionBackend}
	}

	// Independent service admission is a live root ownership check, not a
	// guarantee derived from installed packages or a generic capability hint.
	needsService := false
	if selected.backend == domain.BackendIPsec {
		if options == nil {
			var runtimeErr error
			options, runtimeErr = menuIPsecSelectedRuntime(nil, assembleRuntimeOptionsForBackend)
			if runtimeErr != nil {
				menuGuidedCreateRuntimeFailure(out, domain.BackendIPsec, runtimeErr)
				return menuPackagePreparation{}
			}
		}
		checkCtx, stop := context.WithTimeout(context.Background(), 12*time.Second)
		_, admitted := activeIPsecBackend(checkCtx, options)
		stop()
		if plan.missing == "" && menuIPsecStaleExecutable(out, admitted) {
			menuIPsecBlockedNotice(out, false)
			return menuPackagePreparation{}
		}
		needsService = admitted != nil
	}
	if plan.missing == "" && !needsService {
		if selectedTUNArtifactUnverified(selected, plan) {
			verified := false
			if canObserveRunningTUN(selected, plan) && ops.observeRunningTUN != nil {
				ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
				verified = ops.observeRunningTUN(ctx) && ctx.Err() == nil
				stop()
			}
			if !verified {
				menuTUNArtifactFailure(out, plan)
				return menuPackagePreparation{}
			}
			menuField(out, "Kernel artifact", "tun: unknown")
			menuNotice(out, "INFO", "Running TUN verified by a committed local runtime. No preparation performed; selected Link admission remains independent.")
		}
		return menuPackagePreparation{canContinue: true}
	}
	if !ops.canPrepare(input, out) {
		menuNotice(out, "WARNING", "Selected prerequisites need an installed root terminal for preparation.")
		menuField(out, "Packages", plan.missing)
		menuField(out, "NEXT ACTION", "Run sudo stl menu on the selected server")
		if selected.backend == domain.BackendIPsec {
			menuField(out, "Read-only check", "stl doctor ipsec --json")
		}
		// Unlike some existing plain backends, MASQUE cannot safely create a
		// helper without its one required package. Direct operators to the
		// installed root menu rather than issuing a doomed private identity.
		return menuPackagePreparation{canContinue: selected.backend != domain.BackendIPsec && selected.backend != domain.BackendMASQUE && selected.backend != receiverInspectionBackend}
	}
	menuScreen(out, "Selected tunnel / PREPARE")
	if selected.backend == receiverInspectionBackend {
		menuField(out, "Type", "Receiver IPv4 inspection only")
		menuProse(out, "This plan only restores the missing iproute2 inspection tool. Receiver assignment must be checked again before selected tunnel preparation or Import.")
	} else {
		menuField(out, "Type", fmt.Sprintf("%s / %s", selected.backend, selected.mode))
	}
	if plan.missing != "" {
		menuField(out, "Missing packages", plan.missing)
		menuField(out, "APT install plan", plan.aptInstall)
		for _, m := range plan.modules {
			if m.Module == "tun" {
				menuField(out, "Kernel artifact", m.Module+": "+m.Status)
			}
		}
		if selected.backend == domain.BackendGRE || selected.backend == domain.BackendIPIP || selected.backend == domain.BackendL2TPv3 {
			menuField(out, "Possible modules", strings.Join(plainRequiredModules(selected), ", "))
			menuProse(out, "This same PREPARE also authorizes loading ONLY the selected modules if a post-APT kernel check proves them missing and loadable. Modules may remain loaded until reboot; the other server is prepared separately.")
		}
	}
	if needsService {
		menuField(out, "Private service", "Inspect ownership; publish and start STL-exclusive IPsec unit if qualified")
		menuNotice(out, "WARNING", "Signed APT package hooks may temporarily start a NEW vendor service. Existing VPN services require a SEPARATE exact-unit STOP consent after package checks, or manual reconciliation; PREPARE alone cannot stop them.")
	}
	menuField(out, "NEXT ACTION", "Review selected changes; type PREPARE to continue")
	menuProse(out, "APT packages may persist after an interruption. No Link, keys, or peer connection will be created during preparation.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		menuNotice(out, "WARNING", "Fresh consent unavailable; no preparation attempted.")
		return menuPackagePreparation{}
	}
	fmt.Fprintf(out, "Type %s to prepare selected prerequisites (Enter cancels): ", menuActionToken(out, "PREPARE"))
	confirmation, e := readMenuAnswer(reader)
	if e != nil || confirmation != "PREPARE" {
		menuNotice(out, "INFO", "Preparation cancelled before any changes.")
		return menuPackagePreparation{}
	}
	if plan.missing != "" {
		verifyCtx, stop := context.WithTimeout(context.Background(), 12*time.Second)
		refreshed, e := ops.preview(verifyCtx, selected)
		stop()
		if e != nil || refreshed.missing != plan.missing ||
			refreshed.packages != plan.packages || refreshed.aptInstall != plan.aptInstall ||
			refreshed.aptDigest != plan.aptDigest || refreshed.kernelRelease != plan.kernelRelease ||
			refreshed.kernelScope != plan.kernelScope {
			menuNotice(out, "WARNING", "Package/dependency plan could not be confirmed after consent; no APT transaction started.")
			menuField(out, "NEXT ACTION", "Review current APT package policy and start a NEW Create/PREPARE preview; the previous consent cannot be reused.")
			if e != nil {
				reason, _ := packageInventoryGuidance(e)
				menuField(out, "Reason", reason)
			}
			return menuPackagePreparation{}
		}
		prepCtx, done := context.WithTimeout(context.Background(), 15*time.Minute)
		defer done()
		menuNotice(out, "INFO", "Checking the exact package plan and host ownership. Installer and APT details follow.")
		var childOutput menuInstallerOutput
		childStdout, childStderr := childOutput.streamsVisible(out, errOut)
		args := selectedPackagePrepareArgs(selected, refreshed)
		if err := ops.install(prepCtx, childStdout, childStderr, args...); err != nil {
			childOutput.failure(out, "prepare", err, prepCtx)
			menuNotice(out, "FAILED", "Package preparation incomplete or denied. APT/vendor changes may persist after an attempted transaction; inspect and reconcile before retry.")
			menuField(out, "NEXT ACTION", "Inspect dpkg --audit and current APT processes (read-only). Reconcile any partial transaction before a NEW PREPARE; never retry blindly.")
			return menuPackagePreparation{}
		}
		afterCtx, afterDone := context.WithTimeout(context.Background(), 12*time.Second)
		after, e := ops.preview(afterCtx, selected)
		afterDone()
		if e != nil || after.missing != "" || after.kernelRelease != refreshed.kernelRelease ||
			after.kernelScope != refreshed.kernelScope {
			menuNotice(out, "FAILED", "Selected packages are not verified after APT; private service was not started.")
			menuField(out, "NEXT ACTION", "Check dpkg --audit and apt-cache policy for selected packages, then recheck installed packages before retrying.")
			if e != nil {
				reason, _ := packageInventoryGuidance(e)
				menuField(out, "Reason", reason)
			}
			return menuPackagePreparation{}
		}
		if selectedTUNArtifactUnverified(selected, after) {
			menuTUNArtifactFailure(out, after)
			return menuPackagePreparation{}
		}
	}
	if needsService {
		original := options
		probeCtx, probeDone := context.WithTimeout(context.Background(), 12*time.Second)
		err := ipsecbackend.NativeProvisionReadiness(probeCtx)
		probeDone()
		if err != nil {
			// A known distro-owned service might already be active or enabled.
			// PREPARE did not authorize stopping it. Ask for a distinct exact
			// service STOP/DISABLE consent or let the operator repair manually.
			// Only a clean *initial* package inventory can enter automatic
			// vendor remediation; partial APT is never treated as a safe takeover.
			if !menuResolveIPsecServiceConflict(input, reader, out, plan.missing == "", err) {
				menuNotice(out, "FAILED", "Private IPsec admission remains blocked. Review the actual preflight reason above; no Link created.")
				return menuPackagePreparation{}
			}
		}
		provisionCtx, done := context.WithTimeout(context.Background(), 75*time.Second)
		err = ipsecbackend.ProvisionNativeExclusive(provisionCtx)
		done()
		if err != nil {
			menuNotice(out, "FAILED", "STL-private service publication/start is incomplete or uncertain. Preserve protected artifacts for diagnosis; no Link created.")
			return menuPackagePreparation{}
		}
		// Rebuild registration and require actual admitted runtime; provision
		// success is not itself proof of a ready backend.
		options, err = menuIPsecSelectedRuntime(nil, assembleRuntimeOptionsForBackend)
		if err != nil {
			menuGuidedCreateRuntimeFailure(out, domain.BackendIPsec, err)
			menuNotice(out, "FAILED", "Cannot verify IPsec after service preparation; reconcile the actual host state before retry.")
			return menuPackagePreparation{}
		}
		verifyCtx, end := context.WithTimeout(context.Background(), 15*time.Second)
		_, err = activeIPsecBackend(verifyCtx, options)
		end()
		if err != nil {
			menuIPsecStaleExecutable(out, err)
			menuNotice(out, "FAILED", "Prepared private service has not passed runtime admission.")
			return menuPackagePreparation{}
		}
		// The selected Create must receive the refreshed admitted backend,
		// not the pre-APT runtime snapshot that lacked strongSwan packages.
		if original != nil {
			*original = *options
		}
	}
	menuNotice(out, "OK", "Selected prerequisites verified; continuing the selected Link operation (Link confirmation is separate).")
	return menuPackagePreparation{canContinue: true, approvedSelectedPlan: true, selected: selected}
}

// Embedded script must not drift from its canonical file. Package-level tests
// also exercise the installer's real shell planner, not a Go copy of it.
func menuEmbeddedInstallerSanity() error {
	if len(canonicalInstaller) == 0 || !bytes.HasPrefix(canonicalInstaller, []byte("#!/usr/bin/env bash\n")) {
		return errors.New("embedded installer identity unavailable")
	}
	return nil
}

// Both machine and terminal callers consume this identical exact APT plan.
// Use a digest instead of oversized argv for a legitimate long dependency plan.
func selectedPackagePrepareArgs(sel tunnelOption, p selectedPackagePreview) []string {
	flag, value := "--expected-apt-plan", p.aptInstall
	if len(p.aptInstall) > 16*1024 {
		flag, value = "--expected-apt-plan-sha256", p.aptDigest
	}
	return append(selectedPackageArgsForKernel("prepare", sel, p.kernelRelease), "--expected-missing", p.missing, flag, value)
}
