package ipsec

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"golang.org/x/sys/unix"
)

// A harmless systemd LOAD=not-found placeholder can be left by an earlier
// metadata lookup. It is not the same as a loaded/foreign service. Exact
// protected disk identities and the effective pre-start unit are still
// independently verified before ANY service publication or activation.
func nativeProvisionInventoryUnoccupied(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	if len(raw) > 1024 || raw[len(raw)-1] != '\n' || strings.Count(string(raw), "\n") != 1 {
		return false
	}
	for _, b := range raw {
		if b != '\n' && (b < 0x20 || b > 0x7e) {
			return false
		}
	}
	parts := strings.Fields(string(raw))
	return len(parts) >= 5 && parts[0] == "simple-tun-link-ipsec.service" &&
		parts[1] == "not-found" && parts[2] == "inactive" && parts[3] == "dead"
}

// NativeProvisionReadiness is a restrictive, read-only eligibility check.
// Operational callers require fresh selected menu or machine consent, and
// the producer repeats the same check under the installed maintenance lock.
// It never changes foreign strongSwan process/service/policy identity.
func NativeProvisionReadiness(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return errors.New("root systemd host inspection unavailable")
	}
	if err := verifyTrustedNativeExecutable(nativeStrongSwanExecutable, nativeStrongSwanExecutable); err != nil {
		return errors.New("root-owned strongSwan executable not verified")
	}
	if InspectNativeExclusiveConfig() != NativeConfigMissing ||
		InspectNativeExclusiveConfigOrigin() != NativeOriginMissing ||
		InspectNativeExclusiveServiceUnit() != NativeServiceUnitMissing ||
		InspectNativeExclusiveServiceUnitOrigin() != NativeOriginMissing {
		return errors.New("STL private IPsec publication already exists or is uncertain; never adopt/replace")
	}
	// Refuse an already listed same-name systemd service including stale
	// loaded/generator/transient state. The backend's runtime ownership
	// admission independently rejects unapproved effective unit overrides.
	r := nativeSystemdRunner{Timeout: 4 * time.Second}
	listed, e := r.RunBounded(ctx, CaptureLimits{Stdout: 16 << 10, Stderr: 1024},
		nativeSystemctlBinary, "--system", "--no-pager", "--no-legend", "--plain", "--full",
		"--all", "--type=service", "list-units", "simple-tun-link-ipsec.servic?")
	if e != nil || len(listed.Stderr) != 0 || !nativeProvisionInventoryUnoccupied(listed.Stdout) {
		return errors.New("native systemd loaded identity unavailable or occupied")
	}
	if err := verifyNoForeignStrongSwanProcess(0); err != nil {
		return errors.New("foreign strongSwan process present or unverified")
	}
	if err := nativeIKEPortsVacant(); err != nil {
		return errors.New("existing or unverified IKE UDP 500/4500 owner")
	}
	// Native service cannot coexist with an enabled distro service; never
	// stop, disable, mask, adopt, reset or modify such a service automatically.
	for _, vendor := range []string{"strongswan.service", "strongswan-starter.service", "charon-systemd.service", "ipsec.service"} {
		active, e := readNativeVendorUnitState(ctx, "is-active", vendor)
		if e != nil || active != "inactive" && active != "unknown" {
			return errors.New("vendor strongSwan service active or ambiguous")
		}
		enabled, e := readNativeVendorUnitState(ctx, "is-enabled", vendor)
		if e != nil || enabled != "disabled" && enabled != "masked" && enabled != "not-found" {
			return errors.New("vendor strongSwan service enabled or ambiguous")
		}
	}
	if _, e := os.Lstat(NativeExclusiveVICIPath); e == nil || !errors.Is(e, os.ErrNotExist) {
		return errors.New("private VICI socket already present or cannot be inspected")
	}
	return nil
}

func readNativeVendorUnitState(ctx context.Context, action, name string) (string, error) {
	if ctx == nil || (action != "is-active" && action != "is-enabled") ||
		!strings.HasSuffix(name, ".service") {
		return "", errors.New("invalid native service observation")
	}
	// systemctl is-enabled deliberately exits nonzero for a confirmed
	// disabled/missing vendor unit. The normal bounded runner erases stdout
	// on nonzero exit and cannot establish safe negative evidence.
	// Capture bounded stdout, independently validate exit status, and reject
	// stderr/unknown content. Never infer absence from generic command error.
	bound, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out := &privateCapture{max: 128}
	errOut := &privateCapture{max: 128}
	cmd := exec.CommandContext(bound, nativeSystemctlBinary,
		"--system", "--no-pager", action, name)
	cmd.Env = nativeSystemdFixedEnvironment()
	cmd.Stdout, cmd.Stderr = out, errOut
	runErr := cmd.Run()
	if bound.Err() != nil || out.overflow || errOut.overflow {
		return "", errors.New("unverified systemd state")
	}
	code := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return "", errors.New("unverified systemd exit")
		}
		code = exitErr.ExitCode()
	}
	return interpretNativeVendorUnitState(ctx, action, name, out.output.Bytes(), errOut.output.Bytes(), code, nativeVendorUnitVerifiedMissing)
}

// This narrow test seam keeps the status/absence decision auditable without
// mocking a privileged systemctl binary or changing production command paths.
func interpretNativeVendorUnitState(ctx context.Context, action, name string, stdout, stderr []byte,
	code int, verifyMissing func(context.Context, string) bool,
) (string, error) {
	if (action != "is-active" && action != "is-enabled") || !nativeKnownVendorUnit(name) {
		return "", errors.New("unknown vendor unit identity or operation")
	}
	result, statusErr := parseNativeVendorStatus(action, stdout, stderr, code)
	if statusErr == nil {
		// A canonical not-found/4 result is a systemd status, not independent
		// proof that dormant unit, alias, drop-in and SysV identities are absent.
		if result == "not-found" && (verifyMissing == nil || !verifyMissing(ctx, name)) {
			return "", errors.New("systemd unit state or absence not verified")
		}
		return result, nil
	}
	// Some systemd releases return alternate nonzero codes/diagnostics for
	// absent units. Require independent missing effective/disk identity.
	// A positive or malformed report can NEVER be overridden by this proof.
	if verifyMissing != nil && nativeVendorMissingStatusFallbackEligible(action, name, stdout, stderr, code) &&
		verifyMissing(ctx, name) {
		if action == "is-active" {
			return "unknown", nil
		}
		return "not-found", nil
	}
	return "", errors.New("systemd unit state or absence not verified")
}

// parseNativeVendorStatus is a strict independent interpreter of systemctl's
// printed state AND its expected nonzero exit code. Failure alone cannot prove
// that a foreign unit is disabled or missing.
func parseNativeVendorStatus(action string, stdout, stderr []byte, code int) (string, error) {
	if len(stderr) != 0 {
		return "", errors.New("unverified systemd diagnostic output")
	}
	answer := string(stdout)
	if !strings.HasSuffix(answer, "\n") || strings.Count(answer, "\n") != 1 {
		return "", errors.New("unverified systemd output shape")
	}
	answer = strings.TrimSuffix(answer, "\n")
	switch action {
	case "is-active":
		if (answer == "inactive" && (code == 3 || code == 4)) ||
			(answer == "unknown" && code == 4) {
			return answer, nil
		}
		if answer == "active" && code == 0 {
			return answer, nil
		}
	case "is-enabled":
		if ((answer == "disabled" || answer == "masked") && code == 1) ||
			(answer == "not-found" && code == 4) {
			return answer, nil
		}
		if answer == "enabled" && code == 0 {
			return answer, nil
		}
	}
	return "", errors.New("unrecognized systemd status/exit combination")
}

// nativeIKEPortsVacant reads only namespace-local kernel socket inventories;
// listening on test ports as a preflight would itself race/mutate the host.
func nativeIKEPortsVacant() error {
	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		f, e := os.Open(path)
		if e != nil {
			return errors.New("cannot inspect IKE UDP inventory")
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), 4<<20)
		if !scanner.Scan() {
			f.Close()
			return errors.New("empty IKE UDP inventory")
		}
		seen := 0
		for scanner.Scan() {
			seen++
			if seen > 8192 {
				f.Close()
				return errors.New("IKE UDP inventory too large")
			}
			cols := strings.Fields(scanner.Text())
			if len(cols) < 10 {
				f.Close()
				return errors.New("malformed IKE UDP inventory")
			}
			addr := cols[1]
			sep := strings.LastIndexByte(addr, ':')
			if sep < 0 || len(addr)-sep-1 != 4 {
				f.Close()
				return errors.New("malformed IKE UDP endpoint")
			}
			if strings.EqualFold(addr[sep+1:], "01F4") || strings.EqualFold(addr[sep+1:], "1194") {
				f.Close()
				return errors.New("IKE UDP port already occupied")
			}
		}
		err := scanner.Err()
		if closeErr := f.Close(); closeErr != nil || err != nil {
			return errors.New("IKE UDP inventory incomplete")
		}
	}
	return nil
}

// publishNativeBootEdgeAt adds only the exact canonical root-owned
// multi-user.target.wants reference. It cannot overwrite any existing edge.
// A foreign directory, symlink, unexpected unit or partial fsync fails closed.
func publishNativeBootEdgeAt(root string, owner uint32) error {
	chain, err := openNativeUnitChain(root, owner)
	if err != nil {
		return errNativePublicationUnknown
	}
	defer chain.close()
	dir := chain.parent()
	const wantsName = "multi-user.target.wants"
	wants, err := unix.Openat(dir, wantsName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		if err = unix.Mkdirat(dir, wantsName, 0o755); err != nil {
			return errNativePublicationUnknown
		}
		if unix.Fsync(dir) != nil {
			return errNativePublicationPending
		}
		wants, err = unix.Openat(dir, wantsName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return errNativePublicationConflict
	}
	defer unix.Close(wants)
	if !trustedNativeDirectory(wants, owner, false) || !trustedNativeUnitChain(chain, owner) {
		return errNativePublicationConflict
	}
	if err := nativeMustBeAbsent(wants, nativeUnitName); err != nil {
		return err
	}
	if err := unix.Symlinkat(NativeExclusiveServiceUnitPath, wants, nativeUnitName); err != nil {
		return errNativePublicationPending
	}
	if unix.Fsync(wants) != nil {
		return errNativePublicationPending
	}
	if !trustedNativeBootEnablementAt(root, owner) {
		return errNativePublicationPending
	}
	return nil
}

// NativeProvisionStage distinguishes a denied preflight from a publication
// or transition that may have left owned evidence. It does not expose
// arbitrary host or systemd diagnostics to machine consumers.
type NativeProvisionStage string

const (
	NativeProvisionGate      NativeProvisionStage = "gate"
	NativeProvisionPreflight NativeProvisionStage = "preflight"
	NativeProvisionConfig    NativeProvisionStage = "config"
	NativeProvisionUnit      NativeProvisionStage = "unit"
	NativeProvisionReload    NativeProvisionStage = "reload"
	NativeProvisionPreStart  NativeProvisionStage = "pre_start"
	NativeProvisionStart     NativeProvisionStage = "start"
	NativeProvisionAdmission NativeProvisionStage = "admission"
	NativeProvisionBoot      NativeProvisionStage = "boot_enablement"
	NativeProvisionFinal     NativeProvisionStage = "final_admission"
)

type NativeProvisionError struct {
	Stage NativeProvisionStage
	cause error
}

func (e *NativeProvisionError) Error() string { return e.cause.Error() }
func (e *NativeProvisionError) Unwrap() error { return e.cause }

func nativeProvisionFailure(stage NativeProvisionStage, cause error) error {
	return &NativeProvisionError{Stage: stage, cause: cause}
}

// ProvisionNativeExclusive is deliberately narrow: fresh source files are
// published using the ALREADY reviewed protected, no-replace receipt writers,
// then a single verified native service is started. It NEVER installs packages,
// stops/changes a distro service, blindly rekeys, or adopts existing state.
// Any ambiguous publication/startup keeps exact on-disk evidence for manual
// reconciliation rather than deleting a possibly foreign object.
func ProvisionNativeExclusive(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return nativeProvisionFailure(NativeProvisionGate, errors.New("native IPsec provision requires root"))
	}
	release, err := maintenance.NewInstalledGate().AcquireExclusive(ctx)
	if err != nil {
		return nativeProvisionFailure(NativeProvisionGate, errors.New("exclusive installed STL ownership gate unavailable"))
	}
	defer release()
	if err := NativeProvisionReadiness(ctx); err != nil {
		return nativeProvisionFailure(NativeProvisionPreflight, err)
	}
	if err := ctx.Err(); err != nil {
		return nativeProvisionFailure(NativeProvisionPreflight, err)
	}
	if err := publishNativeConfigAt("/", 0, nativePublishHooks{}); err != nil {
		return nativeProvisionFailure(NativeProvisionConfig, fmt.Errorf("IPsec configuration publication did not complete: %w; inspect private evidence before retry", err))
	}
	if err := publishNativeUnitAt("/", 0, nativeUnitPublishHooks{}); err != nil {
		return nativeProvisionFailure(NativeProvisionUnit, fmt.Errorf("IPsec unit publication incomplete: %w; private config remains for owner reconciliation", err))
	}
	runner := nativeSystemdRunner{Timeout: 25 * time.Second}
	transition := func(action string) error {
		args := []string{"--system", "--no-pager", action}
		if action == "start" {
			args = append(args, nativeServiceName)
		}
		result, e := runner.RunBounded(ctx, CaptureLimits{Stdout: 1024, Stderr: 1024}, nativeSystemctlBinary, args...)
		clear(result.Stdout)
		clear(result.Stderr)
		if e != nil {
			return errors.New("native IPsec systemd transition incomplete; inspect source and loaded daemon before retry")
		}
		return nil
	}
	if err := transition("daemon-reload"); err != nil {
		return nativeProvisionFailure(NativeProvisionReload, err)
	}
	// Attest the EFFECTIVE loaded unit and all executable directives BEFORE
	// starting anything. A dormant foreign drop-in/generator can become
	// effective when daemon-reload discovers our just-published unit.
	admission := NewNativeRuntimeAdmission()
	if err := admission.attestPreStartUnit(ctx); err != nil {
		return nativeProvisionFailure(NativeProvisionPreStart, fmt.Errorf("native IPsec PRE-START admission denied (unit not started; boot edge not enabled): %w", err))
	}
	if err := transition("start"); err != nil {
		return nativeProvisionFailure(NativeProvisionStart, err)
	}
	// First prove actual process, socket and foreign-owner exclusion.
	// Do not create any boot activation edge for an unverified first start.
	if err := admission.Authorize(ctx); err != nil {
		return nativeProvisionFailure(NativeProvisionAdmission, errors.New("native IPsec first start remains unverified; boot edge NOT enabled; manual reconciliation required"))
	}
	if err := publishNativeBootEdgeAt("/", 0); err != nil {
		return nativeProvisionFailure(NativeProvisionBoot, fmt.Errorf("IPsec boot enablement incomplete: %w; published files retained for reconciliation", err))
	}
	if err := admission.Authorize(ctx); err != nil {
		return nativeProvisionFailure(NativeProvisionFinal, errors.New("native IPsec boot-edge final attestation failed; reconcile retained private artifacts before further activation"))
	}
	return nil
}
