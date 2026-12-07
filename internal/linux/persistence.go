package linux

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/state"
	"golang.org/x/sys/unix"
)

const (
	managedSystemdMarker   = "# Managed by simple-tun-link; do not edit manually."
	restoreSystemdUnitName = "simple-tun-link-restore.service"
)

type SystemdPersistence struct {
	Runner          Runner
	UnitDir         string
	SystemctlBinary string
	// VerifyExecutable is an isolated unit-test seam. Production uses strict
	// root-owned executable/path verification before any unit side effects.
	VerifyExecutable func(string) error
	// VerifyUnitPath is an isolated, non-production test seam. Production uses
	// VerifyTrustedSystemdUnitPath and never accepts writable unit identities.
	VerifyUnitPath func(string) error
	// The following unexported seams exercise filesystem failure paths after
	// rename in isolated tests; ordinary production instances leave them nil.
	afterUnitPublish    func() error
	beforeUnitMutation  func(string)
	afterUnitTransition func(string)
	syncUnitDirectory   func(string) error
	restoreAfterFailure func(string, string, []byte, bool) error
	// Isolated tests simulate trusted root-owned units via VerifyUnitPath;
	// only targeted systemctl Runner tests opt back into effective inspection.
	forceEffectiveInspectionForTest bool
}

// unitPublicationError distinguishes an error before the atomic rename from
// one after the desired unit content was published. An uncertain publication
// must not be compensated like an unchanged filesystem transaction.
type unitPublicationError struct {
	cause error
	// This is the inode opened by STL for publication. When it is nil,
	// successful publication of an STL-owned canonical inode is NOT proven,
	// so automatic compensation must leave any independent canonical file
	// untouched even if its bytes happen to be identical.
	publishedIdentity os.FileInfo
	// Generated, STL-owned recovery path only; arbitrary failing subprocess
	// output and error details must not leak through the public error.
	recoveryPath string
}

func (e *unitPublicationError) Error() string {
	if e.recoveryPath != "" {
		return fmt.Sprintf("systemd unit publication incomplete; protected recovery material retained at %q", e.recoveryPath)
	}
	return "systemd unit publication completed but subsequent durability step failed"
}
func (e *unitPublicationError) Unwrap() error { return e.cause }

// EnsureRestore installs/updates STL's single restore unit and enables it for
// future boots. It deliberately never uses --now, start, or restart, so adding
// persistence cannot mutate live Link state.
func (p SystemdPersistence) EnsureRestore(ctx context.Context, stlExecutable string) (undo func(context.Context) error, changed bool, resultErr error) {
	// Record one durable receipt for the entire persistence mutation,
	// including internal compensation. Admission alone is read-only with
	// respect to the restore unit and its enablement. No host effect may
	// cross this boundary unless the receipt begin succeeded.
	var finish func(bool) error
	dispatched := false
	prepare := func() error {
		if finish != nil {
			return nil
		}
		done, err := state.BeginLocalEffect(ctx, "restore_persistence")
		if err != nil {
			return err
		}
		finish = done
		return nil
	}
	defer func() {
		if p := recover(); p != nil {
			panic(p) // Never publish completion for an interrupted call.
		}
		if finish != nil {
			resultErr = state.CompleteLocalEffect(finish, resultErr, resultErr == nil || !dispatched)
		}
	}()

	if p.Runner == nil {
		return nil, false, fmt.Errorf("systemd runner is required")
	}
	content, err := renderRestoreSystemdUnit(stlExecutable)
	if err != nil {
		return nil, false, err
	}
	if !p.trustsRestoreUnitContent([]byte(content)) {
		return nil, false, classifyRestoreFailure(RestoreExecutableUntrusted,
			fmt.Errorf("restore unit does not match the exact supported canonical template and installed executable"))
	}
	verify := p.VerifyExecutable
	if verify == nil {
		verify = VerifyTrustedSTLExecutable
	}
	if err := verify(stlExecutable); err != nil {
		return nil, false, classifyRestoreFailure(RestoreExecutableUntrusted, fmt.Errorf("refusing unsafe STL restore executable: %w", err))
	}
	unitDir := p.UnitDir
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	path := filepath.Join(unitDir, restoreSystemdUnitName)
	if err := p.verifyUnitDirectoryForCreate(unitDir); err != nil {
		return nil, false, classifyRestoreFailure(RestoreUnitPathUntrusted, fmt.Errorf("unsafe systemd restore unit directory: %w", err))
	}
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return nil, false, classifyRestoreFailure(RestoreUnitPathUntrusted, fmt.Errorf("create systemd unit directory: %w", err))
	}
	if err := p.verifyUnitPath(path); err != nil {
		return nil, false, classifyRestoreFailure(RestoreUnitPathUntrusted, fmt.Errorf("unsafe systemd restore unit identity: %w", err))
	}

	prior, priorIdentity, readErr := readPinnedRegularUnit(path)
	// Keep the original unit allocated while it is used to authorize an
	// exchange across systemctl and filesystem transitions. The published
	// inode remains pinned if an Undo closure is returned.
	publishedIdentity := priorIdentity
	keepPublishedPin := false
	defer func() {
		if publishedIdentity != priorIdentity {
			closePinnedUnit(priorIdentity)
		}
		if !keepPublishedPin {
			closePinnedUnit(publishedIdentity)
		}
	}()
	existed := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, false, classifyRestoreFailure(RestoreUnitPathUntrusted, fmt.Errorf("read systemd unit: %w", readErr))
	}
	if existed {
		if !p.trustsRestoreUnitContent(prior) {
			return nil, false, classifyRestoreFailure(RestoreUnitConflict, fmt.Errorf("refusing to overwrite noncanonical or non-STL systemd unit %q", restoreSystemdUnitName))
		}
		if err := p.guardExactPublishedUnit(path, prior); err != nil {
			return nil, false, classifyRestoreFailure(RestoreUnitPathUntrusted, fmt.Errorf("refusing unverified STL unit identity: %w", err))
		}
	}

	systemctl := p.SystemctlBinary
	if systemctl == "" {
		systemctl = "systemctl"
	}
	if existed {
		if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
			return nil, false, classifyRestoreFailure(RestoreUnitConflict,
				fmt.Errorf("refusing to adopt noncanonical effective systemd restore unit: %w", err))
		}
	}
	wasEnabled, err := p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
	if err != nil {
		return nil, false, classifyRestoreFailure(RestoreEnablementUnknown, err)
	}
	// An enabled identity without our owned file is ambiguous. Refuse to take it
	// over instead of assuming that STL owns systemd's enablement symlinks.
	if !existed && wasEnabled {
		return nil, false, classifyRestoreFailure(RestoreUnitConflict, fmt.Errorf("refusing to take over enabled systemd unit %q without an STL-owned unit file", restoreSystemdUnitName))
	}
	if !existed {
		// No canonical file is not proof of an empty effective service:
		// vendor/runtime/prefix-wide drop-ins can still be manager-loaded.
		if err := p.verifyAbsentEffectiveRestoreUnit(ctx, systemctl); err != nil {
			return nil, false, classifyRestoreFailure(RestoreUnitConflict,
				fmt.Errorf("refusing to adopt missing unit with unverified effective identity: %w", err))
		}
	}

	if existed {
		if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
			return nil, false, classifyRestoreFailure(RestoreUnitConflict,
				fmt.Errorf("systemd effective unit changed during enablement inspection: %w", err))
		}
	}
	fileChanged := !existed || string(prior) != content
	// Start with the inspected original identity; publication may replace it.
	if fileChanged {
		if err := prepare(); err != nil {
			return nil, false, err
		}
		// The systemctl inspection may have allowed an administrator to
		// replace the existing unit. Never overwrite a changed identity.
		if existed {
			if err := p.guardExactPublishedUnit(path, prior); err != nil {
				return nil, false, fmt.Errorf("cannot replace changed STL unit: %w", err)
			}
		}
		dispatched = true
		incomingIdentity, err := p.publishOwnedUnit(unitDir, path, []byte(content), prior, existed, priorIdentity)
		if err != nil {
			var publication *unitPublicationError
			if errors.As(err, &publication) {
				publishedIdentity = publication.publishedIdentity
				// Never compensate a merely byte-identical foreign inode.
				// Only the originating STL staging inode is authorized for
				// further destructive operations. Unknown = manual recovery.
				if publication.publishedIdentity == nil {
					return nil, false, fmt.Errorf("systemd unit publication uncertain; no proven STL-origin inode for compensation: %w", err)
				}
				publishedIdentity = publication.publishedIdentity
				// This is not a definitely-uncommitted change: the new unit
				// may already be visible. Verify the exact owned content
				// before attempting to restore the previous identity.
				reconcileErr := p.compensatePublishedUnit(ctx, systemctl, unitDir, path, []byte(content), prior, publishedIdentity, existed, wasEnabled, true, false)
				return nil, false, errors.Join(fmt.Errorf("systemd restore unit publication failed after rename: %w", err), reconcileErr)
			}
			// A conflict during atomic transition is already being preserved
			// for manual reconciliation; a blind compensating overwrite would
			// defeat the ownership guarantee.
			return nil, false, err
		}
		publishedIdentity = incomingIdentity
		if err := p.guardExactPublishedIdentity(path, []byte(content), publishedIdentity); err != nil {
			return nil, false, fmt.Errorf("newly published STL unit lost its originating inode: %w", err)
		}
		if _, err := p.Runner.Run(ctx, systemctl, "daemon-reload"); err != nil {
			repairErr := p.compensatePublishedUnit(ctx, systemctl, unitDir, path, []byte(content), prior, publishedIdentity, existed, wasEnabled, true, false)
			return nil, false, classifyRestoreFailure(RestoreDaemonReloadFailed, errors.Join(fmt.Errorf("systemd daemon-reload: %w", err), repairErr))
		}
	}
	// Especially on first install, previously foreign drop-ins can become
	// effective only after STL publishes the canonical fragment. Refuse
	// enablement until the manager attests the complete fresh configuration.
	if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
		// The still-pinned STL-origin inode may be restored/removed via the
		// EXISTING compensation mechanism. No enable/disable was attempted,
		// so a foreign drop-in is never enabled or disabled by this repair.
		var repairErr error
		if fileChanged {
			repairErr = p.compensatePublishedUnit(ctx, systemctl, unitDir, path,
				[]byte(content), prior, publishedIdentity, existed, wasEnabled, true, false)
		}
		return nil, false, classifyRestoreFailure(RestoreUnitConflict,
			errors.Join(fmt.Errorf("systemd effective unit unverified after restore-unit publication: %w", err), repairErr))
	}

	enabledChanged := false
	if !wasEnabled {
		// For an enable-only transition, capture the baseline here, then
		// repeat the exact identity/effective-unit guard before dispatch.
		if err := prepare(); err != nil {
			return nil, false, err
		}
		if err := p.guardExactPublishedIdentity(path, []byte(content), publishedIdentity); err != nil {
			return nil, false, fmt.Errorf("cannot enable changed STL unit identity: %w", err)
		}
		if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
			var repairErr error
			if fileChanged {
				repairErr = p.compensatePublishedUnit(ctx, systemctl, unitDir, path,
					[]byte(content), prior, publishedIdentity, existed, wasEnabled, true, false)
			}
			return nil, false, errors.Join(fmt.Errorf("refusing to enable changed effective systemd unit: %w", err), repairErr)
		}
		dispatched = true
		_, enableErr := p.Runner.Run(ctx, systemctl, "enable", restoreSystemdUnitName)
		if enableErr == nil {
			var durable bool
			durable, enableErr = p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
			if enableErr == nil && !durable {
				enableErr = fmt.Errorf("systemd restore unit is not durably enabled")
			}
		}
		if enableErr != nil {
			repairErr := p.compensatePublishedUnit(ctx, systemctl, unitDir, path, []byte(content), prior, publishedIdentity, existed, wasEnabled, fileChanged, true)
			return nil, false, classifyRestoreFailure(RestoreEnableFailed, errors.Join(fmt.Errorf("enable STL systemd unit: %w", enableErr), repairErr))
		}
		enabledChanged = true
	}
	if err := p.guardExactPublishedIdentity(path, []byte(content), publishedIdentity); err != nil {
		return nil, false, fmt.Errorf("cannot verify owned STL restore unit after activation: %w", err)
	}
	if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
		return nil, false, fmt.Errorf("systemd effective configuration changed after activation; manual reconciliation required: %w", err)
	}
	if !fileChanged && !enabledChanged {
		return func(context.Context) error { return nil }, false, nil
	}

	undo = func(undoCtx context.Context) error {
		return p.compensatePublishedUnit(undoCtx, systemctl, unitDir, path, []byte(content), prior, publishedIdentity, existed, wasEnabled, fileChanged, enabledChanged)
	}
	keepPublishedPin = true
	return undo, true, nil
}

// compensatePublishedUnit is the single ownership-aware compensation path
// for post-rename durability errors, daemon-reload/enable failures, and the
// rollback closure returned to Engine. Every destructive action is gated by
// the exact STL-owned contents published by this operation.
func (p SystemdPersistence) compensatePublishedUnit(ctx context.Context, systemctl, unitDir, path string, published, prior []byte, publishedIdentity os.FileInfo, existed, wasEnabled, fileChanged, enableAttempted bool) error {
	// Prior full-template admission was performed by EnsureRestore before
	// any publication. This low-level compensation gate additionally checks
	// the originating marker; actual authority is its pinned inode and exact
	// bytes, not the public marker alone.
	if existed && !hasSTLUnitMarker(prior) {
		return fmt.Errorf("systemd unit compensation incomplete: prior unit marker is absent")
	}
	// For Engine rollback, keep its already-bounded cleanup budget. For a
	// canceled original caller (such as a timed-out daemon-reload), grant a
	// fresh bounded window for owned compensation.
	repairBase := ctx
	if ctx.Err() != nil {
		repairBase = context.WithoutCancel(ctx)
	}
	repairCtx, cancel := context.WithTimeout(repairBase, 30*time.Second)
	defer cancel()
	if err := repairCtx.Err(); err != nil {
		return fmt.Errorf("systemd unit compensation incomplete: %w", err)
	}
	if err := p.guardExactPublishedIdentity(path, published, publishedIdentity); err != nil {
		return fmt.Errorf("systemd unit compensation uncertain: %w", err)
	}

	// A failed enable may have created an enablement symlink before returning
	// an error. Only disable after verifying this operation's exact owned
	// unit; never disable an ambiguous identity if unit ownership changed.
	if enableAttempted && !wasEnabled {
		// A failed/partial enable can install foreign effective drop-ins
		// without changing the STL-origin main-file inode. Never disable
		// the now-foreign service based on the earlier admission alone.
		if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
			return fmt.Errorf("systemd unit compensation uncertain: refusing disable of changed effective unit: %w", err)
		}
		if err := p.guardExactPublishedIdentity(path, published, publishedIdentity); err != nil {
			return fmt.Errorf("systemd unit compensation uncertain before disable: %w", err)
		}
		if _, err := p.Runner.Run(repairCtx, systemctl, "disable", restoreSystemdUnitName); err != nil {
			return fmt.Errorf("systemd unit compensation incomplete: disable owned enablement: %w", err)
		}
		if err := p.guardExactPublishedIdentity(path, published, publishedIdentity); err != nil {
			return fmt.Errorf("systemd unit compensation uncertain after disable: %w", err)
		}
		if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
			return fmt.Errorf("systemd unit compensation uncertain after disable: effective unit changed: %w", err)
		}
		enabled, err := p.isEnabled(repairCtx, systemctl, restoreSystemdUnitName)
		if err != nil {
			return fmt.Errorf("systemd unit compensation incomplete: inspect disable outcome: %w", err)
		}
		if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
			return fmt.Errorf("systemd unit compensation uncertain after enablement inspection: %w", err)
		}
		if enabled {
			return fmt.Errorf("systemd unit compensation incomplete: owned unit remains enabled after disable")
		}
	}

	var restoredPin os.FileInfo
	defer func() { closePinnedUnit(restoredPin) }()
	verifyRestoredPrior := func() error {
		if !existed {
			return p.verifyPriorUnit(path, prior, false)
		}
		if restoredPin != nil {
			return p.guardExactPublishedIdentity(path, prior, restoredPin)
		}
		if !fileChanged {
			return p.guardExactPublishedIdentity(path, prior, publishedIdentity)
		}
		// The test-only restoreAfterFailure seam cannot return provenance.
		// Its exact-content check still detects a dishonest no-op restore.
		return p.verifyPriorUnit(path, prior, true)
	}
	if fileChanged {
		// Re-read after external systemctl work, immediately before replacing
		// or deleting the operation's published file.
		if err := p.guardExactPublishedIdentity(path, published, publishedIdentity); err != nil {
			return fmt.Errorf("systemd unit compensation uncertain before file restoration: %w", err)
		}
		var restoreErr error
		restoredPin, restoreErr = p.restorePublishedUnitWithSeam(unitDir, path, published, prior, existed, publishedIdentity)
		if restoreErr != nil {
			return fmt.Errorf("systemd unit compensation incomplete: %w", restoreErr)
		}
		// A successful write alone is not proof that the exact restored inode
		// survived; keep its descriptor through external systemctl operations.
		if err := verifyRestoredPrior(); err != nil {
			return fmt.Errorf("systemd unit compensation incomplete: %w", err)
		}
	}
	// The originating inode check permits file restoration, not arbitrary
	// systemctl effects. Before reload, inspect the manager's current unit
	// and refuse foreign drop-ins even if our file was safely restored.
	if err := p.verifyCompensationReloadSafe(repairCtx, systemctl, path, fileChanged); err != nil {
		return fmt.Errorf("systemd unit compensation uncertain: refusing reload of changed effective unit: %w", err)
	}
	if _, err := p.Runner.Run(repairCtx, systemctl, "daemon-reload"); err != nil {
		return fmt.Errorf("systemd unit compensation incomplete: daemon-reload failed: %w", err)
	}
	if err := verifyRestoredPrior(); err != nil {
		return fmt.Errorf("systemd unit compensation incomplete after daemon-reload: %w", err)
	}
	verifyRestoredEffective := func() error {
		if existed {
			return p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path)
		}
		return p.verifyAbsentEffectiveRestoreUnit(repairCtx, systemctl)
	}
	if err := verifyRestoredEffective(); err != nil {
		return fmt.Errorf("systemd unit compensation uncertain after reload: effective unit changed: %w", err)
	}
	enabled, err := p.isEnabled(repairCtx, systemctl, restoreSystemdUnitName)
	if err != nil {
		return fmt.Errorf("systemd unit compensation incomplete: inspect enablement: %w", err)
	}
	if err := verifyRestoredEffective(); err != nil {
		return fmt.Errorf("systemd unit compensation uncertain after enablement inspection: %w", err)
	}
	if enabled != wasEnabled {
		return fmt.Errorf("systemd unit compensation incomplete: prior enablement was not preserved")
	}
	return nil
}

func (p SystemdPersistence) restorePublishedUnitWithSeam(dir, path string, published, prior []byte, existed bool, publishedIdentity os.FileInfo) (os.FileInfo, error) {
	if p.restoreAfterFailure != nil {
		// A deterministic test seam for incomplete or dishonest restoration.
		// Production uses the atomic guarded restore path below.
		return nil, p.restoreAfterFailure(dir, path, prior, existed)
	}
	restored, err := p.restorePublishedUnit(dir, path, published, prior, existed, publishedIdentity)
	if err != nil {
		var publication *unitPublicationError
		if errors.As(err, &publication) {
			closePinnedUnit(publication.publishedIdentity)
		}
	}
	return restored, err
}

// guardExactPublishedUnit is an internal pinned-byte/path guard for an
// already admitted unit or an operation's originating publication. It does
// not independently admit foreign systemd text: EnsureRestore,
// IsRestoreInstalled and RemoveRestore require full canonical-unit admission
// before authorizing any effect.
func (p SystemdPersistence) guardExactPublishedUnit(path string, expected []byte) error {
	if err := p.verifyUnitPath(path); err != nil {
		return fmt.Errorf("untrusted privileged systemd unit path: %w", err)
	}
	current, opened, err := readRegularUnit(path)
	if err != nil {
		return fmt.Errorf("cannot safely inspect unit contents: %w", err)
	}
	// Validate ownership on the actual opened inode as well as the earlier
	// path identity. An in-place chmod/chown between Lstat and open must not
	// elevate an untrusted unit with otherwise identical contents.
	if p.VerifyUnitPath == nil {
		if err := protectedRootOwnership(opened); err != nil {
			return fmt.Errorf("opened systemd unit lost trusted root ownership: %w", err)
		}
	}
	if !hasSTLUnitMarker(current) || !bytes.Equal(current, expected) {
		return fmt.Errorf("current unit is not the exact marker-bearing content inspected by this operation")
	}
	return nil
}

// guardExactPublishedIdentity requires root/trust, exact bytes and the
// actual originating inode. A second administrator can install byte-identical
// STL-marked text; neither the text nor its marker confers ownership.
func (p SystemdPersistence) guardExactPublishedIdentity(path string, expected []byte, original os.FileInfo) error {
	if original == nil {
		return fmt.Errorf("%w: original published inode identity is unavailable", errUnitIdentityConflict)
	}
	opened, err := p.exactUnitIdentity(path, expected)
	if err != nil {
		return err
	}
	if !sameUnitFile(opened, original) {
		return fmt.Errorf("%w: canonical inode differs from STL's original published inode", errUnitIdentityConflict)
	}
	return nil
}

func (p SystemdPersistence) verifyPriorUnit(path string, prior []byte, existed bool) error {
	if !existed {
		_, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("newly created STL unit is not proven absent")
	}
	// A successful filesystem write alone is not proof that the prior
	// privileged unit was safely restored. Recheck ownership, regular-file
	// type and exact contents with the bounded descriptor reader.
	if err := p.guardExactPublishedUnit(path, prior); err != nil {
		return fmt.Errorf("prior STL-owned contents do not match or identity is untrusted: %w", err)
	}
	return nil
}

// ObserveRestorePersistence is a read-only baseline of exact trusted unit
// contents and enablement. No arbitrary file identity is admitted; a
// different inode with identical trusted bytes is not deletion authority.
func (p SystemdPersistence) ObserveRestorePersistence(ctx context.Context) (string, error) {
	if p.Runner == nil {
		return "", fmt.Errorf("systemd runner is required")
	}
	dir := p.UnitDir
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	path := filepath.Join(dir, restoreSystemdUnitName)
	ctl := p.SystemctlBinary
	if ctl == "" {
		ctl = "systemctl"
	}
	if err := p.verifyUnitPath(path); err != nil {
		return "", err
	}
	content, identity, err := readPinnedRegularUnit(path)
	defer closePinnedUnit(identity)
	present := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	verify := func() error {
		if !present {
			if err := p.verifyPriorUnit(path, nil, false); err != nil {
				return err
			}
			return p.verifyAbsentEffectiveRestoreUnit(ctx, ctl)
		}
		if !p.trustsRestoreUnitContent(content) {
			return fmt.Errorf("noncanonical restore unit")
		}
		if err := p.guardExactPublishedIdentity(path, content, identity); err != nil {
			return err
		}
		return p.verifyEffectiveRestoreUnit(ctx, ctl, path)
	}
	if err := verify(); err != nil {
		return "", err
	}
	enabled, err := p.isEnabled(ctx, ctl, restoreSystemdUnitName)
	if err != nil {
		return "", err
	}
	if !present && enabled {
		return "", fmt.Errorf("enabled identity without owned restore unit")
	}
	if err := verify(); err != nil {
		return "", err
	}
	sum := sha256.New()
	fmt.Fprintf(sum, "present=%t;enabled=%t\n", present, enabled)
	sum.Write(content)
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// IsRestoreInstalled safely distinguishes a fresh host from missing desired
// state on a host whose restore unit is already installed. A foreign unit or
// enabled identity without a proven owned file is never treated as absent.
func (p SystemdPersistence) IsRestoreInstalled(ctx context.Context) (bool, error) {
	if p.Runner == nil {
		return false, fmt.Errorf("systemd runner is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	unitDir := p.UnitDir
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	unitPath := filepath.Join(unitDir, restoreSystemdUnitName)
	content, _, err := readRegularUnit(unitPath)
	if err == nil {
		if !p.trustsRestoreUnitContent(content) {
			return false, fmt.Errorf("unowned or noncanonical systemd restore unit identity")
		}
		if err := p.guardExactPublishedUnit(unitPath, content); err != nil {
			return false, fmt.Errorf("unverified systemd restore unit identity: %w", err)
		}
		systemctl := p.SystemctlBinary
		if systemctl == "" {
			systemctl = "systemctl"
		}
		if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, unitPath); err != nil {
			return false, fmt.Errorf("untrusted effective systemd restore unit: %w", err)
		}
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("inspect restore unit: %w", err)
	}
	if err := p.verifyUnitPath(unitPath); err != nil {
		return false, fmt.Errorf("cannot trust missing restore unit directory identity: %w", err)
	}
	systemctl := p.SystemctlBinary
	if systemctl == "" {
		systemctl = "systemctl"
	}
	enabled, err := p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
	if err != nil {
		return false, err
	}
	if enabled {
		return false, fmt.Errorf("enabled systemd restore identity lacks an STL-owned unit")
	}
	if err := p.verifyAbsentEffectiveRestoreUnit(ctx, systemctl); err != nil {
		return false, fmt.Errorf("missing restore unit effective identity unverified: %w", err)
	}
	return false, nil
}

// RemoveRestore disables and removes only STL's owned restore unit. Failures
// preserve or restore the prior owned file/enabled state where possible.
func (p SystemdPersistence) RemoveRestore(ctx context.Context) error {
	if p.Runner == nil {
		return fmt.Errorf("systemd runner is required")
	}
	unitDir := p.UnitDir
	if unitDir == "" {
		unitDir = "/etc/systemd/system"
	}
	path := filepath.Join(unitDir, restoreSystemdUnitName)
	prior, priorIdentity, err := readPinnedRegularUnit(path)
	defer closePinnedUnit(priorIdentity)
	systemctl := p.SystemctlBinary
	if systemctl == "" {
		systemctl = "systemctl"
	}
	if errors.Is(err, os.ErrNotExist) {
		// A missing canonical unit in an untrusted directory chain does
		// not prove a safe missing identity.
		if err := p.verifyUnitPath(path); err != nil {
			return fmt.Errorf("cannot trust missing restore unit directory identity: %w", err)
		}
		// The unit file being absent alone does not prove its systemd
		// enablement links are absent. Never disable a foreign identity.
		enabled, inspectErr := p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
		if inspectErr != nil {
			return fmt.Errorf("cannot verify absent STL restore unit identity: %w", inspectErr)
		}
		if enabled {
			return fmt.Errorf("refusing to claim complete cleanup: enabled systemd restore identity lacks an STL-owned unit")
		}
		if err := p.verifyAbsentEffectiveRestoreUnit(ctx, systemctl); err != nil {
			return fmt.Errorf("refusing missing unit with unverified manager configuration: %w", err)
		}
		if err := p.verifyPriorUnit(path, nil, false); err != nil {
			return fmt.Errorf("cannot verify missing restore unit still absent: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read systemd unit: %w", err)
	}
	if !p.trustsRestoreUnitContent(prior) {
		return fmt.Errorf("refusing to remove noncanonical or non-STL systemd unit %q", restoreSystemdUnitName)
	}
	if err := p.guardExactPublishedIdentity(path, prior, priorIdentity); err != nil {
		return fmt.Errorf("refusing to remove unverified owned unit: %w", err)
	}
	if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
		return fmt.Errorf("refusing to retire foreign/stale effective systemd unit: %w", err)
	}

	wasEnabled, err := p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
	if err != nil {
		return err
	}
	if err := p.guardExactPublishedIdentity(path, prior, priorIdentity); err != nil {
		return fmt.Errorf("unit identity changed during systemd enablement inspection; refusing disable: %w", err)
	}
	if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
		return fmt.Errorf("effective systemd unit changed before disable; refusing retirement: %w", err)
	}
	if wasEnabled {
		if _, err := p.Runner.Run(ctx, systemctl, "disable", restoreSystemdUnitName); err != nil {
			// If a different effective configuration appeared during the
			// external call, do not automatically re-enable that foreign unit.
			if inspectErr := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); inspectErr != nil {
				return errors.Join(fmt.Errorf("disable STL systemd unit: %w", err),
					fmt.Errorf("effect after foreign systemd mutation is uncertain: %w", inspectErr))
			}
			repairErr := p.compensateRemovedUnit(ctx, systemctl, unitDir, path, prior, priorIdentity, wasEnabled)
			return errors.Join(fmt.Errorf("disable STL systemd unit: %w", err), repairErr)
		}
		// A successful systemctl exit is not proof of durable disablement.
		// Refuse to delete this owned unit if enablement cannot be observed.
		enabled, inspectErr := p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
		if inspectErr != nil || enabled {
			reason := errors.New("owned restore unit remains enabled after disable")
			if inspectErr != nil {
				reason = fmt.Errorf("owned restore-unit disablement inspection failed: %w", inspectErr)
			}
			repairErr := p.compensateRemovedUnit(ctx, systemctl, unitDir, path, prior, priorIdentity, wasEnabled)
			return errors.Join(reason, repairErr)
		}
	}
	if err := p.guardExactPublishedIdentity(path, prior, priorIdentity); err != nil {
		return fmt.Errorf("STL unit identity changed before owned removal; cleanup incomplete: %w", err)
	}
	if err := p.verifyEffectiveRestoreUnit(ctx, systemctl, path); err != nil {
		return fmt.Errorf("effective systemd unit changed before filesystem retirement; cleanup incomplete: %w", err)
	}
	if err := p.retireOwnedUnit(unitDir, path, prior, "delete", priorIdentity); err != nil {
		// Guarded compensation is safe even after an identity conflict:
		// it refuses foreign canonical files, but it can exclusively
		// reinstate the previous owned unit if the canonical path is absent.
		// Never discard foreign recovery material retained by retirement.
		restoreErr := p.compensateRemovedUnit(ctx, systemctl, unitDir, path, prior, priorIdentity, wasEnabled)
		return errors.Join(fmt.Errorf("remove STL systemd unit: %w", err), restoreErr)
	}
	if _, err := p.Runner.Run(ctx, systemctl, "daemon-reload"); err != nil {
		restoreErr := p.compensateRemovedUnit(ctx, systemctl, unitDir, path, prior, priorIdentity, wasEnabled)
		return errors.Join(fmt.Errorf("systemd daemon-reload after remove: %w", err), restoreErr)
	}
	if err := p.verifyPriorUnit(path, nil, false); err != nil {
		return fmt.Errorf("STL restore unit cleanup incomplete: unit identity did not remain absent: %w", err)
	}
	stillEnabled, err := p.isEnabled(ctx, systemctl, restoreSystemdUnitName)
	if err != nil {
		return fmt.Errorf("STL restore unit cleanup incomplete: cannot verify disabled identity: %w", err)
	}
	if stillEnabled {
		return fmt.Errorf("STL restore unit cleanup incomplete: unit remains enabled after removal")
	}
	if err := p.verifyAbsentEffectiveRestoreUnit(ctx, systemctl); err != nil {
		return fmt.Errorf("STL restore unit cleanup incomplete: effective manager unit was not proven absent: %w", err)
	}
	return nil
}

// compensateRemovedUnit restores a previously proven-owned file only when
// the current identity is either still exactly prior or absent. An operator's
// independently installed/replaced unit is never overwritten. Restoration
// after deletion uses an exclusive no-replace hardlink publication.
func (p SystemdPersistence) compensateRemovedUnit(ctx context.Context, systemctl, dir, path string, prior []byte, original os.FileInfo, wasEnabled bool) error {
	repairBase := ctx
	if ctx.Err() != nil {
		repairBase = context.WithoutCancel(ctx)
	}
	repairCtx, cancel := context.WithTimeout(repairBase, 30*time.Second)
	defer cancel()
	info, err := os.Lstat(path)
	owned := original
	var recovered os.FileInfo
	defer func() { closePinnedUnit(recovered) }()
	switch {
	case errors.Is(err, os.ErrNotExist):
		recovered, err = p.publishUnitIfAbsent(dir, path, prior, 0o644, "compensate-source-link")
		if err != nil {
			var publication *unitPublicationError
			if errors.As(err, &publication) {
				closePinnedUnit(publication.publishedIdentity)
			}
			return fmt.Errorf("STL unit removal compensation incomplete: cannot restore owned file without replacement: %w", err)
		}
		owned = recovered
	case err != nil:
		return fmt.Errorf("STL unit removal compensation uncertain: cannot inspect unit identity: %w", err)
	case info.Mode().IsRegular():
		if err := p.guardExactPublishedIdentity(path, prior, owned); err != nil {
			return fmt.Errorf("STL unit removal compensation uncertain: %w", err)
		}
	default:
		return fmt.Errorf("STL unit removal compensation uncertain: foreign or nonregular file occupies unit identity")
	}
	if err := p.guardExactPublishedIdentity(path, prior, owned); err != nil {
		return fmt.Errorf("STL unit removal compensation incomplete: %w", err)
	}
	// Restoring a positively owned source file does not authorize reload
	// or re-enable if the manager's effective configuration has drifted.
	if err := p.verifyCompensationReloadSafe(repairCtx, systemctl, path, recovered != nil); err != nil {
		return fmt.Errorf("STL unit removal compensation uncertain: refusing reload of changed effective unit: %w", err)
	}
	if _, err := p.Runner.Run(repairCtx, systemctl, "daemon-reload"); err != nil {
		return fmt.Errorf("STL unit removal compensation incomplete: reload: %w", err)
	}
	if err := p.guardExactPublishedIdentity(path, prior, owned); err != nil {
		return fmt.Errorf("STL unit removal compensation uncertain after reload: %w", err)
	}
	if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
		return fmt.Errorf("STL unit removal compensation uncertain: refusing foreign effective unit after reload: %w", err)
	}
	if wasEnabled {
		// This is the actual authorization boundary for recovering prior
		// enablement. A stale main-file pin alone does not permit enable.
		if err := p.guardExactPublishedIdentity(path, prior, owned); err != nil {
			return fmt.Errorf("STL unit removal compensation uncertain before re-enable: %w", err)
		}
		if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
			return fmt.Errorf("STL unit removal compensation uncertain before re-enable: %w", err)
		}
		if _, err := p.Runner.Run(repairCtx, systemctl, "enable", restoreSystemdUnitName); err != nil {
			return fmt.Errorf("STL unit removal compensation incomplete: re-enable: %w", err)
		}
		if err := p.guardExactPublishedIdentity(path, prior, owned); err != nil {
			return fmt.Errorf("STL unit removal compensation uncertain after re-enable: %w", err)
		}
		if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
			return fmt.Errorf("STL unit removal compensation uncertain after re-enable: %w", err)
		}
	}
	enabled, err := p.isEnabled(repairCtx, systemctl, restoreSystemdUnitName)
	if err != nil {
		return fmt.Errorf("STL unit removal compensation incomplete: enablement verification: %w", err)
	}
	if err := p.verifyEffectiveRestoreUnit(repairCtx, systemctl, path); err != nil {
		return fmt.Errorf("STL unit removal compensation uncertain after enablement verification: %w", err)
	}
	if enabled != wasEnabled {
		return fmt.Errorf("STL unit removal compensation incomplete: previous enablement was not restored")
	}
	return nil
}

// publishUnitIfAbsent is the single trusted implementation of initial
// no-clobber publication AND absent-unit compensation. Its source inode
// comes from createOwnedStagingUnit's opened descriptor; os.Link's exclusive
// destination semantics alone do not prove ownership of the source.
func (p SystemdPersistence) publishUnitIfAbsent(dir, path string, contents []byte, mode os.FileMode, sourcePhase string) (os.FileInfo, error) {
	// Trust the canonical parent directory/target identity before touching the
	// sensitive systemd namespace; recheck the actual opened inode afterward.
	if err := p.verifyUnitPath(path); err != nil {
		return nil, fmt.Errorf("unsafe systemd unit publication target: %w", err)
	}
	staged, incoming, err := createOwnedStagingUnit(dir, contents, mode)
	if err != nil {
		return nil, err
	}
	keepIncomingPin := false
	defer func() {
		if !keepIncomingPin {
			closePinnedUnit(incoming)
		}
	}()
	cleanupStaged := true
	defer func() {
		// Neither an inode match alone nor a filename match authorizes
		// deletion. In-place edits also invalidate our right to clean up.
		if cleanupStaged && p.displacedUnitMatches(staged, incoming, contents) {
			_ = os.Remove(staged)
		}
	}()

	if p.beforeUnitMutation != nil && sourcePhase != "" {
		p.beforeUnitMutation(sourcePhase)
	}
	if !p.displacedUnitMatches(staged, incoming, contents) {
		cleanupStaged = false
		return nil, p.preserveUnverifiedStaging(dir, staged, "initial hardlink source changed before publication")
	}
	if p.afterUnitTransition != nil {
		p.afterUnitTransition("before-absent-publication-hardlink")
	}
	// Link fails on EEXIST without overwriting the canonical unit. It does
	// not provide source-path comparison, so inspect both identities below.
	if err := os.Link(staged, path); err != nil {
		if !p.displacedUnitMatches(staged, incoming, contents) {
			cleanupStaged = false
			return nil, errors.Join(err, p.preserveUnverifiedStaging(dir, staged, "initial hardlink source changed during failed publication"))
		}
		return nil, err
	}
	if p.afterUnitTransition != nil {
		p.afterUnitTransition("after-absent-publication-link")
	}
	uncertain := func(cause error, recovery string) (os.FileInfo, error) {
		var owned os.FileInfo
		if p.incomingUnitMatches(path, incoming, contents) {
			owned = incoming
			keepIncomingPin = true
		}
		return nil, &unitPublicationError{
			cause: cause, recoveryPath: recovery, publishedIdentity: owned,
		}
	}
	// Publication is now potentially visible. A mismatch must be reported
	// as POST-publication uncertainty, not an unchanged prior state.
	if !p.incomingUnitMatches(path, incoming, contents) ||
		!p.displacedUnitMatches(staged, incoming, contents) {
		cleanupStaged = false
		return uncertain(fmt.Errorf("%w: initial hardlink source or canonical identity differs from prepared inode", errUnitIdentityConflict), staged)
	}
	// Durably publish the canonical hardlink before dropping the private
	// staging name. An fsync failure must not be mistaken for prepublication.
	if err := p.syncRetirementDirectory(dir); err != nil {
		cleanupStaged = false
		return uncertain(err, staged)
	}
	if p.afterUnitTransition != nil {
		p.afterUnitTransition("before-verified-initial-staging-retirement")
	}
	if !p.incomingUnitMatches(path, incoming, contents) ||
		!p.displacedUnitMatches(staged, incoming, contents) {
		cleanupStaged = false
		return uncertain(fmt.Errorf("%w: initial hardlink identity changed before staging retirement", errUnitIdentityConflict), staged)
	}
	if err := os.Remove(staged); err != nil {
		cleanupStaged = false
		return uncertain(fmt.Errorf("retire verified initial staging: %w", err), staged)
	}
	// The temp pathname was successfully retired. Never try to remove
	// another object that may subsequently appear at that same pathname.
	cleanupStaged = false
	if err := p.syncRetirementDirectory(dir); err != nil {
		return uncertain(err, "")
	}
	// Only return success when the canonical inode is still exactly what
	// was prepared, with validated content and applicable ownership.
	if !p.incomingUnitMatches(path, incoming, contents) {
		return uncertain(fmt.Errorf("%w: initial canonical unit identity changed after staging retirement", errUnitIdentityConflict), "")
	}
	keepIncomingPin = true
	return incoming, nil
}

func (p SystemdPersistence) isEnabled(ctx context.Context, systemctl, name string) (bool, error) {
	result, err := p.Runner.Run(ctx, systemctl, "is-enabled", name)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, fmt.Errorf("systemd enablement inspection canceled: %w", ctxErr)
	}
	state := strings.TrimSpace(string(result.Stdout))
	// systemctl is-enabled legitimately exits nonzero for disabled (1) and
	// not-found (4). Only a completed process with the matching exit status
	// proves a negative result: partial stdout from a timed-out subprocess,
	// unrelated command failure, or transport error must never be accepted.
	if state == "disabled" || state == "not-found" {
		expectedCode := 1
		if state == "not-found" {
			expectedCode = 4
		}
		var commandErr *CommandError
		if !errors.As(err, &commandErr) || commandErr.TimedOut || commandErr.Canceled || commandErr.ExitCode != expectedCode {
			return false, fmt.Errorf("cannot verify systemd unit is %s: command execution did not complete with expected status: %w", state, errOrUnexpectedStatus(err))
		}
		return false, nil
	}
	switch state {
	case "enabled":
		// Only permanent enablement proves execution after reboot. A failed
		// inspection cannot be promoted to success by its stdout alone.
		if err != nil {
			return false, fmt.Errorf("inspect durable systemd enablement: %w", err)
		}
		return true, nil
	case "enabled-runtime", "linked-runtime":
		return false, fmt.Errorf("systemd unit is only enabled/linked at runtime, not durably persisted")
	case "linked", "alias", "indirect", "static", "masked", "masked-runtime", "generated", "transient":
		return false, fmt.Errorf("refusing ambiguous or administrator-managed systemd unit state %q", state)
	case "":
		// Ubuntu/systemd 249 can emit no stdout and exit 1 for an
		// absent unit, with only a localized error message on stderr.
		// Never parse that message or accept an unknown command failure as
		// proof of absence. A completed exit 1 is eligible for a second,
		// strictly parsed read-only systemd unit identity inspection.
		var status *CommandError
		if errors.As(err, &status) && status.ExitCode == 1 &&
			!status.TimedOut && !status.Canceled {
			if inspectErr := p.verifyAbsentUnitBySystemdShow(ctx, systemctl, name); inspectErr == nil {
				return false, nil
			} else {
				return false, fmt.Errorf("cannot independently verify missing systemd unit: %w", inspectErr)
			}
		}
		if err == nil {
			return false, fmt.Errorf("systemctl is-enabled returned no state")
		}
		return false, fmt.Errorf("inspect systemd unit enablement: %w", err)
	default:
		if err != nil {
			return false, fmt.Errorf("inspect systemd unit enablement: %w", err)
		}
		return false, fmt.Errorf("unsupported systemd enablement state %q", state)
	}
}

// verifyAbsentUnitBySystemdShow is a narrow read-only compatibility path
// for a completed is-enabled exit 1 with *empty* stdout. In systemd 249,
// this can mean a missing unit, but the error text is locale-dependent and
// cannot be used as identity evidence. An independently successful systemctl
// show must attest ALL three exact absent-state properties. Anything else
// (including a foreign/masked/loaded unit, truncated output, duplicate keys,
// a failed/timed-out show, or cancellation) remains an unsafe unknown.
//
// EnsureRestore/RemoveRestore/IsRestoreInstalled separately guard the local
// unit path; this extra observation never authorizes deletion or ownership.
func (p SystemdPersistence) verifyAbsentUnitBySystemdShow(ctx context.Context, systemctl, name string) error {
	result, err := p.Runner.Run(ctx, systemctl, "show", name, "--no-pager", "--all",
		"-p", "LoadState", "-p", "UnitFileState", "-p", "FragmentPath")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("systemd missing-unit check canceled: %w", ctxErr)
	}
	if err != nil {
		return fmt.Errorf("systemd missing-unit check could not complete: %w", err)
	}
	// Never expose or parse process stderr as a machine identity token.
	// Keep parsing bounded and exact even with an injected Runner.
	if len(result.Stderr) != 0 || len(result.Stdout) > 1024 {
		return errors.New("systemd missing-unit check returned unexpected output")
	}
	output := strings.TrimSuffix(string(result.Stdout), "\n")
	lines := strings.Split(output, "\n")
	if len(lines) != 3 {
		return errors.New("systemd missing-unit check lacks complete state properties")
	}
	seen := make(map[string]bool, 3)
	for _, line := range lines {
		switch line {
		case "LoadState=not-found", "UnitFileState=", "FragmentPath=":
			if seen[line] {
				return errors.New("systemd missing-unit check returned duplicate properties")
			}
			seen[line] = true
		default:
			return errors.New("systemd missing-unit check did not prove absent unit identity")
		}
	}
	if len(seen) != 3 {
		return errors.New("systemd missing-unit check lacks required absent properties")
	}
	return nil
}

// When systemctl produced a recognizable token but a nil/invalid exit
// status, construct an explicit diagnostic without assuming a command ran.
func errOrUnexpectedStatus(err error) error {
	if err != nil {
		return err
	}
	return errors.New("unexpected systemctl exit status")
}

func renderRestoreSystemdUnit(stlExecutable string) (string, error) {
	if !filepath.IsAbs(stlExecutable) || filepath.Base(stlExecutable) != "stl" || strings.ContainsAny(stlExecutable, "\r\n\x00") {
		return "", fmt.Errorf("STL executable must be an absolute path ending in /stl")
	}
	if strings.ContainsAny(stlExecutable, " \t\\\"'%;") {
		return "", fmt.Errorf("STL executable path contains unsupported systemd characters")
	}
	// The native-exclusive service may share this boot transaction. Ordering
	// never starts, adopts, enables or requires an untrusted IPsec service.
	return fmt.Sprintf(`%s
[Unit]
Description=Restore simple-tun-link Links
After=network-online.target simple-tun-link-ipsec.service
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=infinity
ExecStart=%s link restore --all

[Install]
WantedBy=multi-user.target
`, managedSystemdMarker, stlExecutable), nil
}

// hasSTLUnitMarker is ONLY a low-level historical/public marker check,
// never sufficient to admit an independently existing unit for systemctl
// disable, removal or replacement.
func hasSTLUnitMarker(content []byte) bool {
	return bytes.HasPrefix(content, []byte(managedSystemdMarker+"\n"))
}

// isOwnedSystemdUnit recognizes only the exact canonical STL-rendered
// service template, not arbitrary root-owned text bearing the public marker.
// Every directive, its order, and the single restore command must match.
// The exact previously shipped 35-minute template is also recognized.
func isOwnedSystemdUnit(content []byte) bool {
	if !hasSTLUnitMarker(content) {
		return false
	}
	var command string
	for _, line := range bytes.Split(content, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("ExecStart=")) {
			continue
		}
		if command != "" {
			return false
		}
		command = string(bytes.TrimPrefix(line, []byte("ExecStart=")))
	}
	const restoreArgs = " link restore --all"
	if !strings.HasSuffix(command, restoreArgs) {
		return false
	}
	rendered, err := renderRestoreSystemdUnit(strings.TrimSuffix(command, restoreArgs))
	return err == nil && matchesRestoreTemplate(content, rendered)
}

// Admit the exact previously shipped canonical unit for guarded migration
// and rollback. Never generalize this to arbitrary TimeoutStartSec values.
func matchesRestoreTemplate(content []byte, rendered string) bool {
	return bytes.Equal(content, []byte(rendered)) ||
		bytes.Equal(content, []byte(strings.Replace(rendered, "TimeoutStartSec=infinity", "TimeoutStartSec=35min", 1)))
}

// Default production persistence has ONE supported executable identity.
// Isolated non-default UnitDir instances retain the renderer's validated
// path flexibility for explicit test/fixture and alternate-unit contexts.
func (p SystemdPersistence) trustsRestoreUnitContent(content []byte) bool {
	if !isOwnedSystemdUnit(content) {
		return false
	}
	if p.UnitDir == "" || filepath.Clean(p.UnitDir) == "/etc/systemd/system" {
		expected, err := renderRestoreSystemdUnit("/usr/local/bin/stl")
		return err == nil && matchesRestoreTemplate(content, expected)
	}
	return true
}

func syncOwnedDir(path string) error {
	// Directory durability must not open an intervening symlink or nonregular
	// object by pathname. O_DIRECTORY plus O_NONBLOCK avoids an unbounded open
	// on a substituted FIFO during failure compensation.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open owned unit directory for sync: %w", err)
	}
	dir := os.NewFile(uintptr(fd), path)
	defer dir.Close()
	return dir.Sync()
}
