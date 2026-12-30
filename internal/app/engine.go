package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostaddress"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/linktuning"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type Locker interface {
	Acquire(context.Context, []domain.ResourceClaim) (func() error, error)
}

// MaintenanceGuard is held across an entire canonical Engine mutation. Shared
// acquisitions coexist; installer-held exclusive acquisitions block mutations.
type MaintenanceGuard interface {
	Acquire(context.Context) (func() error, error)
}

// MTUManager must apply a Link's endpoint-local managed MTU only under the
// canonical Engine locks and return a guarded rollback for every mutation.
// observedBefore identifies a pre-existing interface in the final locked
// backend observation and prevents new-link orphan adoption. The final
// argument pins a generation already proven by the backend/journal (zero
// for adapters whose MTU ownership contract does not supply one).
type MTUManager interface {
	Apply(context.Context, backend.Request, bool, []domain.ResourceClaim, int) (backend.Rollback, bool, error)
}

type Engine struct {
	quicRetirement   QUICRetirementStore
	masqueRetirement MASQUERetirementStore
	spoofRPFilter    SpoofRPFilterManager
	spoofRetirement  interface {
		RetireAfterRemove(context.Context, domain.Link) error
	}
	// Package-private material seams support ordering and crash tests only.
	quicPreviewMaterial           func(string, quic.Plan, uint16, string, quic.CredentialBundle) (quic.HelperConfigIdentity, error)
	quicStageGeneration           func(context.Context, string, quic.Plan, uint16, string, string, quic.CredentialBundle, quic.HelperConfigIdentity) (quic.HelperConfigIdentity, error)
	quicInspectGeneration         func(string, quic.Plan, uint16, string, string, quic.HelperConfigIdentity) (quic.HelperConfigIdentity, error)
	quicInspectRecordedGeneration func(context.Context, string, quic.Plan, uint16, string, quic.HelperConfigIdentity) (state.QUICFileIdentity, error)
	mtuManager                    MTUManager
	queueIO                       linktuning.QueueIO
	maintenance                   MaintenanceGuard
	backends                      *backend.Registry
	store                         state.Store
	locks                         Locker
	restorePersistence            RestorePersistence
	restoreExecutable             string
	restoreModules                func(context.Context, domain.Link) error
	restoreAddressWait            func(context.Context, netip.Addr) error
	restoreRouteWait              func(context.Context, hostaddress.MissingSourceRoute) error
	// Trusted current kernel lifetime source. Tests in package app can
	// inject deterministic boot transitions; production has no override.
	kernelBootID    func() (string, error)
	localHostBootID func() (string, error)
	// Set only by the canonical native/Spoof runtime assembly. Injected
	// adapters are not presumed to implement the dispatch protocol.
	localEffectTracking bool
	wssRetirement       interface {
		RetireAfterRemove(context.Context, domain.Link, state.WSSFileIdentity) error
		CaptureIdentity(context.Context, domain.Link) (state.WSSFileIdentity, error)
		VerifyAbsent(context.Context, domain.Link) error
	}
	ipsecRetirement interface {
		RetireMatching(domain.LinkID, string) error
	}
}

type Result struct {
	ProviderIdentity state.ProviderIdentity
	LinkID           domain.LinkID
	Changed          bool
	Removed          bool
	// DesiredChanged is set by saved-Link edits; it distinguishes an intent change
	// from a host-resource change (for example MTU opt-out).
	DesiredChanged  bool
	LocalActivation *backend.LocalActivation
	DependentLinks  []domain.LinkID

	// Tracks whether this Engine invocation called backend Apply or host
	// restore persistence. Internal-only, never part of CLI JSON.
	hostMutationAttempted bool
}

func New(backends *backend.Registry, store state.Store, locks Locker) (*Engine, error) {
	if backends == nil || store == nil || locks == nil {
		return nil, fmt.Errorf("backends, store, and locks are required")
	}
	e := &Engine{backends: backends, store: store, locks: locks,
		kernelBootID: hostidentity.CurrentKernelBootID, localHostBootID: currentLocalHostBootID}
	if impl, exists := backends.Get(domain.BackendIPsec); exists {
		// An operational IPsec backend can be used only inside this Engine's
		// canonical mutation/journal authority, not by a parallel CLI writer.
		if admitted, ok := impl.(interface {
			SetPhaseJournal(func(context.Context, ipsec.Profile, string, string) error)
		}); ok {
			admitted.SetPhaseJournal(e.advanceIPsecVICIPhase)
		}
		if operational, ok := impl.(interface {
			SetRemoveJournal(func(context.Context, ipsec.Profile) (ipsec.RemovalCheckpoint, error), func(context.Context, ipsec.Profile, string, string) error)
		}); ok {
			operational.SetRemoveJournal(e.ipsecRemovalCheckpoint, e.advanceIPsecRemovePhase)
		}
		if operational, ok := impl.(interface {
			SetRemoveLegacyBootArm(func(context.Context, ipsec.Profile, ipsec.RemovalCheckpoint) error)
		}); ok {
			operational.SetRemoveLegacyBootArm(e.armLegacyIPsecRemoveBoot)
		}
		if operational, ok := impl.(interface {
			SetDeviceJournal(func(context.Context, ipsec.Profile, string, string, int) error)
		}); ok {
			operational.SetDeviceJournal(e.advanceIPsecXFRMPhase)
		}
	}
	return e, nil
}

// SetMTUManager configures the single Engine-owned MTU writer before any
// concurrent Link operation. Without it, a managed request fails closed.
func (e *Engine) SetMTUManager(manager MTUManager) {
	e.mtuManager = manager
}

// SetQueueIO wires the indexed queue transport before concurrent use.
// A missing writer never authorizes a managed queue mutation.
func (e *Engine) SetQueueIO(io linktuning.QueueIO) {
	e.queueIO = io
}

// SetRestoreModuleBootstrap wires a typed module restorer for committed Links.
// It runs ONLY under RestoreAll's maintenance and refreshed per-Link locks,
// never while browsing a menu or creating/removing Links.
func (e *Engine) SetRestoreModuleBootstrap(fn func(context.Context, domain.Link) error) {
	e.restoreModules = fn
}

// SetRestoreAddressWait wires a read-only local address readiness observer.
// Only a positively identified, pre-effect missing committed address is
// eligible. The normal Engine admission is repeated after readiness.
func (e *Engine) SetRestoreAddressWait(fn func(context.Context, netip.Addr) error) {
	e.restoreAddressWait = fn
}

// SetRestoreRouteWait wires passive observation of a positively missing
// source-policy route that the selected backend actually needs for Restore.
func (e *Engine) SetRestoreRouteWait(fn func(context.Context, hostaddress.MissingSourceRoute) error) {
	e.restoreRouteWait = fn
}

// SetIPsecRetirementStore installs the local, protected credential backend for
// post-Remove receipt-bound deletion, independent of running strongSwan.
// Configure only during Engine assembly, before concurrent operations.
// SetWSSRetirementStore wires exact credential deletion under the Engine's
// receipt, state and resource lock gates. Failure leaves the receipt retryable.
func (e *Engine) SetWSSRetirementStore(retirer interface {
	RetireAfterRemove(context.Context, domain.Link, state.WSSFileIdentity) error
	CaptureIdentity(context.Context, domain.Link) (state.WSSFileIdentity, error)
	VerifyAbsent(context.Context, domain.Link) error
}) {
	e.wssRetirement = retirer
}

func (e *Engine) SetIPsecRetirementStore(store interface {
	RetireMatching(domain.LinkID, string) error
}) {
	e.ipsecRetirement = store
}

// SetMaintenanceGuard enables the shared install/Engine exclusion for managed
// production runtimes without changing the test-only injected Engine seams.
func (e *Engine) SetMaintenanceGuard(g MaintenanceGuard) {
	e.maintenance = g
}

func (e *Engine) acquireMaintenance(ctx context.Context) (func() error, error) {
	if e.maintenance == nil {
		return func() error { return nil }, nil
	}
	return e.maintenance.Acquire(ctx)
}

func (e *Engine) Ensure(ctx context.Context, desired domain.Link) (Result, error) {
	return e.ensureWithPolicy(ctx, desired, false)
}

// EnsureImported allows a confirmed pairing import to create a new Link ID
// or re-ensure exactly its committed desired state. Unlike ordinary Ensure,
// it must never reconfigure an existing Link, even if the backend is the same.
// The check happens under the canonical per-Link lock, not in the CLI, so a
// concurrent writer cannot invalidate an earlier state preflight.
func (e *Engine) EnsureImported(ctx context.Context, desired domain.Link) (Result, error) {
	return e.ensureWithPolicy(ctx, desired, true)
}

// ReceiverAdmission is an operator-supplied read-only local binding check.
// The canonical Engine calls it while its Link/maintenance locks are held,
// immediately before an Import's first durable protected publication.
// It is not a sender-authentication or remote-reachability authority.
type ReceiverAdmission func(context.Context, domain.Link) error

func admitReceiverUnderLock(ctx context.Context, desired domain.Link, admission ReceiverAdmission) error {
	if admission == nil {
		return nil
	}
	if err := admission(ctx, desired); err != nil {
		return stlerr.WithEvidence(
			stlerr.LocalUnderlayUnverified("import_receiver_locked", string(desired.ID), string(desired.Backend), err),
			stlerr.OperationEvidence{Stage: "preflight", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required"})
	}
	return nil
}

// RecipientCredentialStore is a protected, retry-safe per-Link provisioner.
// This remains an Engine transaction extension, not a pairing-specific
// independent lifecycle or a public WireGuard secret stored in domain.Link.
type RecipientCredentialStore interface {
	EnsureRecipient(domain.LinkID, []byte, string) error
}

// EnsureImportedRecipient protects a confirmed v3 WireGuard credential under
// the SAME canonical maintenance/Link locks used by all Engine mutations.
// A failed host apply may leave a protected uncommitted key for exact-credential
// retry/reconciliation; such a key must never be blindly removed.
func (e *Engine) EnsureImportedRecipient(ctx context.Context, desired domain.Link, credential []byte, store RecipientCredentialStore) (Result, error) {
	return e.EnsureImportedRecipientAdmitted(ctx, desired, credential, store, nil)
}

// EnsureImportedRecipientAdmitted binds CLI receiver readmission to the
// canonical Engine's locked credential publication boundary.
func (e *Engine) EnsureImportedRecipientAdmitted(ctx context.Context, desired domain.Link, credential []byte,
	store RecipientCredentialStore, admission ReceiverAdmission) (Result, error) {
	return e.ensureWithWireGuardCredential(ctx, desired, credential, store, admission)
}

// EnsureWithWireGuardCredential provisions an endpoint's OWN private key and
// ensures the matching public WireGuard Link under the canonical maintenance,
// Link and resource locks. Both sender creation and receiver import use this
// single transaction; secrets never enter ordinary Link desired state.
func (e *Engine) EnsureWithWireGuardCredential(ctx context.Context, desired domain.Link, credential []byte, store RecipientCredentialStore) (Result, error) {
	return e.ensureWithWireGuardCredential(ctx, desired, credential, store, nil)
}

func (e *Engine) ensureWithWireGuardCredential(ctx context.Context, desired domain.Link, credential []byte,
	store RecipientCredentialStore, admission ReceiverAdmission) (Result, error) {
	if store == nil || desired.Backend != domain.BackendWireGuard ||
		desired.WireGuard == (domain.WireGuardOptions{}) ||
		desired.WireGuard.ListenPort == 0 || desired.WireGuard.PeerPort == 0 {
		return Result{}, stlerr.WithEvidence(
			stlerr.New(stlerr.CodeUnsupported, "ensure_imported", string(desired.ID), string(desired.Backend),
				"protected WireGuard recipient import requires configured v3 pairing"),
			stlerr.OperationEvidence{Stage: "preflight", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required"})
	}
	return e.ensureWithProvision(ctx, desired, true, func() error {
		return store.EnsureRecipient(desired.ID, credential, desired.WireGuard.LocalPublicKey)
	}, admission)
}

// EnsureWithWSSCredential stages the WireGuard key and the endpoint-local mTLS
// material under the exact same canonical Engine maintenance and Link locks
// that govern the subsequent WSS kernel/firewall/sidecar transition.
func (e *Engine) EnsureWithWSSCredential(ctx context.Context, desired domain.Link,
	credential []byte, store RecipientCredentialStore, stageTLS func() error) (Result, error) {
	return e.EnsureWithWSSCredentialAdmitted(ctx, desired, credential, store, stageTLS, nil)
}

// EnsureWithWSSCredentialAdmitted rechecks local assignment after the
// canonical Link lock, before publishing either WG or mTLS material.
func (e *Engine) EnsureWithWSSCredentialAdmitted(ctx context.Context, desired domain.Link,
	credential []byte, store RecipientCredentialStore, stageTLS func() error,
	admission ReceiverAdmission) (Result, error) {
	if desired.Backend != domain.BackendWireGuardWSS || store == nil || stageTLS == nil ||
		desired.WireGuard.ListenPort == 0 || desired.WireGuard.PeerPort == 0 {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, "wss_credential", string(desired.ID),
			string(desired.Backend), "WSS requires protected WireGuard and mTLS provisioning")
	}
	return e.ensureWithProvision(ctx, desired, true, func() error {
		if err := store.EnsureRecipient(desired.ID, credential, desired.WireGuard.LocalPublicKey); err != nil {
			return err
		}
		return stageTLS()
	}, admission)
}

// EnsureWithSpoofProvision stages the endpoint's own protected Noise identity
// and immutable helper topology under the same canonical Engine transaction.
// Local provisioning and helper activation do not require any remote path.
func (e *Engine) EnsureWithSpoofProvision(ctx context.Context, desired domain.Link, stage func() error) (Result, error) {
	if desired.Backend != domain.BackendSpoof || stage == nil {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, "spoof_provision", string(desired.ID), "spoof", "Spoof requires local protected provisioning")
	}
	return e.EnsureWithSpoofSetup(ctx, desired, func(reserve func() error) error {
		if err := stage(); err != nil {
			return err
		}
		return reserve()
	})
}

// ContinueSpoofProvision never creates a new reservation from protected
// files alone. The exact selection is checked again under the Link lock.
func (e *Engine) ContinueSpoofProvision(ctx context.Context, desired domain.Link, verify func() error) (Result, error) {
	if desired.Backend != domain.BackendSpoof || verify == nil {
		return Result{}, errors.New("invalid Spoof continuation")
	}
	s, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, err
	}
	guard := SavedPrecondition{LinkID: desired.ID}
	if saved, ok := s.Find(desired.ID); ok {
		original := saved.Desired
		original.TXQueue = desired.TXQueue
		if original.Spoof.Role == "creator" {
			original.Spoof.PeerPublicKey = ""
		}
		if original != desired {
			return Result{}, errors.New("protected topology differs from original")
		}
		desired = saved.Desired
		guard.Incarnation = saved.ProviderIdentity.Incarnation
		guard.Revision = saved.ProviderIdentity.Revision
	} else if pending, ok := s.FindPendingSpoof(desired.ID); ok && pending == desired {
		guard.pendingSpoof = true
	} else {
		return Result{}, errors.New("protected setup has no matching State reservation or committed identity")
	}
	return e.ensureWithProvision(WithSavedPrecondition(ctx, guard), desired, true, verify, nil)
}

// EnsureWithSpoofSetup is for initial issuance only. Stage runs under Link
// and resource locks. Reserve after protected staging, before publishing
// the original. A failed Apply leaves the receipt for exact recovery.
func (e *Engine) EnsureWithSpoofSetup(ctx context.Context, desired domain.Link, stage func(reserve func() error) error) (Result, error) {
	if desired.Backend != domain.BackendSpoof || stage == nil {
		return Result{}, errors.New("invalid Spoof setup")
	}
	ctx = WithSavedPrecondition(ctx, SavedPrecondition{LinkID: desired.ID, Absent: true})
	return e.ensureWithProvision(ctx, desired, true, func() error {
		reserved := false
		err := stage(func() error {
			err := e.store.Update(ctx, func(s *state.Snapshot) error {
				if err := checkSavedPrecondition(ctx, *s, desired.ID, "ensure"); err != nil {
					return err
				}
				s.PendingSpoof = append(s.PendingSpoof, desired)
				return nil
			})
			reserved = err == nil
			return err
		})
		if err == nil && !reserved {
			return errors.New("missing protected Spoof reservation")
		}
		return err
	}, nil)
}

// SetSpoofRetirementStore installs exact committed-identity credential cleanup
// after a successful Engine Remove. Never delete secrets in backend.Stop;
// that operation must retain rollback capability before State is committed.
func (e *Engine) SetSpoofRetirementStore(s interface {
	RetireAfterRemove(context.Context, domain.Link) error
}) {
	e.spoofRetirement = s
}

// EnsureWithMASQUEProvision stages immutable per-Link mTLS material while the
// canonical maintenance and Link locks are held. It never bypasses the shared
// Engine's backend/State/rollback/restore transaction.
func (e *Engine) EnsureWithMASQUEProvision(ctx context.Context, desired domain.Link,
	stage func() error, admission ReceiverAdmission) (Result, error) {
	if desired.Backend != domain.BackendMASQUE || stage == nil {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, "masque_provision", string(desired.ID),
			string(desired.Backend), "MASQUE requires exact protected mTLS provisioning")
	}
	return e.ensureWithProvision(ctx, desired, true, stage, admission)
}

func (e *Engine) ensureWithPolicy(ctx context.Context, desired domain.Link, rejectReconfiguration bool) (Result, error) {
	return e.ensureWithProvision(ctx, desired, rejectReconfiguration, nil, nil)
}

func (e *Engine) ensureWithProvision(ctx context.Context, desired domain.Link, rejectReconfiguration bool,
	provision func() error, admission ReceiverAdmission) (out Result, operationErr error) {
	defer func() {
		if operationErr != nil && stlerr.EvidenceOf(operationErr) == nil {
			operationErr = stlerr.WithEvidence(operationErr, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required",
			})
		}
	}()
	if err := desired.Validate(); err != nil {
		return Result{}, contextualize(err, stlerr.CodeInvalid, "ensure", desired, "invalid desired Link")
	}
	release, err := e.acquireMaintenance(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "ensure", string(desired.ID), "", "maintenance gate unavailable; no mutation attempted", err)
	}
	defer release()
	return e.executeEnsure(ctx, desired, rejectReconfiguration, provision, admission)
}

// RemoveIfUnchanged is the interactive preview-confirmed variant of Remove.
// The expected desired Link is checked *after* acquiring the same per-Link lock
// as Ensure and ordinary Remove, so a concurrent reconfiguration cannot slip
// between the confirmation check and destructive backend work. This is an
// internal Engine operation, not a new machine CLI/API contract.
func (e *Engine) RemoveIfUnchanged(ctx context.Context, expected domain.Link) (Result, error) {
	return e.remove(ctx, expected.ID, &expected, false)
}

func (e *Engine) Remove(ctx context.Context, id domain.LinkID) (Result, error) {
	return e.remove(ctx, id, nil, false)
}

func (e *Engine) remove(ctx context.Context, id domain.LinkID, expected *domain.Link, reconcileIPsec bool) (out Result, operationErr error) {
	defer func() {
		if operationErr != nil && stlerr.EvidenceOf(operationErr) == nil {
			operationErr = stlerr.WithEvidence(operationErr, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required",
			})
		}
	}()
	if err := id.Validate(); err != nil {
		return Result{}, contextualize(err, stlerr.CodeInvalid, "remove", domain.Link{ID: id}, "invalid Link ID")
	}

	maintenanceRelease, err := e.acquireMaintenance(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "remove", string(id), "", "maintenance gate unavailable; no mutation attempted", err)
	}
	defer maintenanceRelease()

	linkRelease, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(id)})
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "remove", string(id), "", "cannot lock Link", err)
	}
	defer linkRelease()

	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "remove", string(id), "", "cannot load local state", err)
	}
	if err := checkSavedPrecondition(ctx, snapshot, id, "remove"); err != nil {
		return Result{}, err
	}
	return e.removeLocked(ctx, id, expected, reconcileIPsec, snapshot)
}

// Shared canonical Remove once the caller holds the maintenance/Link locks.
func (e *Engine) removeLocked(ctx context.Context, id domain.LinkID, expected *domain.Link, reconcileIPsec bool, snapshot state.Snapshot) (Result, error) {
	ctx = backend.WithRemovalObservation(ctx, id)
	var reconcileErr error
	snapshot, reconcileErr = e.reconcileLocalHostLocked(ctx, snapshot, id)
	if reconcileErr != nil {
		return Result{}, reconcileErr
	}

	if _, pending := snapshot.FindMASQUEOperation(id); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, "remove", string(id), "masque",
			"unresolved MASQUE pre-effect operation requires original-resource reconciliation")
	}
	if blocked := QUICActivationRecoveryRequired(snapshot, id, "remove"); blocked != nil {
		return Result{}, blocked
	}
	if _, pending := snapshot.FindQUICCrashOperation(id); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, "remove", string(id), "quic",
			"unresolved QUIC pre-effect journal blocks Remove without exact-owned reconciliation")
	}
	if blocked := WSSRecoveryRequired(snapshot, id, "remove"); blocked != nil {
		return Result{}, blocked
	}
	record, ok := snapshot.Find(id)
	if !ok {
		// Absence of desired intent alone does not prove a successful prior
		// host teardown, especially if a pending reservation or orphan exists.
		// Make repeated Remove a non-mutating, explicit saved-state outcome.
		if blocked := ipsecRecoveryRequired(snapshot, id); blocked != nil {
			return Result{}, blocked
		}
		missing := stlerr.New(stlerr.CodeInvalid, "remove", string(id), "", "Link is not present in local state")
		missing.ReasonCode = "saved_link_not_committed"
		return Result{}, missing
	}
	if expected != nil && record.Desired != *expected {
		return Result{}, stlerr.New(stlerr.CodeConflict, "remove", string(id), "",
			"saved Link changed since confirmed preview; no removal was attempted")
	}
	prior := record.Desired
	if prior.Backend == domain.BackendIPsec {
		_, pending := snapshot.FindIPsecRemoveOperation(id)
		if pending && !reconcileIPsec {
			return Result{}, ipsecRecoveryRequired(snapshot, id)
		}
		if !pending && reconcileIPsec {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_reconcile_remove", string(id), "ipsec",
				"no interrupted committed IPsec Remove transaction exists")
		}
	} else if reconcileIPsec {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, "ipsec_reconcile_remove", string(id), "ipsec", "not an IPsec Link")
	}
	result, err := e.executeLocked(ctx, backend.Request{Operation: backend.OperationRemove, Prior: &prior,
		Link: record.Desired, IPsecRemoveRecovery: reconcileIPsec}, record, "")
	if err != nil {
		return result, err
	}
	return e.finishRemovalLocked(ctx, prior, result)
}

// Post-commit cleanup is shared with explicit replacement finalization.
// It never runs before the canonical Remove has durably removed its owner.
func (e *Engine) finishRemovalLocked(ctx context.Context, prior domain.Link, result Result) (Result, error) {
	id := prior.ID
	// The Link-specific receipt must NOT be created during an indeterminate
	// publication, backend rollback or unsuccessful restore-unit cleanup.
	// Only a successful, durable canonical Remove reaches this point.
	if prior.Backend == domain.BackendWireGuard {
		if err := e.store.Update(ctx, func(snapshot *state.Snapshot) error {
			if _, exists := snapshot.Find(id); exists {
				return fmt.Errorf("Link reappeared before verified removal receipt")
			}
			if _, pending := snapshot.FindPendingSender(id); pending {
				return fmt.Errorf("sender pending transaction survived committed Remove")
			}
			old, exists := snapshot.FindRemovalReceipt(id)
			if exists && (old.Backend != domain.BackendWireGuard || old.LocalPublicKey != prior.WireGuard.LocalPublicKey || old.Retired) {
				return fmt.Errorf("conflicting credential removal receipt")
			}
			if !exists {
				snapshot.RemovalReceipts = append(snapshot.RemovalReceipts, state.RemovalReceipt{
					LinkID: id, Backend: domain.BackendWireGuard, LocalPublicKey: prior.WireGuard.LocalPublicKey})
			}
			return nil
		}); err != nil {
			// Receipt publication itself only touches desired state. Do not
			// mistake its failure for a host mutation or forget an earlier
			// backend Apply / restore persistence mutation.
			hostMutation := "not_attempted"
			if result.hostMutationAttempted {
				hostMutation = "attempted"
			}
			return result, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "remove", string(id), string(prior.Backend),
					"Link removed, but durable credential retirement receipt could not be confirmed; preserve key", err),
				stlerr.OperationEvidence{Stage: "credential_retirement", HostMutation: hostMutation,
					DesiredState: "committed", Rollback: "not_attempted"})
		}
	}
	if prior.Backend == domain.BackendWireGuardQUIC {
		if err := e.retireQUICCredentialLocked(ctx, id); err != nil {
			return result, stlerr.WithEvidence(stlerr.Wrap(stlerr.CodeState, "remove", string(id), string(prior.Backend), "QUIC Link removal committed; protected credential retirement requires exact receipt-bound retry", err), stlerr.OperationEvidence{Stage: "credential_retirement", HostMutation: "attempted", DesiredState: "committed", Rollback: "not_attempted"})
		}
	}
	if prior.Backend == domain.BackendMASQUE {
		if err := e.retireMASQUECredentialLocked(ctx, id); err != nil {
			return result, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "remove", string(id), "masque",
					"MASQUE Link removed but exact original mTLS material retirement remains pending", err),
				stlerr.OperationEvidence{Stage: "credential_retirement", HostMutation: "attempted",
					DesiredState: "committed", Rollback: "not_attempted"})
		}
	}
	if prior.Backend == domain.BackendWireGuardWSS {
		if err := e.retireWSSCredentialLocked(ctx, id); err != nil {
			return result, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "remove", string(id), string(prior.Backend),
					"WSS Link removal was committed but TLS/WG credential retirement is pending; retry exact receipt-bound retirement", err),
				stlerr.OperationEvidence{Stage: "credential_retirement", HostMutation: "attempted", DesiredState: "committed", Rollback: "not_attempted"})
		}
	}
	if prior.Backend == domain.BackendSpoof {
		if e.spoofRPFilter == nil {
			fresh, loadErr := e.store.Load(ctx)
			if loadErr != nil {
				return result, loadErr
			}
			if len(fresh.SpoofRPFilterClaims) != 0 || len(fresh.SpoofRPFilterSettings) != 0 {
				return result, stlerr.WithEvidence(
					stlerr.New(stlerr.CodeState, "remove", string(id), "spoof", "confirmed rp_filter settings remain journaled but their managed host restorer is unavailable"),
					stlerr.OperationEvidence{Stage: "rp_filter_restore", HostMutation: "not_attempted", DesiredState: "committed", Rollback: "not_attempted"})
			}
		}
		if e.spoofRPFilter != nil {
			if err := e.spoofRPFilter.Release(ctx, e.store, id); err != nil {
				return result, stlerr.WithEvidence(
					stlerr.Wrap(stlerr.CodeState, "remove", string(id), "spoof",
						"Spoof Link removal committed; rp_filter restoration remains pending; use stl link rp-filter restore <id> --confirm <id>", err),
					stlerr.OperationEvidence{Stage: "rp_filter_restore", HostMutation: "attempted", DesiredState: "committed", Rollback: "not_attempted"})
			}
		}
		if err := e.retireSpoofCredentialLocked(ctx, id); err != nil {
			return result, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "remove", string(id), "spoof", "Spoof Link removed; original protected material retirement still requires reconciliation", err),
				stlerr.OperationEvidence{Stage: "credential_retirement", HostMutation: "attempted", DesiredState: "committed", Rollback: "not_attempted"})
		}
		// Link deletion alone is not the last-host-owner boundary. Keep the
		// same restore unit until both the rp_filter journal and committed
		// protected credential retirement are durably settled.
		if err := e.cleanupRestoreIfSettled(ctx); err != nil {
			return result, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "remove", string(id), "spoof", "Spoof Link removed and material settled, but restore persistence cleanup remains retryable", err),
				stlerr.OperationEvidence{Stage: "persistence_cleanup", HostMutation: "attempted", DesiredState: "committed", Rollback: "not_attempted"})
		}
	}
	if prior.Backend == domain.BackendIPsec {
		if err := e.retireIPsecCredentialLocked(ctx, id); err != nil {
			hostMutation := "not_attempted"
			if result.hostMutationAttempted {
				hostMutation = "attempted"
			}
			return result, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "remove", string(id), "ipsec",
					"IPsec Link is removed but protected credential retirement is unconfirmed; use exact receipt-bound retry", err),
				stlerr.OperationEvidence{Stage: "credential_retirement", HostMutation: hostMutation,
					DesiredState: "committed", Rollback: "not_attempted"})
		}
	}
	return result, nil
}

func (e *Engine) executeEnsure(ctx context.Context, desired domain.Link, rejectReconfiguration bool,
	provision func() error, admission ReceiverAdmission) (out Result, operationErr error) {
	defer func() {
		if operationErr != nil && stlerr.EvidenceOf(operationErr) == nil {
			operationErr = stlerr.WithEvidence(operationErr, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted",
				DesiredState: "no_commit_attempted", Rollback: "not_required",
			})
		}
	}()
	linkRelease, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(desired.ID)})
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "ensure", string(desired.ID), string(desired.Backend), "cannot lock Link", err)
	}
	defer linkRelease()

	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, "ensure", string(desired.ID), string(desired.Backend), "cannot load local state", err)
	}
	if err := checkSavedPrecondition(ctx, snapshot, desired.ID, "ensure"); err != nil {
		return Result{}, err
	}
	return e.executeEnsureLocked(ctx, desired, snapshot, rejectReconfiguration, provision, admission)
}

// executeEnsureLocked is the single Ensure admission path. The caller holds
// the maintenance lease and the exact Link lock, with a fresh State snapshot.
func (e *Engine) executeEnsureLocked(ctx context.Context, desired domain.Link, snapshot state.Snapshot,
	rejectReconfiguration bool, provision func() error, admission ReceiverAdmission) (Result, error) {
	return e.executeEnsureLockedWithActivation(ctx, desired, snapshot, rejectReconfiguration, provision, admission, backend.Request{})
}

func (e *Engine) executeEnsureLockedWithActivation(ctx context.Context, desired domain.Link, snapshot state.Snapshot,
	rejectReconfiguration bool, provision func() error, admission ReceiverAdmission, activation backend.Request) (Result, error) {
	sender, hasSender := carrierSender(ctx)
	if hasSender {
		if !isCarrierSenderBackend(desired.Backend) || !validSenderDigest(sender.digest) ||
			(sender.create && sender.publish == nil) {
			return Result{}, stlerr.New(stlerr.CodeInvalid, "carrier_sender", string(desired.ID), string(desired.Backend), "invalid sender transaction")
		}
		if _, present := snapshot.Find(desired.ID); sender.create && present {
			return Result{}, stlerr.New(stlerr.CodeConflict, "carrier_sender", string(desired.ID), string(desired.Backend), "sender creation cannot replace committed Link")
		}
	}
	var reconcileErr error
	snapshot, reconcileErr = e.reconcileLocalHostLocked(ctx, snapshot, desired.ID)
	if reconcileErr != nil {
		return Result{}, reconcileErr
	}

	if _, _, err := replacementAdmission(ctx, snapshot, desired, backend.OperationEnsure); err != nil {
		return Result{}, err
	}

	if desired.Backend == domain.BackendIPsec {
		if pending := ipsecRecoveryRequired(snapshot, desired.ID); pending != nil {
			return Result{}, pending
		}
	}
	if stored, exists := snapshot.Find(desired.ID); exists && stored.Paused && !activation.ResumePaused {
		return Result{}, pausedLinkError("ensure", desired)
	}
	if stored, exists := snapshot.Find(desired.ID); exists && stored.WSSSupersededBy != "" {
		blocked := stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID),
			string(desired.Backend), "superseded WSS original remains protected; ordinary Ensure cannot reactivate it")
		blocked.ReasonCode = "wss_original_superseded"
		return Result{}, blocked
	}
	if _, pending := snapshot.FindMASQUEOperation(desired.ID); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), "masque",
			"unresolved MASQUE pre-effect operation blocks new host effects")
	}
	if _, reserved := snapshot.FindSpoofRemovalReceipt(desired.ID); reserved {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), "spoof", "retired Spoof Link ID is permanently reserved")
	}
	if _, reserved := snapshot.FindMASQUERemovalReceipt(desired.ID); reserved {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), "masque",
			"retired MASQUE Link identity cannot be reused")
	}
	if blocked := QUICActivationRecoveryRequired(snapshot, desired.ID, "ensure"); blocked != nil {
		return Result{}, blocked
	}
	if _, pending := snapshot.FindQUICCrashOperation(desired.ID); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), "quic",
			"unresolved QUIC pre-effect journal blocks ordinary Ensure")
	}
	if _, abandoned := snapshot.FindQUICAbandonmentReceipt(desired.ID); abandoned {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend), "abandoned QUIC Link identity is reserved permanently; create a new Link ID")
	}
	if blocked := WSSRecoveryRequired(snapshot, desired.ID, "ensure"); blocked != nil {
		return Result{}, blocked
	}
	if pending, found := snapshot.FindPendingSpoof(desired.ID); found && (pending != desired || provision == nil) {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend), "protected Spoof setup requires the original identity")
	}
	if pending, found := snapshot.FindPendingSender(desired.ID); found {
		// Keep the established manual WSS retry after owner-scoped host
		// reconciliation. It operates only on the exact already-staged
		// reservation using the ordinary provider validation; it cannot
		// import or provision credentials. Carry forward the durable
		// issuance digest, without asserting the offer was re-verified.
		if !hasSender && !rejectReconfiguration && provision == nil && admission == nil &&
			ctx.Value(carrierRecipientKey{}) != true && desired.Backend == domain.BackendWireGuardWSS &&
			pending.Link == desired {
			sender, hasSender = carrierSenderIntent{digest: pending.HandoffSHA256}, true
		}
		if !hasSender || sender.create || pending.Link != desired || pending.HandoffSHA256 != sender.digest {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
				"Link has reserved sender intent; use exact-handoff Resume instead")
		}
	}
	if _, pending := snapshot.FindPendingIPsec(desired.ID); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
			"IPsec credential is staged for this Link; activate only after ownership-verified backend support")
	}
	if _, receipt := snapshot.FindIPsecRemovalReceipt(desired.ID); receipt {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
			"prior IPsec retirement receipt reserves this Link ID; create a fresh identity")
	}
	record, exists := snapshot.Find(desired.ID)
	// Preserve a previously managed local MTU when older automation or a
	// legacy Quick Link omits the new field. Only an explicitly versioned
	// unmanaged policy may disable it. This decision happens UNDER the Link
	// lock, so it cannot override a concurrent explicit MTU update.
	if desired.Backend == domain.BackendMASQUE && !activation.EditMTU {
		if exists && record.Desired.SameMASQUEOriginal(desired) {
			desired.MTU = record.Desired.MTU
			desired.MASQUE.MTUTuning = record.Desired.MASQUE.MTUTuning
		} else if desired.MASQUE.MTUTuning != (domain.MASQUEMTUTuning{}) {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend), "local MTU tuning requires the exact saved Link")
		}
	}
	if exists && desired.MTU == (domain.MTUPolicy{}) {
		desired.MTU = record.Desired.MTU
	}
	// Queue policy is local, never part of ordinary Ensure or peer import edits.
	if exists {
		desired.TXQueue = record.Desired.TXQueue
	}
	if exists && rejectReconfiguration && record.Desired != desired {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure_imported", string(desired.ID),
			string(desired.Backend), "existing Link ID has different desired state; explicit reconfiguration is required")
	}
	if exists && record.Desired.Backend != desired.Backend {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, "ensure", string(desired.ID), string(desired.Backend), "changing backend for an existing Link is not supported by this lifecycle yet")
	}
	// The WSS public-TLS option shifts peer authentication from the TLS
	// handshake to the authenticated Upgrade request. Generic Ensure may
	// reconfigure ordinary properties, but it must never silently change
	// this security contract on an existing service. Remove the original
	// Link with its owned resources and create a freshly paired Link instead.
	if exists && desired.Backend == domain.BackendWireGuardWSS &&
		record.Desired.WSS.PublicTLS != desired.WSS.PublicTLS {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
			"WSS TLS authentication mode changed; remove the original Link and create a fresh paired Link")
	}
	if exists && desired.Backend == domain.BackendMASQUE &&
		(record.Desired.MASQUE.PublicTLS != desired.MASQUE.PublicTLS || record.Desired.MASQUE.ServerTrust != desired.MASQUE.ServerTrust) {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
			"MASQUE TLS authentication or server trust mode changed; remove the original Link and create a fresh paired Link")
	}
	// Do not persist an imported credential when the requested backend is
	// unavailable. Credential activation remains inside the Engine Link lock.
	if _, registered := e.backends.Get(desired.Backend); !registered {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, "ensure_imported", string(desired.ID), string(desired.Backend), "requested backend is not registered")
	}
	// A CLI preflight can become stale while maintenance/Link locks are
	// acquired. Recheck under the canonical Link lock before ANY State
	// receipt invalidation or protected recipient credential publication.
	if err := admitReceiverUnderLock(ctx, desired, admission); err != nil {
		return Result{}, err
	}
	// A managed QUIC original cannot reuse ANY historically removed WireGuard Link
	// identity. The QUIC admission contract already reserves all removal
	// receipts (including native WG, Retired=false/true); never consume one
	// as ordinary Ensure's historical invalidation. Existing retirement
	// evidence must survive an Import refusal and later reconciliation.
	if desired.Backend == domain.BackendWireGuardQUIC {
		if _, reserved := snapshot.FindRemovalReceipt(desired.ID); reserved {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
				"existing WireGuard removal receipt reserves this Link ID; create a fresh QUIC Link ID")
		}
	}
	// Invalidate historical removal authority BEFORE a new attempt (even
	// one which later fails apply) can stage a key or host resources. An
	// old receipt must never authorize deleting an active retry's key.
	if receipt, found := snapshot.FindRemovalReceipt(desired.ID); found && (receipt.Backend == domain.BackendWireGuardWSS || receipt.Backend == domain.BackendWireGuardQUIC) {
		return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(desired.ID), string(desired.Backend),
			"retired WSS Link identity is reserved permanently; create a new Link ID")
	}
	if _, receipt := snapshot.FindRemovalReceipt(desired.ID); receipt {
		if err := e.store.Update(ctx, func(fresh *state.Snapshot) error {
			if _, pending := fresh.FindPendingSender(desired.ID); pending {
				return fmt.Errorf("pending sender holds Link identity")
			}
			fresh.DeleteRemovalReceipt(desired.ID)
			return nil
		}); err != nil {
			return Result{}, stlerr.Wrap(stlerr.CodeState, "ensure", string(desired.ID), string(desired.Backend),
				"cannot invalidate previous credential removal receipt", err)
		}
	}
	credentialProvisionAttempted := false
	if provision != nil && desired.Backend != domain.BackendSpoof {
		// This callback can persist a protected local key even if it
		// subsequently fails or Engine network Apply never runs.
		credentialProvisionAttempted = true
		if err := provision(); err != nil {
			return Result{}, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "ensure_imported", string(desired.ID), string(desired.Backend),
					"protected recipient credential cannot be provisioned; no network mutation attempted", err),
				stlerr.OperationEvidence{Stage: "credential_provision", HostMutation: "not_attempted",
					DesiredState: "no_commit_attempted", Rollback: "not_required", CredentialProvision: "attempted"})
		}
	}
	if hasSender && sender.create && desired.Backend != domain.BackendWireGuardQUIC {
		if provision == nil {
			return Result{}, stlerr.New(stlerr.CodeInvalid, "carrier_sender", string(desired.ID), string(desired.Backend), "protected sender provisioning required")
		}
		if err := e.stageCarrierSender(ctx, desired, sender); err != nil {
			return Result{}, err
		}
	}
	var senderDigest string
	if hasSender && desired.Backend != domain.BackendWireGuardQUIC {
		if sender.create {
			senderDigest = sender.digest
		}
		if _, pending := snapshot.FindPendingSender(desired.ID); pending {
			senderDigest = sender.digest
		}
	}
	var prior *domain.Link
	if exists {
		previous := record.Desired
		prior = &previous
	}
	// Spoof credential publication must occur only after the Engine has
	// acquired resource locks and rejected definite port/address conflicts.
	// All other credential workflows retain their existing ordering.
	var spoofProvision func() error
	if provision != nil && desired.Backend == domain.BackendSpoof {
		spoofProvision = func() error {
			credentialProvisionAttempted = true
			return provision()
		}
	}
	result, err := e.executeLockedWithIPsecAndSpoofProvision(ctx,
		backend.Request{Operation: backend.OperationEnsure, Prior: prior, Link: desired, EditMTU: activation.EditMTU, ResumePaused: activation.ResumePaused, RestartLocal: activation.RestartLocal, AllowDependent: activation.AllowDependent, ExpectedDependents: activation.ExpectedDependents}, record, senderDigest, false, spoofProvision)
	if err != nil && credentialProvisionAttempted {
		if observed := stlerr.EvidenceOf(err); observed != nil {
			observed.CredentialProvision = "attempted"
			err = stlerr.WithEvidence(err, *observed)
		}
	}
	return result, err
}

// senderDigest is nonempty only for a Create/Resume whose precise handoff
// SHA-256 is authorized by the durable per-Link pending-sender transaction.
func (e *Engine) executeLocked(ctx context.Context, request backend.Request, prior state.LinkRecord, senderDigest string) (Result, error) {
	return e.executeLockedWithIPsec(ctx, request, prior, senderDigest, false)
}

// executeLockedWithSpoofProvision defers only Spoof's local protected-key
// publication until after final locked resource-conflict admission.
func (e *Engine) executeLockedWithSpoofProvision(ctx context.Context, request backend.Request,
	prior state.LinkRecord, provision func() error) (Result, error) {
	return e.executeLockedWithIPsecAndSpoofProvision(ctx, request, prior, "", false, provision)
}

func (e *Engine) executeLockedWithIPsec(ctx context.Context, request backend.Request, prior state.LinkRecord, senderDigest string, activateIPsec bool) (Result, error) {
	return e.executeLockedWithIPsecAndSpoofProvision(ctx, request, prior, senderDigest, activateIPsec, nil)
}

func (e *Engine) executeLockedWithIPsecAndSpoofProvision(ctx context.Context, request backend.Request,
	prior state.LinkRecord, senderDigest string, activateIPsec bool, spoofProvision func() error) (result Result, err error) {
	// Stage evidence is derived from this Engine execution, never error text.
	// "attempted" does not assert which resources were actually changed.
	evidence := stlerr.OperationEvidence{
		Stage: "inspect", HostMutation: "not_attempted",
		DesiredState: "no_commit_attempted", Rollback: "not_required",
	}
	defer func() {
		if err != nil && stlerr.EvidenceOf(err) == nil {
			err = stlerr.WithEvidence(err, evidence)
		}
	}()
	request.OwnedResources = append([]domain.ResourceClaim(nil), prior.OwnedResources...)
	link := request.Link
	if request.Operation == backend.OperationRemove {
		ctx = backend.WithRemovalObservation(ctx, link.ID)
	}
	localTransition := request.Operation == backend.OperationPause || request.ResumePaused || request.RestartLocal
	queueEdit := request.EditTXQueue && link.Backend.SupportsLocalTXQueueEdit() &&
		prior.Desired.ID == link.ID && prior.Desired.SameExceptTXQueue(link) &&
		((request.Operation == backend.OperationEnsure && request.RestartLocal == (link.Backend == domain.BackendMASQUE) && !prior.Paused) ||
			(request.Operation == backend.OperationPause && prior.Paused))
	if request.EditTXQueue && !queueEdit {
		return Result{}, stlerr.New(stlerr.CodeInvalid, "set_tx_queue", string(link.ID), string(link.Backend), "TX queue edit requires exact saved local intent")
	}
	mtuEdit := request.EditMTU && !request.EditTXQueue && link.Backend.SupportsLocalMTUEdit() &&
		prior.Desired.ID == link.ID && prior.Desired.AllowsLocalMTUEditTo(link) &&
		!request.ResumePaused &&
		((request.Operation == backend.OperationEnsure && request.RestartLocal == (link.Backend == domain.BackendMASQUE) && !prior.Paused) ||
			(request.Operation == backend.OperationPause && prior.Paused))
	if request.EditMTU && !mtuEdit {
		return Result{}, stlerr.New(stlerr.CodeInvalid, "set_mtu", string(link.ID), string(link.Backend), "MTU edit requires exact saved local intent")
	}
	tuningEdit := queueEdit || mtuEdit
	if localTransition && (!link.Backend.SupportsLocalActivation() || (prior.Desired != link && !tuningEdit)) {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, string(request.Operation), string(link.ID), string(link.Backend), "local lifecycle transition requires an exact committed supported Link")
	}
	if request.Operation == backend.OperationEnsure && prior.Paused && !request.ResumePaused {
		return Result{}, pausedLinkError("ensure", link)
	}
	// Retained-interface tuning changes only endpoint-local policy. Backend
	// plans, ownership checks and crash journals remain bound to the exact
	// previously committed configuration until the atomic State publication.
	publicationRequest := request
	if tuningEdit && link.Backend.UsesKernelTXQueue() {
		request.Link = prior.Desired
		link = request.Link
	}
	if link.Backend == domain.BackendWireGuardQUIC {
		ctx, err = e.quicInitialContext(ctx, link, prior)
		if err != nil {
			return Result{}, contextualize(err, stlerr.CodeConflict, string(request.Operation), link, "QUIC original generation admission failed")
		}
	}
	var trustedWSSBoot string
	var manualWSSRestore, newWSSOriginal bool
	if link.Backend == domain.BackendWireGuardWSS {
		// This source is optional for initial provisioning in unsupported
		// namespaces. Without provenance, absence of the original can NEVER
		// authorize an automatic future Remove/RestoreAll.
		if e.kernelBootID != nil {
			if boot, readErr := e.kernelBootID(); readErr == nil && hostidentity.ValidBootID(boot) {
				trustedWSSBoot = boot
			}
		}
		if prior.Desired.ID == link.ID {
			var contextErr error
			ctx, contextErr = backend.WithWSSOrigin(ctx, prior.WSSOrigin)
			if contextErr != nil {
				return Result{}, stlerr.New(stlerr.CodeState, "wss_original_object",
					string(link.ID), "wireguard-wss", "committed Link lacks original WSS creation-object identity")
			}
			// A manually reconciled legacy repair has an independent, narrowly
			// scoped one-use kernel-extinction witness. It cannot authorize
			// Remove or same-kernel repair after it has been spent.
			if prior.WSSColdBootRestore != (state.WSSColdBootRestore{}) {
				if (request.Operation != backend.OperationEnsure && request.Operation != backend.OperationPause) ||
					!prior.WSSColdBootRestore.AvailableOn(trustedWSSBoot) {
					return Result{}, fmt.Errorf("WSS manual cold-boot restore authorization unavailable or already spent")
				}
				manualWSSRestore = true
			}
			// Ordinary trusted-birth admission remains distinct from manual
			// legacy recovery. Neither local emptiness nor an ordinary no-op
			// may mint birth-generation evidence.
			if manualWSSRestore || (prior.WSSKernelBootSource == hostidentity.VerifiedHostBootSourceV1 &&
				hostidentity.ValidBootID(prior.WSSKernelBootID) && trustedWSSBoot != "" &&
				trustedWSSBoot != prior.WSSKernelBootID) {
				ctx, contextErr = backend.WithWSSColdBootExtinct(ctx, link.ID)
				if contextErr != nil {
					return Result{}, contextErr
				}
			}
		}
	}
	impl, ok := e.backends.Get(link.Backend)
	if !ok {
		return Result{}, stlerr.New(stlerr.CodeUnsupported, string(request.Operation), string(link.ID), string(link.Backend), "backend is not registered")
	}

	if _, supported := impl.(backend.LocalRecoveryObserver); supported && state.SupportsLocalHostRecovery(link.Backend) {
		current, loadErr := e.store.Load(ctx)
		if loadErr != nil {
			return Result{}, contextualize(loadErr, stlerr.CodeState, string(request.Operation), link, "cannot load local recovery reservation")
		}
		if _, reconcileErr := e.reconcileLocalHostLocked(ctx, current, link.ID); reconcileErr != nil {
			return Result{}, reconcileErr
		}
	}

	inspectLink := link
	if tuningEdit && link.Backend == domain.BackendMASQUE {
		inspectLink = prior.Desired
	}
	observed, err := impl.Inspect(ctx, inspectLink)
	if err != nil {
		return Result{}, contextualize(err, stlerr.CodeInspect, string(request.Operation), link, "backend inspection failed")
	}
	evidence.Stage = "plan"
	plan, err := impl.Plan(ctx, request, observed)
	if err != nil {
		return Result{}, contextualize(err, stlerr.CodePlan, string(request.Operation), link, "backend planning failed")
	}
	if plan == nil {
		return Result{}, stlerr.New(stlerr.CodeInternal, string(request.Operation), string(link.ID), string(link.Backend), "backend returned a nil plan")
	}

	resources, err := validatedClaims(plan.Resources())
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodePlan, string(request.Operation), string(link.ID), string(link.Backend), "backend plan contains an invalid resource claim", err)
	}
	lockClaims, err := resourceLockClaims(prior.OwnedResources, resources)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend), "cannot derive resource locks", err)
	}
	resourceRelease, err := e.locks.Acquire(ctx, lockClaims)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend), "cannot lock Link resources", err)
	}
	defer func() {
		if unlockErr := resourceRelease(); unlockErr != nil && isRestoreAttempt(ctx) {
			err = stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend), "cannot release Link resource locks", errors.Join(err, unlockErr))
		}
	}()

	// Resource locks can wait behind another Link operation. Refresh observed and
	// persisted state after acquiring them so stale plans cannot silently claim a
	// resource that was committed while this operation waited.
	observed, err = impl.Inspect(ctx, inspectLink)
	if err != nil {
		return Result{}, contextualize(err, stlerr.CodeInspect, string(request.Operation), link, "backend re-inspection failed")
	}
	fresh, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend), "cannot reload local state", err)
	}
	if _, _, err := replacementAdmission(ctx, fresh, link, request.Operation); err != nil {
		return Result{}, err
	}
	if (localTransition || tuningEdit) && !stateMatchesPrior(fresh, link.ID, prior) {
		return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation), string(link.ID), string(link.Backend), "committed lifecycle intent changed under resource locks")
	}
	if stored, exists := fresh.Find(link.ID); exists && stored.Paused && request.Operation == backend.OperationEnsure && !request.ResumePaused {
		return Result{}, pausedLinkError("ensure", link)
	}
	if request.Operation == backend.OperationPause || request.RestartLocal || tuningEdit {
		dependents := KnownLocalDependents(fresh, link.ID)
		defer func() { result.DependentLinks = dependents }()
		if request.ExpectedDependents != nil && !slices.Equal(dependents, *request.ExpectedDependents) {
			denied := stlerr.New(stlerr.CodeConflict, "local_activation", string(link.ID), string(link.Backend), "known dependent Links changed since preview")
			denied.ReasonCode = "saved_link_preview_changed"
			return Result{}, denied
		}
		if len(dependents) > 0 && !request.AllowDependent && !plan.Empty() {
			denied := stlerr.New(stlerr.CodeConflict, "local_activation", string(link.ID), string(link.Backend), "known configured dependent Links may lose connectivity")
			denied.ReasonCode = "local_activation_dependents"
			ids := make([]string, 0, len(dependents))
			for _, id := range dependents {
				ids = append(ids, string(id))
			}
			denied.NextStep = "Review dependent Links " + strings.Join(ids, ", ") + "; explicitly allow dependent disruption with --allow-dependent if intended."
			return Result{}, denied
		}
	}
	if stored, exists := fresh.Find(link.ID); exists && stored.WSSSupersededBy != "" &&
		request.Operation == backend.OperationEnsure {
		blocked := stlerr.New(stlerr.CodeConflict, "ensure", string(link.ID),
			"wireguard-wss", "superseded WSS original cannot be restored or re-ensured")
		blocked.ReasonCode = "wss_original_superseded"
		return Result{}, blocked
	}
	if blocked := LocalHostRecoveryRequired(fresh, link.ID, string(request.Operation)); blocked != nil {
		return Result{}, blocked
	}
	if _, pending := fresh.FindMASQUEOperation(link.ID); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation),
			string(link.ID), string(link.Backend),
			"unfinished MASQUE pre-effect journal: no host mutation permitted")
	}
	if _, reserved := fresh.FindSpoofRemovalReceipt(link.ID); reserved {
		return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation), string(link.ID), "spoof", "retired Spoof identity cannot be reused")
	}
	if _, reserved := fresh.FindMASQUERemovalReceipt(link.ID); reserved {
		return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation),
			string(link.ID), string(link.Backend), "MASQUE removed Link remains reserved")
	}
	if blocked := QUICActivationRecoveryRequired(fresh, link.ID, string(request.Operation)); blocked != nil {
		return Result{}, blocked
	}
	if _, pending := fresh.FindQUICCrashOperation(link.ID); pending {
		return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation),
			string(link.ID), string(link.Backend),
			"unfinished QUIC pre-effect journal: no host mutation permitted")
	}
	if _, abandoned := fresh.FindQUICAbandonmentReceipt(link.ID); abandoned {
		return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation), string(link.ID), string(link.Backend), "abandoned QUIC identity remains reserved; no host mutation permitted")
	}
	if blocked := WSSRecoveryRequired(fresh, link.ID, string(request.Operation)); blocked != nil {
		return Result{}, blocked
	}
	if link.Backend == domain.BackendWireGuardWSS && prior.Desired.ID == link.ID {
		current, present := fresh.Find(link.ID)
		if !present || current.Desired != prior.Desired || current.WSSOrigin != prior.WSSOrigin ||
			current.WSSFiles != prior.WSSFiles || current.WSSKernelBootID != prior.WSSKernelBootID ||
			current.WSSKernelBootSource != prior.WSSKernelBootSource ||
			current.WSSColdBootRestore != prior.WSSColdBootRestore ||
			current.WSSSupersededBy != prior.WSSSupersededBy ||
			!slices.Equal(current.OwnedResources, prior.OwnedResources) {
			return Result{}, fmt.Errorf("committed WSS original generation changed after resource locks")
		}
	}
	if link.Backend == domain.BackendWireGuardWSS && prior.Desired.ID == link.ID {
		indexObs, ok := observed.(interface{ WSSOriginalIfIndex() int })
		if !ok {
			return Result{}, fmt.Errorf("WSS backend lacks explicit original-ifindex observation")
		}
		if indexObs.WSSOriginalIfIndex() <= 0 {
			if !backend.HasWSSColdBootExtinctionWitness(ctx, link.ID) {
				blocked := stlerr.New(stlerr.CodeConflict, "wss_original", string(link.ID),
					string(domain.BackendWireGuardWSS),
					"original committed WSS WG missing locally in this kernel generation; preserve State and credentials")
				blocked.ReasonCode = "wss_original_unverified"
				return Result{}, blocked
			}
			verifier, ok := impl.(interface {
				CrashHostVacant(context.Context, backend.Observation) (bool, error)
			})
			if !ok {
				return Result{}, fmt.Errorf("WSS backend lacks strict post-reboot global vacancy verification")
			}
			vacant, vacancyErr := verifier.CrashHostVacant(ctx, observed)
			if vacancyErr != nil || !vacant {
				return Result{}, fmt.Errorf("WSS post-reboot original host vacancy is unverified: %w", errors.Join(vacancyErr, backend.ErrIndeterminateHostEffect))
			}
			newWSSOriginal = request.Operation == backend.OperationEnsure
		} else if manualWSSRestore {
			// Reconciliation proved vacancy. A subsequently visible object
			// might be foreign or an interrupted new creation, not a
			// historical original that may be silently adopted.
			return Result{}, fmt.Errorf("WSS manually recovered original is unexpectedly visible; preserve authorization and inspect ownership")
		}
	}
	if link.Backend == domain.BackendIPsec {
		_, removal := fresh.FindIPsecRemoveOperation(link.ID)
		if !removal || request.Operation != backend.OperationRemove || !request.IPsecRemoveRecovery {
			if pending := ipsecRecoveryRequired(fresh, link.ID); pending != nil {
				return Result{}, pending
			}
			if request.IPsecRemoveRecovery {
				return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_remove", string(link.ID), "ipsec",
					"durable IPsec Remove authorization vanished")
			}
		}
	}
	if request.Operation == backend.OperationEnsure {
		if staged, exists := fresh.FindPendingIPsec(link.ID); exists {
			if !activateIPsec || link.Backend != domain.BackendIPsec || staged.Link != link {
				return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(link.ID), string(link.Backend), "IPsec credential intent reserves Link identity")
			}
		} else if activateIPsec {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_activate", string(link.ID), "ipsec", "exact protected pending intent missing")
		}
		if activateIPsec {
			if _, exists := fresh.FindIPsecVICIOperation(link.ID); exists {
				return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_activate", string(link.ID), "ipsec", "prior IPsec daemon transaction needs explicit reconciliation")
			}
		}
		if err := rejectEnsureResourceConflicts(ctx, fresh, link, resources); err != nil {
			return Result{}, err
		}
		if entry, pending := fresh.FindPendingSender(link.ID); pending {
			if senderDigest == "" || entry.Link != link || entry.HandoffSHA256 != senderDigest {
				return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(link.ID), string(link.Backend),
					"another sender transaction reserves this Link identity")
			}
		} else if senderDigest != "" {
			// A committed exact desired Link is sufficient after an earlier
			// successful commit consumed the pending record atomically.
			committed, exists := fresh.Find(link.ID)
			if !exists || committed.Desired != link {
				return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(link.ID), string(link.Backend),
					"missing exact pending sender intent")
			}
		}
		if _, removed := fresh.FindRemovalReceipt(link.ID); removed {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ensure", string(link.ID), string(link.Backend),
				"previous removal authorization was not invalidated")
		}
	}
	if spoofProvision != nil {
		if link.Backend != domain.BackendSpoof || request.Operation != backend.OperationEnsure {
			return Result{}, errors.New("Spoof credential provision requires an Engine Ensure transaction")
		}
		// A confirmed conflict must never stage a new protected key. Once
		// this point is reached, resource locks remain held through Apply and
		// State commit. Uncertain later host effects intentionally retain the
		// key for original-Link reconciliation rather than deleting it blindly.
		if err := spoofProvision(); err != nil {
			return Result{}, stlerr.WithEvidence(
				stlerr.Wrap(stlerr.CodeState, "spoof_provision", string(link.ID), string(link.Backend),
					"protected Spoof identity/config cannot be staged; no host mutation attempted", err),
				stlerr.OperationEvidence{Stage: "credential_provision", HostMutation: "not_attempted",
					DesiredState: "no_commit_attempted", Rollback: "not_required", CredentialProvision: "attempted"})
		}
	}
	var retainedManagedIndex int
	if retained, ok := plan.(interface{ ManagedRetainedActivationIndex() int }); ok {
		retainedManagedIndex = retained.ManagedRetainedActivationIndex()
	}
	var preparedQUIC state.QUICCrashOperation
	var quicGeneration state.QUICGeneration
	var quicRuntime backend.ManagedQUICBackend
	if link.Backend == domain.BackendWireGuardQUIC {
		var admitted bool
		quicRuntime, admitted = impl.(backend.ManagedQUICBackend)
		if !admitted {
			return Result{}, fmt.Errorf("managed QUIC backend lacks retained transaction authority")
		}
		if prior.Desired.ID == link.ID {
			current, present := fresh.Find(link.ID)
			if !present || !sameQUICRecord(current, prior) {
				return Result{}, fmt.Errorf("committed QUIC generation changed under locks")
			}
			index, ok := observed.(interface{ QUICOriginalIfIndex() int })
			if !ok {
				return Result{}, fmt.Errorf("QUIC original kernel observation unavailable")
			}
			if backend.HasQUICColdBootExtinctionWitness(ctx, link.ID) {
				if index.QUICOriginalIfIndex() != 0 {
					return Result{}, fmt.Errorf("current-boot QUIC replacement cannot be adopted")
				}
				vacant, err := quicRuntime.QUICHostVacant(ctx, link)
				if err != nil {
					return Result{}, fmt.Errorf("QUIC post-reboot host vacancy unverified: %w", err)
				}
				if !vacant {
					return Result{}, fmt.Errorf("QUIC post-reboot host vacancy unverified")
				}
			} else if index.QUICOriginalIfIndex() != prior.QUICGeneration.WGIfIndex {
				return Result{}, fmt.Errorf("QUIC original kernel interface missing or changed in the same boot; retain owner and claims")
			}
		} else if plan.Empty() {
			return Result{}, fmt.Errorf("fresh QUIC requires positive original creation")
		}
		// Only a fully vacant committed original from an independently
		// verified extinct kernel generation can avoid launch/rollback
		// executable admission. Its recorded material and Remove journal
		// are still required; no host Apply is possible for this plan.
		coldVacantRemove := request.Operation == backend.OperationRemove &&
			prior.Desired.ID == link.ID && plan.Empty() &&
			backend.HasQUICColdBootExtinctionWitness(ctx, link.ID)
		var original *state.QUICGeneration
		if prior.Desired.ID == link.ID {
			g := prior.QUICGeneration
			original = &g
		}
		// A retained preflight is read-only and uses the same original
		// descriptors as the later journal-bound validation. Reject an
		// observed conflict before reserving a new operation.
		if retainedManagedIndex > 0 {
			evidence.Stage = "validate"
			readScope, closeRead, readErr := quicRuntime.BeginQUIC(ctx, link, original)
			if readErr != nil || closeRead == nil {
				return Result{}, contextualize(errors.Join(readErr, fmt.Errorf("QUIC retained preflight scope unavailable")), stlerr.CodeValidate, string(request.Operation), link, "original scope unverified")
			}
			readErr = impl.Validate(readScope, request, observed, plan)
			closeErr := closeRead()
			if readErr != nil || closeErr != nil {
				return Result{}, contextualize(errors.Join(readErr, closeErr), stlerr.CodeValidate, string(request.Operation), link, "QUIC retained preflight failed")
			}
		}
		prepareCtx := ctx
		var prepareErr error
		evidence.Stage = "quic_prepare"
		defer func() {
			if err == nil || preparedQUIC.Managed == nil || !preparedQUIC.Managed.RetainedActivation {
				return
			}
			readCtx, cancel := context.WithTimeout(context.WithoutCancel(prepareCtx), 30*time.Second)
			defer cancel()
			current, readErr := e.store.Load(readCtx)
			op, found := current.FindQUICCrashOperation(link.ID)
			if readErr == nil && found && sameQUICOperation(op, preparedQUIC) {
				err = withRecoveryGuidance(err, QUICActivationRecoveryRequired(current, link.ID, string(request.Operation)))
				return
			}
			if prepareErr != nil {
				var publicationErr *state.PublicationError
				definite := readErr == nil && !found && stateMatchesPrior(current, link.ID, prior) && !errors.As(prepareErr, &publicationErr)
				err = withRecoveryGuidance(err, quicActivationPrepareGuidance(link.ID, definite))
			}
		}()
		var preparedCtx context.Context
		preparedCtx, preparedQUIC, prepareErr = e.prepareManagedQUIC(ctx, request, prior, resources, !plan.Empty(), retainedManagedIndex)
		if prepareErr != nil {
			return Result{}, contextualize(prepareErr, stlerr.CodeState, "quic_prepare", link, "managed QUIC preparation failed; preserve any journal and material")
		}
		ctx = preparedCtx
		if coldVacantRemove {
			vacant, vacancyErr := quicRuntime.QUICHostVacant(ctx, link)
			if vacancyErr != nil || !vacant {
				return Result{}, fmt.Errorf("QUIC cold removal vacancy changed; preserve exact journal")
			}
		} else {
			var closeScope func() error
			ctx, closeScope, err = quicRuntime.BeginQUIC(ctx, link, original)
			if err != nil {
				return Result{}, contextualize(err, stlerr.CodeValidate, "quic_begin", link, "managed QUIC retained identity scope unavailable")
			}
			if closeScope == nil {
				return Result{}, fmt.Errorf("managed QUIC scope did not provide descriptor cleanup")
			}
			defer func() { _ = closeScope() }()
		}
		if provision, ok := ctx.Value(quicProvisionKey{}).(*quicProvision); ok && provision.publishHandoff != nil {
			if err := provision.publishHandoff(); err != nil {
				return Result{}, contextualize(err, stlerr.CodeState, "quic_handoff", link, "protected QUIC handoff publication failed; no host Apply")
			}
		}
	}
	// The final observed inventory (after resource locks) is authoritative
	// for refusing to adopt an interface with no committed Link identity.
	mtuObservedBefore := false
	if request.Operation == backend.OperationEnsure {
		for _, claim := range observed.ObservedResources() {
			if claim.Kind == domain.ResourceInterface {
				mtuObservedBefore = true
				break
			}
		}
	}
	evidence.Stage = "validate"
	if err := e.validateReplacementEffect(ctx, fresh, request, impl, observed, plan, resources); err != nil {
		return Result{}, contextualize(err, stlerr.CodeValidate, string(request.Operation), link, "backend validation failed")
	}

	// A retained native device and a verified vacant native device are
	// different admissions. Capture the locked, validated observation before
	// Apply, including nonempty plans that only repair ancillary resources.
	var nativeMTUEditBefore backend.LocalActivation
	if mtuEdit && request.Operation == backend.OperationEnsure &&
		(link.Backend.SupportsNativeRemoveMTURestore() || link.Backend == domain.BackendIPsec) &&
		(publicationRequest.Link.MTU.Mode == domain.MTUAuto || publicationRequest.Link.MTU.Mode == domain.MTUManual) {
		witness, ok := observed.(interface {
			LocalActivation() backend.LocalActivation
		})
		if !ok {
			return Result{}, fmt.Errorf("native MTU edit requires a validated interface observation")
		}
		nativeMTUEditBefore = witness.LocalActivation()
		switch nativeMTUEditBefore.State {
		case "up", "down":
			if nativeMTUEditBefore.IfIndex <= 0 {
				return Result{}, fmt.Errorf("native MTU edit original interface index unverified")
			}
		case "absent":
			if nativeMTUEditBefore.IfIndex != 0 || plan.Empty() {
				return Result{}, fmt.Errorf("native MTU edit reconstruction not established")
			}
		default:
			return Result{}, fmt.Errorf("native MTU edit original interface state unverified")
		}
	}

	// Capture actual endpoint-local values before a native destructive
	// transition. Only the adapter's verified restoration may authorize
	// compensation on the recreated interface.
	var nativeRemoveTuningRestore func(context.Context, int) error
	if request.Operation == backend.OperationRemove && link.Backend.SupportsNativeRemoveMTURestore() &&
		(link.MTU.Mode == domain.MTUManual || link.MTU.Mode == domain.MTUAuto || link.TXQueue.Managed) {
		identity, ok := observed.(interface{ NativeRemoveOwnedIndex(domain.Link) int })
		if !ok {
			return Result{}, fmt.Errorf("managed native Remove lacks a verified interface witness")
		}
		originalIndex := identity.NativeRemoveOwnedIndex(link)
		if originalIndex == 0 && len(observed.ObservedResources()) != 0 {
			return Result{}, fmt.Errorf("managed native Remove interface ownership is unverified")
		}
		if originalIndex > 0 {
			nativeRemoveTuningRestore, err = e.captureNativeRemoveTuning(ctx, request, impl, observed, originalIndex, prior.OwnedResources)
			if err != nil {
				return Result{}, err
			}
		}
	}

	// Existing credential hashes are immutable. Re-Ensure cannot silently
	// authorize a same-name replacement as a new issuance generation.
	if link.Backend == domain.BackendWireGuardWSS && (request.Operation == backend.OperationEnsure || request.Operation == backend.OperationPause) &&
		prior.Desired.ID == link.ID {
		if e.wssRetirement == nil {
			return Result{}, stlerr.New(stlerr.CodeState, "wss_identity", string(link.ID), "wireguard-wss",
				"protected WSS identity attestation not configured")
		}
		original, err := e.wssRetirement.CaptureIdentity(ctx, link)
		if err != nil {
			return Result{}, contextualize(err, stlerr.CodeState, "wss_identity", link,
				"cannot verify original WSS credential contents")
		}
		if original != prior.WSSFiles {
			return Result{}, stlerr.New(stlerr.CodeConflict, "wss_identity", string(link.ID), "wireguard-wss",
				"original WSS credential generation changed")
		}
	}
	ipsecRetirementDigest := ""
	ipsecRetirementAbsent := false
	if request.Operation == backend.OperationRemove && link.Backend == domain.BackendIPsec {
		// Credential-free finalization is exclusively for a real operational
		// backend plan whose fresh locked state proved all IPsec resources
		// absent. An arbitrary fake plan cannot mint a PSK-absent receipt.
		if _, operational := impl.(*ipsec.OperationalBackend); operational {
			if absence, ok := plan.(interface{ IPsecCredentialAbsent() bool }); ok && absence.IPsecCredentialAbsent() {
				if verifier, ok := impl.(interface{ VerifyCredentialAbsent(domain.LinkID) error }); !ok || verifier.VerifyCredentialAbsent(link.ID) != nil {
					return Result{}, stlerr.New(stlerr.CodeState, "ipsec_remove", string(link.ID), "ipsec", "protected IPsec PSK absence is not independently verified")
				}
				ipsecRetirementAbsent = true
			}
		}
		if !ipsecRetirementAbsent {
			fingerprint, ok := impl.(interface {
				CredentialDigest(domain.LinkID) (string, error)
			})
			if !ok {
				return Result{}, stlerr.New(stlerr.CodeUnsupported, "ipsec_remove", string(link.ID), "ipsec",
					"IPsec backend lacks protected credential retirement binding")
			}
			digest, err := fingerprint.CredentialDigest(link.ID)
			if err != nil {
				return Result{}, stlerr.New(stlerr.CodeState, "ipsec_remove", string(link.ID), "ipsec",
					"protected IPsec rollback/retirement credential cannot be verified")
			}
			ipsecRetirementDigest = digest
		}
	}
	changed := !plan.Empty()
	if link.Backend == domain.BackendWireGuardWSS && request.Operation == backend.OperationEnsure {
		if prior.Desired.ID != link.ID {
			newWSSOriginal = true
		}
		if newWSSOriginal && (!changed || trustedWSSBoot == "" && manualWSSRestore) {
			return Result{}, fmt.Errorf("WSS missing original requires a verifiable non-empty new-generation Apply")
		}
	}
	if activateIPsec {
		if !changed {
			return Result{}, stlerr.New(stlerr.CodeConflict, "ipsec_activate", string(link.ID), "ipsec", "staged IPsec activation has no vacant resources to create")
		}
		// Prepare a durable *public* journal BEFORE any VICI or kernel write.
		// This is not itself an ownership permit; Validate above must pass
		// the dedicated runtime-admission and observed-vacancy gate.
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return Result{}, stlerr.New(stlerr.CodeState, "ipsec_activate", string(link.ID), "ipsec", "cannot create private transaction nonce")
		}
		if err := e.store.Update(ctx, func(s *state.Snapshot) error {
			pending, ok := s.FindPendingIPsec(link.ID)
			if !ok || pending.Link != link {
				return fmt.Errorf("IPsec pending activation identity changed")
			}
			if _, exists := s.FindIPsecVICIOperation(link.ID); exists {
				return fmt.Errorf("previous IPsec journal exists")
			}
			if _, exists := s.Find(link.ID); exists {
				return fmt.Errorf("IPsec activation Link already committed")
			}
			s.IPsecVICIOperations = append(s.IPsecVICIOperations,
				state.IPsecVICIOperation{Intent: pending, Nonce: hex.EncodeToString(nonce[:]), Phase: state.IPsecVICIPrepared})
			return nil
		}); err != nil {
			return Result{}, stlerr.New(stlerr.CodeState, "ipsec_activate", string(link.ID), "ipsec", "IPsec activation journal could not be durably prepared; no backend Apply invoked")
		}
	}
	// Administrative state changes on an existing IPsec interface have
	// index-verified compensation, not VICI/XFRM creation semantics.
	requiresIPsecDevice := false
	retainedIPsecIndex := 0
	if link.Backend == domain.BackendIPsec && request.Operation == backend.OperationEnsure {
		if currentPlan, ok := plan.(interface{ NeedsIPsecXFRMCreate() bool }); ok {
			requiresIPsecDevice = currentPlan.NeedsIPsecXFRMCreate()
		}
		if currentPlan, ok := plan.(interface{ IPsecRetainedIfIndex() int }); ok {
			retainedIPsecIndex = currentPlan.IPsecRetainedIfIndex()
		}
	}
	reapplyIPsec := link.Backend == domain.BackendIPsec && request.Operation == backend.OperationEnsure &&
		!activateIPsec && changed
	requiresVICILoad := false
	if reapplyIPsec {
		if specialized, ok := plan.(interface{ NeedsIPsecVICILoad() bool }); !ok {
			return Result{}, stlerr.New(stlerr.CodeUnsupported, "ipsec_reapply", string(link.ID), "ipsec",
				"IPsec reapply plan lacks durable VICI mutation description")
		} else {
			requiresVICILoad = specialized.NeedsIPsecVICILoad()
		}
		if _, generationBound := plan.(interface{ IPsecRetainedIfIndex() int }); generationBound {
			reapplyIPsec = requiresVICILoad || requiresIPsecDevice
		}
	}
	// A pure administrative transition of a retained XFRM device does
	// not change MTU intent. Actual VICI/XFRM reconstruction and ordinary
	// Ensure/Edit retain canonical MTU validation on the proven generation.
	preserveIPsecMTU := retainedIPsecIndex > 0 && localTransition &&
		prior.Desired == link && !requiresIPsecDevice && !requiresVICILoad
	var preparedIPsecReapply state.IPsecReapplyOperation
	var preparedXFRMNonce string
	if reapplyIPsec {
		// If preparation or a later effect fails, retain the exact journal
		// and expose only a safe, phase-specific recovery direction.
		defer func() {
			if err == nil || preparedIPsecReapply.Nonce == "" {
				return
			}
			readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if current, readErr := e.store.Load(readCtx); readErr == nil {
				if op, found := current.FindIPsecReapplyOperation(link.ID); found && op.Nonce == preparedIPsecReapply.Nonce {
					guidance := ipsecRecoveryRequired(current, link.ID)
					if errors.Is(err, backend.ErrIndeterminateHostEffect) {
						guidance = ipsecOwnerVerificationRequired(link.ID, "IPsec original host generation is unverified; preserve its journal")
					}
					err = withRecoveryGuidance(err, guidance)
				}
			}
		}()
		// The recovery journal is bound to the exact committed Link,
		// whereas MTU editing submits a new desired policy. Do not stage
		// an incompatible journal or combine two different transitions.
		// An unchanged policy can still repair the committed Link.
		if request.Prior != nil && request.Prior.MTU != publicationRequest.Link.MTU {
			blocked := stlerr.New(stlerr.CodeConflict, "ipsec_reapply", string(link.ID), "ipsec",
				"IPsec requires local resource reconstruction before changing its saved MTU policy; no changes made")
			blocked.ReasonCode = "ipsec_mtu_repair_required"
			blocked.NextStep = "Run stl link repair " + string(link.ID) + " --confirm " + string(link.ID) +
				" (or My tunnels -> Repair tunnel). After successful local Repair, retry the MTU edit. If Repair fails, follow its recovery guidance."
			return Result{}, blocked
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return Result{}, stlerr.New(stlerr.CodeState, "ipsec_reapply", string(link.ID), "ipsec", "cannot allocate IPsec reapply nonce")
		}
		preparedIPsecReapply = state.IPsecReapplyOperation{
			Intent: link, Nonce: hex.EncodeToString(nonce[:]), Phase: state.IPsecVICIPrepared,
		}
		if prior.Paused && request.ResumePaused {
			credential, ok := impl.(interface {
				CredentialDigest(domain.LinkID) (string, error)
			})
			if !ok {
				return Result{}, fmt.Errorf("paused IPsec reconstruction lacks protected credential identity")
			}
			digest, digestErr := credential.CredentialDigest(link.ID)
			if digestErr != nil {
				return Result{}, contextualize(digestErr, stlerr.CodeState, "ipsec_reapply", link, "original protected IPsec credential cannot be verified")
			}
			preparedIPsecReapply.PausedPSKSHA256 = digest
			preparedIPsecReapply.RetainedIfIndex = retainedIPsecIndex
		}
		// Reserve a durable committed-Link recovery identity BEFORE any
		// XFRM/VICI write. Unexpected interruption blocks future Ensure/
		// Remove/Connect, not silently adopt or reload same-name objects.
		if err := e.store.Update(ctx, func(s *state.Snapshot) error {
			current, exists := s.Find(link.ID)
			if !exists || current.Desired != link || !stateMatchesPrior(*s, link.ID, prior) {
				return fmt.Errorf("IPsec committed Link identity changed")
			}
			if _, prev := s.FindIPsecReapplyOperation(link.ID); prev {
				return fmt.Errorf("IPsec reapply transaction already in progress")
			}
			if _, pending := s.FindPendingIPsec(link.ID); pending {
				return fmt.Errorf("IPsec Link not exclusively committed")
			}
			s.IPsecReapplyOperations = append(s.IPsecReapplyOperations, preparedIPsecReapply)
			return nil
		}); err != nil {
			return Result{}, stlerr.New(stlerr.CodeState, "ipsec_reapply", string(link.ID), "ipsec",
				"cannot durably prepare recovery transaction; no backend Apply")
		}
	}
	// Persist a per-Link XFRM creation journal before invoking the kernel.
	// The device's original ifindex is later fsynced while still unaliased.
	if requiresIPsecDevice {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return Result{}, stlerr.New(stlerr.CodeState, "ipsec_xfrm", string(link.ID), "ipsec",
				"cannot allocate durable XFRM creation identity")
		}
		if err := e.store.Update(ctx, func(s *state.Snapshot) error {
			if _, exists := s.FindIPsecXFRMOperation(link.ID); exists {
				return fmt.Errorf("earlier XFRM creation is not reconciled")
			}
			if pending, exists := s.FindPendingIPsec(link.ID); exists {
				vici, ready := s.FindIPsecVICIOperation(link.ID)
				if pending.Link != link || !ready || vici.Phase != state.IPsecVICIPrepared {
					return fmt.Errorf("new XFRM device lacks protected pending transaction")
				}
			} else {
				committed, hasLink := s.Find(link.ID)
				vici, ready := s.FindIPsecReapplyOperation(link.ID)
				if !hasLink || committed.Desired != link || !ready ||
					vici.Intent != link || vici.Phase != state.IPsecVICIPrepared {
					return fmt.Errorf("restored XFRM device lacks committed owner journal")
				}
			}
			preparedXFRMNonce = hex.EncodeToString(nonce[:])
			s.IPsecXFRMOperations = append(s.IPsecXFRMOperations, state.IPsecXFRMOperation{
				Intent: link, Nonce: preparedXFRMNonce, Phase: state.IPsecXFRMPrepared})
			return nil
		}); err != nil {
			return Result{}, stlerr.New(stlerr.CodeState, "ipsec_xfrm", string(link.ID), "ipsec",
				"XFRM pre-effect intent not durably published; no device creation attempted")
		}
	}
	// Committed IPsec Remove must be durable BEFORE the first VICI/SA/kernel
	// teardown effect. An uncertain phase cannot be automatically replayed
	// or compensated by reloading the shared PSK.
	if request.Operation == backend.OperationRemove && link.Backend == domain.BackendIPsec {
		if _, operational := impl.(*ipsec.OperationalBackend); operational && !request.IPsecRemoveRecovery {
			profile, profileErr := ipsec.NewProfile(link)
			if profileErr != nil {
				return Result{}, stlerr.New(stlerr.CodeInvalid, "ipsec_remove", string(link.ID), "ipsec", "invalid committed IPsec removal identity")
			}
			originalIndex := 0
			if o, ok := observed.(interface{ RemovalIfIndex() int }); ok {
				originalIndex = o.RemovalIfIndex()
			}
			boot, source := "", ""
			if originalIndex > 0 && e.kernelBootID != nil {
				if got, readErr := e.kernelBootID(); readErr == nil && hostidentity.ValidBootID(got) {
					boot, source = got, hostidentity.VerifiedHostBootSourceV1
				}
			}
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return Result{}, stlerr.New(stlerr.CodeState, "ipsec_remove", string(link.ID), "ipsec",
					"cannot create protected IPsec Remove transaction identity")
			}
			if err := e.store.Update(ctx, func(s *state.Snapshot) error {
				rec, present := s.Find(link.ID)
				if !present || rec.Desired != link || !ipsecClaimsRecordedEngine(rec.OwnedResources, profile) {
					return fmt.Errorf("IPsec committed owner identity changed")
				}
				if _, collision := s.FindIPsecRemoveOperation(link.ID); collision {
					return fmt.Errorf("IPsec Remove transaction already exists")
				}
				s.IPsecRemoveOperations = append(s.IPsecRemoveOperations, state.IPsecRemoveOperation{
					Intent: link, Nonce: hex.EncodeToString(nonce[:]), Phase: state.IPsecRemovePrepared,
					IfIndex: originalIndex, KernelBootID: boot, KernelBootSource: source})
				return nil
			}); err != nil {
				return Result{}, stlerr.New(stlerr.CodeState, "ipsec_remove", string(link.ID), "ipsec",
					"cannot durably prepare IPsec Remove before host effect")
			}
		}
	}
	var preparedWSS state.WSSCrashOperation
	postPreparePrior := prior
	if changed && link.Backend == domain.BackendWireGuardWSS {
		// WSS creates an nft guard before kernel WG; power loss at ANY
		// subsequent step must retain a durable quarantine/reservation.
		var prepareErr error
		evidence.Stage = "wss_prepare"
		defer func() {
			if err == nil || preparedWSS.ActivationIfIndex <= 0 {
				return
			}
			readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			current, readErr := e.store.Load(readCtx)
			op, found := current.FindWSSCrashOperation(link.ID)
			if readErr == nil && found && sameWSSCrashOperation(op, preparedWSS) {
				err = withRecoveryGuidance(err, WSSRecoveryRequired(current, link.ID, string(request.Operation)))
				return
			}
			if prepareErr != nil {
				// No backend Apply was admitted. Absence alone after an
				// uncertain publication is not proof it never happened.
				var publicationErr *state.PublicationError
				definite := readErr == nil && !found && stateMatchesPrior(current, link.ID, prior) &&
					!errors.As(prepareErr, &publicationErr)
				err = withRecoveryGuidance(err, wssActivationPrepareGuidance(link.ID, definite))
			}
		}()
		preparedWSS, prepareErr = e.prepareWSSCrash(ctx, request, prior, resources, manualWSSRestore, retainedManagedIndex)
		if prepareErr != nil {
			return Result{}, prepareErr
		}
		if manualWSSRestore {
			postPreparePrior.WSSColdBootRestore.Spent = true
		}
		if prior.Desired.ID != link.ID {
			ctx, prepareErr = backend.WithWSSOrigin(ctx, preparedWSS.Nonce)
			if prepareErr != nil {
				return Result{}, stlerr.New(stlerr.CodeState, "wss_original_object",
					string(link.ID), "wireguard-wss", "journal original-object nonce invalid after publication")
			}
		}
	}
	var preparedMASQUE state.MASQUEOperation
	if changed && link.Backend == domain.BackendMASQUE {
		// The transient systemd service and its TUN may outlive an
		// interrupted CLI process. Reserve exact desired owner resources
		// DURABLY before entering Apply; never blindly adopt an orphan.
		preparedMASQUE, err = e.prepareMASQUEOperation(ctx, request, prior, resources)
		if err != nil {
			return Result{}, contextualize(err, stlerr.CodeState,
				string(request.Operation), link, "MASQUE durable pre-effect journal unavailable")
		}
	}
	// Managed adapters already reserve the full per-Link resources before
	// Apply. Reuse their exact journals rather than invent a second
	// recovery protocol or authorize retries of unresolved effects.
	if isRestoreAttempt(ctx) && request.Operation == backend.OperationEnsure && prior.Desired == link {
		defer func() {
			if err == nil {
				return
			}
			ev := evidence
			if actual := stlerr.EvidenceOf(err); actual != nil {
				ev = *actual
			}
			switch {
			case preparedWSS.Nonce != "":
				err = e.settleReservedRestoreFailure(ctx, postPreparePrior, resources, preparedWSS.Resources, err, ev, func(s state.Snapshot) bool {
					op, exists := s.FindWSSCrashOperation(link.ID)
					return exists && sameWSSCrashOperation(op, preparedWSS)
				})
			case preparedQUIC.Managed != nil:
				err = e.settleReservedRestoreFailure(ctx, prior, resources, preparedQUIC.Resources, err, ev, func(s state.Snapshot) bool {
					op, exists := s.FindQUICCrashOperation(link.ID)
					return exists && sameQUICOperation(op, preparedQUIC)
				})
			case preparedMASQUE.Nonce != "":
				err = e.settleReservedRestoreFailure(ctx, prior, resources, preparedMASQUE.Resources, err, ev, func(s state.Snapshot) bool {
					return masqueJournalMatches(s, link.ID, preparedMASQUE)
				})
			case preparedIPsecReapply.Nonce != "":
				err = e.settleReservedRestoreFailure(ctx, prior, resources, prior.OwnedResources, err, ev, func(s state.Snapshot) bool {
					op, exists := s.FindIPsecReapplyOperation(link.ID)
					// IPsec phases legitimately advance during backend Apply.
					// Compare the original nonce/intent and all other fields.
					expected := preparedIPsecReapply
					expected.Phase = op.Phase
					device, creating := s.FindIPsecXFRMOperation(link.ID)
					return exists && op == expected &&
						creating == (preparedXFRMNonce != "") &&
						(!creating || (device.Nonce == preparedXFRMNonce && device.Intent == link))
				})
			}
		}()
	}
	var preparedLocal state.LocalHostOperation
	if observer, ok := impl.(backend.LocalRecoveryObserver); ok && state.SupportsLocalHostRecovery(link.Backend) {
		potentialMTU := (request.Operation == backend.OperationEnsure || mtuEdit) && (publicationRequest.Link.MTU.Mode == domain.MTUAuto || publicationRequest.Link.MTU.Mode == domain.MTUManual)
		potentialQueue := link.Backend.UsesKernelTXQueue() && publicationRequest.Link.TXQueue.Managed && (queueEdit || request.Operation == backend.OperationEnsure)
		potentialPersistence := request.Operation == backend.OperationEnsure && e.restorePersistence != nil
		freshOwner := prior.Desired.ID != link.ID
		if changed || potentialMTU || potentialQueue || freshOwner || potentialPersistence {
			evidence.Stage = "local_prepare"
			baseline, readErr := observer.ObserveLocalRecovery(ctx, link)
			if readErr != nil {
				return Result{}, contextualize(readErr, stlerr.CodeInspect, string(request.Operation), link, "cannot capture original local effects before transaction")
			}
			if freshOwner && !baseline.Vacant {
				return Result{}, stlerr.New(stlerr.CodeConflict, string(request.Operation), string(link.ID), string(link.Backend), "uncommitted local effects are not adoptable; verify original vacancy")
			}
			if changed || potentialMTU || potentialQueue || potentialPersistence {
				defer func() {
					if p := recover(); p != nil {
						panic(p)
					}
					if err == nil || preparedLocal.Nonce == "" {
						return
					}
					failureEvidence := evidence
					if actual := stlerr.EvidenceOf(err); actual != nil {
						failureEvidence = *actual
					}
					err = e.settleLocalHostFailure(ctx, preparedLocal, observer, link, baseline, err, failureEvidence)
				}()
				var prepareErr error
				preparedLocal, prepareErr = e.prepareLocalHostOperation(ctx, publicationRequest, prior, resources, baseline)
				if prepareErr != nil {
					return Result{}, contextualize(prepareErr, stlerr.CodeState, string(request.Operation), link, "cannot durably prepare local host effects")
				}
				preparedLocal, prepareErr = e.markLocalHostIssuing(ctx, preparedLocal)
				if prepareErr != nil {
					return Result{}, contextualize(prepareErr, stlerr.CodeState, string(request.Operation), link, "cannot durably mark local host dispatch")
				}
				if preparedLocal.EffectProtocol != "" {
					ctx = e.withLocalEffects(ctx, &preparedLocal)
				}
			}
		}
	}
	var undo backend.Rollback
	if changed {
		evidence.Stage = "apply"
		evidence.HostMutation = "attempted"
		evidence.Rollback = "unavailable"
		if preparedLocal.EffectProtocol == state.LocalSpoofEffectsV1 {
			err = runLocalEffectAction(ctx, "spoof_runtime", func(effectCtx context.Context) error {
				var applyErr error
				undo, applyErr = impl.Apply(effectCtx, request, observed, plan)
				return applyErr
			})
			if undo != nil {
				originalUndo := undo
				undo = func(c context.Context) error {
					return runLocalEffectAction(c, "spoof_runtime", originalUndo)
				}
			}
		} else {
			undo, err = impl.Apply(ctx, request, observed, plan)
		}
		if undo != nil && nativeRemoveTuningRestore != nil {
			backendUndo := undo
			undo = func(undoCtx context.Context) error {
				if err := backendUndo(undoCtx); err != nil {
					return err // Never tune if kernel/backend restoration failed.
				}
				restored, readErr := impl.Inspect(undoCtx, link)
				if readErr != nil {
					return fmt.Errorf("cannot verify native compensation before tuning: %w",
						errors.Join(readErr, backend.ErrIndeterminateHostEffect))
				}
				witness, ok := restored.(interface{ NativeRemoveOwnedIndex(domain.Link) int })
				verifiedIndex := 0
				if ok {
					verifiedIndex = witness.NativeRemoveOwnedIndex(link)
				}
				if verifiedIndex <= 0 {
					return fmt.Errorf("restored native kernel identity is not exclusively owned: %w", backend.ErrIndeterminateHostEffect)
				}
				if restoreErr := nativeRemoveTuningRestore(undoCtx, verifiedIndex); restoreErr != nil {
					return fmt.Errorf("managed native tuning compensation failed: %w",
						errors.Join(restoreErr, backend.ErrIndeterminateHostEffect))
				}
				final, finalErr := impl.Inspect(undoCtx, link)
				if finalErr != nil {
					return fmt.Errorf("native post-tuning restoration identity is unverified: %w",
						errors.Join(finalErr, backend.ErrIndeterminateHostEffect))
				}
				finalWitness, ok := final.(interface{ NativeRemoveOwnedIndex(domain.Link) int })
				if !ok || finalWitness.NativeRemoveOwnedIndex(link) != verifiedIndex {
					return fmt.Errorf("native post-tuning restoration interface changed: %w", backend.ErrIndeterminateHostEffect)
				}
				return nil
			}
		}
		if err != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, contextualize(err, stlerr.CodeApply, string(request.Operation), link, "backend apply failed"))
		}
		if undo == nil {
			return Result{}, stlerr.New(stlerr.CodeInternal, string(request.Operation), string(link.ID), string(link.Backend), "backend changed state without providing rollback")
		}
	}

	// Ordinary WSS Remove must carry positive original-kernel termination
	// evidence before Verify/State/receipt publication. The index witness
	// is issued only after successful Apply that deleted the plan-pinned
	// original kernel ifindex. No-op (missing-WG) Remove requires trusted
	// old-generation extinction from the committed Link, not local vacancy.
	wssOriginalTermination := ""
	verificationCtx := ctx
	if link.Backend == domain.BackendWireGuardWSS && request.Operation == backend.OperationRemove {
		originalIfIndex := 0
		if pinned, ok := plan.(interface{ WSSOriginalRemoveIndex() int }); ok {
			originalIfIndex = pinned.WSSOriginalRemoveIndex()
		}
		if originalIfIndex > 0 && changed {
			indexObs, ok := observed.(interface{ WSSOriginalIfIndex() int })
			if !ok || indexObs.WSSOriginalIfIndex() != originalIfIndex {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_remove_proof", evidence.HostMutation,
					fmt.Errorf("WSS deletion plan does not match the original locked ifindex"))
			}
			witness, witnessErr := backend.WithWSSWGDeleted(ctx, link.ID)
			if witnessErr != nil {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_remove_proof", evidence.HostMutation, witnessErr)
			}
			verificationCtx = witness // Never leak a deletion witness to rollback callbacks.
			wssOriginalTermination = state.WSSOriginalExactIfIndexDeleted
		} else if backend.HasWSSColdBootExtinctionWitness(ctx, link.ID) {
			wssOriginalTermination = state.WSSOriginalKernelGenerationExtinct
		} else {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_remove_proof", evidence.HostMutation,
				fmt.Errorf("WSS original ifindex deletion/kernel generation proof missing; retain committed Link and credentials"))
		}
	}

	quicOriginalTermination := ""
	if link.Backend == domain.BackendWireGuardQUIC && request.Operation == backend.OperationRemove {
		index := 0
		if p, ok := plan.(interface{ QUICOriginalRemoveIndex() int }); ok {
			index = p.QUICOriginalRemoveIndex()
		}
		if changed && index > 0 && index == prior.QUICGeneration.WGIfIndex {
			verificationCtx, err = backend.WithQUICWGDeleted(ctx, link.ID)
			if err != nil {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_remove_proof", evidence.HostMutation, err)
			}
			quicOriginalTermination = state.QUICOriginalExactIfIndexDeleted
		} else if backend.HasQUICColdBootExtinctionWitness(ctx, link.ID) {
			quicOriginalTermination = state.QUICOriginalKernelGenerationExtinct
		} else {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_remove_proof", evidence.HostMutation, fmt.Errorf("original QUIC termination proof missing"))
		}
	}
	// Native adapters preserve their existing pre-Verify MTU ordering.
	// Managed WireGuard and paused edits tune only a verified generation.
	managedWG := link.Backend == domain.BackendWireGuardWSS || link.Backend == domain.BackendWireGuardQUIC
	applyMTU := (request.Operation == backend.OperationEnsure || mtuEdit) &&
		!(link.Backend == domain.BackendMASQUE && (request.Operation == backend.OperationPause || link.MASQUE.MTUTuning != (domain.MASQUEMTUTuning{}))) &&
		!(queueEdit && link.Backend.UsesKernelTXQueue() && plan.Empty()) &&
		(mtuEdit || (!preserveIPsecMTU && !(localTransition && retainedManagedIndex > 0))) &&
		(publicationRequest.Link.MTU.Mode == domain.MTUAuto || publicationRequest.Link.MTU.Mode == domain.MTUManual)
	// An absent native target has no original index. Verify its reconstructed
	// topology first, then use that exact new generation. IPsec instead has
	// an explicit XFRM creation journal and keeps its existing ordering.
	reconstructedNativeMTUEdit := link.Backend.SupportsNativeRemoveMTURestore() && nativeMTUEditBefore.State == "absent"
	deferMTU := managedWG || request.Operation == backend.OperationPause || reconstructedNativeMTUEdit
	applyMTUAtIndex := func(c context.Context, index int) error {
		evidence.Stage = "mtu_apply"
		if e.mtuManager == nil {
			return stlerr.New(stlerr.CodeUnsupported, "managed_mtu", string(link.ID), string(link.Backend), "Engine managed MTU writer is unavailable")
		}
		mtuUndo, mtuChanged, mtuErr := e.mtuManager.Apply(c, publicationRequest, mtuObservedBefore, resources, index)
		if mtuUndo != nil {
			backendUndo := undo
			undo = func(undoCtx context.Context) error {
				if err := mtuUndo(undoCtx); err != nil {
					return err
				}
				if backendUndo != nil {
					return backendUndo(undoCtx)
				}
				return nil
			}
		}
		if mtuChanged {
			changed = true
			evidence.HostMutation = "attempted"
		}
		if mtuErr != nil {
			// A mismatched IPsec MTU observation is not permission to
			// compensate an unverified replacement through another layer.
			if errors.Is(mtuErr, backend.ErrIndeterminateHostEffect) {
				undo = nil
			}
			return contextualize(mtuErr, stlerr.CodeApply, "managed_mtu", link,
				"managed MTU could not be safely applied and verified")
		}
		return nil
	}
	var mtuIPsecDevice state.IPsecXFRMOperation
	if applyMTU && !deferMTU {
		evidence.Stage = "mtu_apply"
		mtuIndex := retainedIPsecIndex
		// Bind every retained native edit to the admitted original index,
		// even when the plan also repaired activation, firewall or mappings.
		if nativeMTUEditBefore.IfIndex > 0 {
			if mtuIndex > 0 && mtuIndex != nativeMTUEditBefore.IfIndex {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation, fmt.Errorf("MTU edit original interface changed: %w", backend.ErrIndeterminateHostEffect))
			}
			mtuIndex = nativeMTUEditBefore.IfIndex
		}
		if requiresIPsecDevice {
			current, loadErr := e.store.Load(ctx)
			if loadErr != nil {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
					contextualize(loadErr, stlerr.CodeState, "managed_mtu", link, "cannot inspect durable XFRM generation before MTU"))
			}
			var ok bool
			mtuIPsecDevice, ok = configuredIPsecJournal(current, link)
			if !ok {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
					stlerr.New(stlerr.CodeVerify, "managed_mtu", string(link.ID), "ipsec", "MTU requires the exact configured XFRM creation journal"))
			}
			mtuIndex = mtuIPsecDevice.IfIndex
		}
		if err := applyMTUAtIndex(ctx, mtuIndex); err != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, err)
		}
	}
	evidence.Stage = "verify"
	verifiedObservation, verifyErr := impl.Verify(verificationCtx, request)
	if verifyErr != nil {
		return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, contextualize(verifyErr, stlerr.CodeVerify, string(request.Operation), link, "backend verification failed"))
	}
	if witness, ok := plan.(interface {
		VerifyAppliedObservation(backend.Observation) error
	}); ok {
		if err := witness.VerifyAppliedObservation(verifiedObservation); err != nil {
			// The verified host effect is not the applied generation.
			// Never compensate an unverified replacement; retain the journal.
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
				contextualize(err, stlerr.CodeVerify, string(request.Operation), link, "applied host generation verification failed"))
		}
	}
	// Reconstruction must verify the exact kernel generation recorded before
	// alias publication, not just another interface matching the desired Link.
	var verifiedIPsecDevice state.IPsecXFRMOperation
	if requiresIPsecDevice {
		current, loadErr := e.store.Load(verificationCtx)
		if loadErr != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
				contextualize(loadErr, stlerr.CodeVerify, string(request.Operation), link, "cannot inspect durable XFRM generation"))
		}
		device, ok := configuredIPsecDevice(current, link, verifiedObservation)
		if !ok || (mtuIPsecDevice.IfIndex > 0 && device != mtuIPsecDevice) {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
				stlerr.New(stlerr.CodeVerify, string(request.Operation), string(link.ID), "ipsec", "verified XFRM generation differs from creation journal; reconcile without adopting or deleting a replacement"))
		}
		verifiedIPsecDevice = device
	}
	if preparedIPsecReapply.PausedPSKSHA256 != "" {
		credential := impl.(interface {
			CredentialDigest(domain.LinkID) (string, error)
		})
		digest, digestErr := credential.CredentialDigest(link.ID)
		if digestErr != nil || digest != preparedIPsecReapply.PausedPSKSHA256 {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
				stlerr.Wrap(stlerr.CodeVerify, "ipsec_reapply", string(link.ID), "ipsec", "original protected IPsec credential changed or is unverified", digestErr))
		}
	}
	var localActivation *backend.LocalActivation
	if localTransition || tuningEdit {
		witness, ok := verifiedObservation.(interface {
			LocalActivation() backend.LocalActivation
		})
		if !ok {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, fmt.Errorf("verified local activation observation missing"))
		}
		value := witness.LocalActivation()
		if request.Operation == backend.OperationPause && value.State != "down" && value.State != "absent" ||
			request.Operation == backend.OperationEnsure && value.State != "up" {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, fmt.Errorf("verified local activation does not match requested intent"))
		}
		if nativeMTUEditBefore.IfIndex > 0 && value.IfIndex != nativeMTUEditBefore.IfIndex {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation, fmt.Errorf("MTU edit original interface changed: %w", backend.ErrIndeterminateHostEffect))
		}
		localActivation = &value
	}
	if link.Backend == domain.BackendWireGuardWSS && request.Operation == backend.OperationRemove {
		// A second, read-only global vacancy test at the RECEIPT boundary
		// must agree with the exact-Index or original-generation witness.
		verifier, ok := impl.(interface {
			CrashHostVacant(context.Context, backend.Observation) (bool, error)
		})
		if !ok {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_retirement_proof", evidence.HostMutation,
				fmt.Errorf("WSS backend lacks original-generation vacancy verifier"))
		}
		current, inspectErr := impl.Inspect(verificationCtx, link)
		if inspectErr != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_retirement_proof", evidence.HostMutation, inspectErr)
		}
		vacant, vacancyErr := verifier.CrashHostVacant(verificationCtx, current)
		if vacancyErr != nil || !vacant {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_retirement_proof", evidence.HostMutation,
				fmt.Errorf("WSS original generation/current host vacancy unverified; preserve owner receipt: %w", errors.Join(vacancyErr, backend.ErrIndeterminateHostEffect)))
		}
	}
	// Reverify generation after the complete host operation and BEFORE any
	// successful durable State transition. Never retain an assumed proof if
	// the kernel source changed or became untrusted during the operation.
	if trustedWSSBoot != "" {
		confirmed, readErr := e.kernelBootID()
		if readErr != nil || confirmed != trustedWSSBoot {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "wss_boot_identity", evidence.HostMutation,
				fmt.Errorf("original WSS kernel generation changed during lifecycle transaction"))
		}
	}

	wssFiles := state.WSSFileIdentity{}
	if link.Backend == domain.BackendWireGuardWSS && (request.Operation == backend.OperationEnsure || request.Operation == backend.OperationPause) {
		if e.wssRetirement == nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo,
				"wss_credential_identity", "attempted", fmt.Errorf("WSS identity backend unavailable"))
		}
		var captureErr error
		wssFiles, captureErr = e.wssRetirement.CaptureIdentity(ctx, link)
		if captureErr != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo,
				"wss_credential_identity", "attempted", fmt.Errorf("cannot capture original WSS credential identities: %w", captureErr))
		}
		if prior.Desired.ID == link.ID && prior.WSSFiles != wssFiles {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo,
				"wss_credential_identity", "attempted", fmt.Errorf("WSS issued credential fingerprints drifted"))
		}
	}
	if link.Backend == domain.BackendWireGuardQUIC {
		if request.Operation == backend.OperationEnsure {
			quicGeneration, err = quicRuntime.AttestQUIC(ctx, link)
			if err != nil {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_generation", evidence.HostMutation, contextualize(err, stlerr.CodeVerify, "quic_attest", link, "original QUIC generation readback failed"))
			}
			if prior.Desired.ID == link.ID && (quicGeneration.Files != prior.QUICGeneration.Files || quicGeneration.OriginNonce != prior.QUICGeneration.OriginNonce || quicGeneration.MaterialNonce != prior.QUICGeneration.MaterialNonce) {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_generation", evidence.HostMutation, fmt.Errorf("committed QUIC material ownership changed"))
			}
			if retainedManagedIndex > 0 && !quicGeneration.SameRetainedProvider(prior.QUICGeneration) {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_generation", evidence.HostMutation, fmt.Errorf("QUIC retained provider changed"))
			}
			boot, bootErr := e.kernelBootID()
			if bootErr != nil || boot != quicGeneration.KernelBootID {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_boot", evidence.HostMutation, fmt.Errorf("QUIC host kernel generation changed"))
			}
		} else if request.Operation == backend.OperationPause {
			if localActivation.State == "absent" {
				vacant, vacancyErr := quicRuntime.QUICHostVacant(ctx, link)
				boot, bootErr := e.kernelBootID()
				if vacancyErr != nil || !vacant || bootErr != nil || !hostidentity.ValidBootID(boot) ||
					boot == prior.QUICGeneration.KernelBootID || !backend.HasQUICColdBootExtinctionWitness(ctx, link.ID) {
					return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_generation", evidence.HostMutation, fmt.Errorf("QUIC absent paused original unverified"))
				}
				quicGeneration = prior.QUICGeneration
			} else {
				quicGeneration, err = quicRuntime.AttestQUICPaused(ctx, link)
				currentBoot, bootErr := e.kernelBootID()
				if err != nil || bootErr != nil || currentBoot != prior.QUICGeneration.KernelBootID || !quicGeneration.SameRetainedProvider(prior.QUICGeneration) {
					return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_generation", evidence.HostMutation, errors.Join(err, fmt.Errorf("QUIC paused generation readback failed")))
				}
			}
		} else {
			vacant, vacancyErr := quicRuntime.QUICHostVacant(verificationCtx, link)
			if vacancyErr != nil || !vacant {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "quic_retirement_proof", evidence.HostMutation, fmt.Errorf("QUIC original termination/host vacancy unverified"))
			}
		}
	}
	if applyMTU && deferMTU {
		witness, ok := verifiedObservation.(interface {
			LocalActivation() backend.LocalActivation
		})
		if !ok {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "mtu_apply", evidence.HostMutation, fmt.Errorf("verified MTU target unavailable"))
		}
		target := witness.LocalActivation()
		if !(request.Operation == backend.OperationPause && target.State == "absent" && target.IfIndex == 0) {
			if target.IfIndex <= 0 ||
				(request.Operation == backend.OperationPause && target.State != "down") ||
				(request.Operation == backend.OperationEnsure && target.State != "up") ||
				(link.Backend == domain.BackendWireGuardQUIC && target.IfIndex != quicGeneration.WGIfIndex) {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, "mtu_apply", evidence.HostMutation, fmt.Errorf("MTU target is not the verified local generation: %w", backend.ErrIndeterminateHostEffect))
			}
			if previous, ok := observed.(interface {
				LocalActivation() backend.LocalActivation
			}); mtuEdit && ok {
				if old := previous.LocalActivation(); old.IfIndex > 0 && old.IfIndex != target.IfIndex {
					return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, "mtu_apply", evidence.HostMutation, fmt.Errorf("MTU edit original interface changed: %w", backend.ErrIndeterminateHostEffect))
				}
			}
			if err := applyMTUAtIndex(verificationCtx, target.IfIndex); err != nil {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, err)
			}
			if reconstructedNativeMTUEdit {
				// The first Verify established the new target; a later
				// replacement must not publish the selected MTU as applied.
				final, finalErr := impl.Verify(verificationCtx, request)
				current, ok := final.(interface {
					LocalActivation() backend.LocalActivation
				})
				if finalErr != nil || !ok || current.LocalActivation() != target {
					return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, "mtu_verify", evidence.HostMutation,
						errors.Join(fmt.Errorf("reconstructed MTU target changed or is unverified: %w", backend.ErrIndeterminateHostEffect), finalErr))
				}
			}
		}
	}
	// The Spoof helper is the nonpersistent TUN creator. Hold its narrow
	// startup lock through the queue edit and durable publication. If the
	// service exits concurrently, its next creation reads committed State
	// only after this transaction completes; no automatic policy reset.
	if link.Backend == domain.BackendSpoof && request.Operation == backend.OperationEnsure &&
		(queueEdit || publicationRequest.Link.TXQueue.Managed) {
		releaseQueue, lockErr := e.locks.Acquire(ctx, []domain.ResourceClaim{state.SpoofQueueStartupClaim(link.ID)})
		if lockErr != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "spoof_queue_startup_lock", evidence.HostMutation, lockErr)
		}
		// Queue compensation itself must run under the startup gate, but
		// a lifecycle rollback may reconstruct the prior helper, which
		// acquires that SAME gate before creating its TUN. Release it
		// after the indexed undo and before the runtime compensation.
		// The canonical Link lock and journal still protect prior intent.
		queueReleased := false
		unlockQueue := func() error {
			if queueReleased {
				return nil
			}
			queueReleased = true
			return releaseQueue()
		}
		defer unlockQueue()
		if undo != nil {
			runtimeUndo := undo
			undo = func(c context.Context) error {
				if err := unlockQueue(); err != nil {
					return err
				}
				return runtimeUndo(c)
			}
		}
		observer, ok := impl.(backend.LocalQueueObserver)
		witness, witnessOK := verifiedObservation.(interface {
			LocalActivation() backend.LocalActivation
		})
		if !ok || !witnessOK {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, "spoof_queue_owner", evidence.HostMutation, fmt.Errorf("Spoof queue owner proof unavailable"))
		}
		current, observeErr := observer.ObserveLocalQueue(verificationCtx, link, resources)
		if observeErr != nil || current != witness.LocalActivation() || current.State != "up" || current.IfIndex <= 0 {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, "spoof_queue_owner", evidence.HostMutation, errors.Join(fmt.Errorf("Spoof original queue target changed: %w", backend.ErrIndeterminateHostEffect), observeErr))
		}
	}
	if link.Backend.UsesKernelTXQueue() && publicationRequest.Link.TXQueue.Managed && (queueEdit || (request.Operation == backend.OperationEnsure && (!mtuEdit || !plan.Empty()))) {
		evidence.Stage = "tx_queue_apply"
		// QUIC's protected helper and retained provider must have been
		// attested before an additional indexed setting can be written.
		if link.Backend == domain.BackendWireGuardQUIC && request.Operation == backend.OperationEnsure {
			witness, ok := verifiedObservation.(interface {
				LocalActivation() backend.LocalActivation
			})
			if !ok || witness.LocalActivation().IfIndex != quicGeneration.WGIfIndex {
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, nil, evidence.Stage, evidence.HostMutation,
					fmt.Errorf("TX queue target differs from the attested QUIC provider: %w", backend.ErrIndeterminateHostEffect))
			}
		}
		queueUndo, queueChanged, queueErr := e.applyKernelQueue(verificationCtx, request, publicationRequest.Link.TXQueue, impl, observed, verifiedObservation, resources)
		if queueChanged {
			changed = true
			evidence.HostMutation = "attempted"
		}
		if queueUndo != nil {
			previousUndo := undo
			undo = func(c context.Context) error {
				if err := queueUndo(c); err != nil {
					return err // Do not compensate topology on an unverified generation.
				}
				if previousUndo != nil {
					return previousUndo(c)
				}
				return nil
			}
		}
		if queueErr != nil {
			if errors.Is(queueErr, backend.ErrIndeterminateHostEffect) {
				undo = nil
			}
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation,
				contextualize(queueErr, stlerr.CodeApply, "set_tx_queue", link, "managed TX queue could not be safely applied and verified"))
		}
	}
	// Serialize only the host-wide persistence transition and state commit.
	// Backend inspection/apply stays per-Link to preserve Multi-Link concurrency.
	var persistenceUndo func(context.Context) error
	if e.restorePersistence != nil {
		evidence.Stage = "persistence"
		persistenceRelease, lockErr := e.locks.Acquire(ctx, []domain.ResourceClaim{restoreLockClaim()})
		if lockErr != nil {
			return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation,
				stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend), "cannot lock restore persistence", lockErr))
		}
		defer func() {
			if unlockErr := persistenceRelease(); unlockErr != nil && isRestoreAttempt(ctx) {
				err = stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend), "cannot release restore persistence lock", errors.Join(err, unlockErr))
			}
		}()

		if request.Operation == backend.OperationEnsure {
			// The canonical persistence manager owns the actual dispatch
			// boundary: read-only admission or a no-op must not fabricate
			// a possibly dispatched persistence mutation.
			var ensureErr error
			var persistenceChanged bool
			persistenceUndo, persistenceChanged, ensureErr = e.restorePersistence.EnsureRestore(ctx, e.restoreExecutable)
			if preparedLocal.EffectProtocol == "" || persistenceChanged || preparedLocal.PersistenceUncertain {
				evidence.HostMutation = "attempted"
			}
			if persistenceUndo != nil && persistenceChanged {
				originalUndo := persistenceUndo
				persistenceUndo = func(c context.Context) error {
					return runLocalEffectAction(c, "restore_persistence_undo", originalUndo)
				}
			}
			if ensureErr != nil {
				original := stlerr.Wrap(stlerr.CodeState, "ensure", string(link.ID), string(link.Backend), "cannot activate restore persistence", ensureErr)
				// The persistence action can succeed independently of its
				// durable receipt. Its exact callback is still authorized
				// under the already-held persistence lock. Run BOTH
				// compensations, even if the first one fails.
				if persistenceUndo != nil {
					backendUndo := undo
					undo = func(c context.Context) error {
						unitErr := persistenceUndo(c)
						var hostErr error
						if backendUndo != nil {
							hostErr = backendUndo(c)
						}
						return errors.Join(unitErr, hostErr)
					}
				} else if preparedLocal.Nonce != "" && preparedLocal.PersistenceUncertain {
					// A failed manager action may have changed persistent
					// resources even without a callback. Keep the reservation
					// unless the exact pre-effect unit is independently
					// observed and the verification itself durably settles.
					original = stlerr.Wrap(stlerr.CodeRollback, "ensure", string(link.ID), string(link.Backend),
						"restore persistence outcome remains unverified", ensureErr)
					if observer, ok := e.restorePersistence.(interface {
						ObserveRestorePersistence(context.Context) (string, error)
					}); ok && preparedLocal.PersistenceBefore != "unknown" {
						rollbackBase := undo
						undo = func(c context.Context) error {
							var hostErr error
							if rollbackBase != nil {
								hostErr = rollbackBase(c)
							}
							proofErr := runLocalEffectAction(c, "restore_persistence_undo", func(readCtx context.Context) error {
								digest, err := observer.ObserveRestorePersistence(readCtx)
								if err != nil {
									return err
								}
								if digest != preparedLocal.PersistenceBefore {
									return fmt.Errorf("original restore unit state differs")
								}
								return nil
							})
							return errors.Join(hostErr, proofErr)
						}
						// The explicit proof callback now decides whether
						// this failure is fully compensated or incomplete.
						original = stlerr.Wrap(stlerr.CodeState, "ensure", string(link.ID), string(link.Backend), "cannot activate restore persistence", ensureErr)
					}
				}
				return Result{}, e.rollbackFailureAtStage(ctx, request, link, undo, evidence.Stage, evidence.HostMutation, original)
			}
		}
	}

	evidence.Stage = "state_commit"
	evidence.DesiredState = "commit_attempted"
	remaining := -1
	var publishedIdentity state.ProviderIdentity
	var publishedPairing state.PairingReceipt
	var identityPrepared bool
	commitErr := e.store.Update(ctx, func(snapshot *state.Snapshot) error {
		if preparedLocal.Nonce != "" && (!localHostJournalMatches(*snapshot, preparedLocal) || !stateMatchesPrior(*snapshot, link.ID, prior)) {
			return fmt.Errorf("local host recovery journal or original owner changed before State publication")
		}
		if tuningEdit && link.Backend.UsesKernelTXQueue() && !stateMatchesPrior(*snapshot, link.ID, postPreparePrior) {
			return fmt.Errorf("saved tuning intent changed before publication")
		}
		if link.Backend == domain.BackendWireGuardWSS && localTransition &&
			!stateMatchesPrior(*snapshot, link.ID, postPreparePrior) {
			return fmt.Errorf("WSS lifecycle prior owner changed before publication")
		}
		if link.Backend == domain.BackendMASQUE &&
			(!stateMatchesPrior(*snapshot, link.ID, prior) || !masqueJournalMatches(*snapshot, link.ID, preparedMASQUE)) {
			return fmt.Errorf("MASQUE committed owner or pre-effect journal changed before State publication")
		}
		switch request.Operation {
		case backend.OperationPause:
			if !stateMatchesPrior(*snapshot, link.ID, prior) {
				return fmt.Errorf("committed Link changed before pause publication")
			}
			paused := prior
			if tuningEdit {
				paused.Desired = publicationRequest.Link
			}
			paused.Paused = true
			if link.Backend == domain.BackendWireGuardQUIC {
				paused.QUICGeneration = quicGeneration
			}
			if preparedMASQUE.Nonce != "" {
				paused.MASQUELastEffectNonce = preparedMASQUE.Nonce
			}
			next, identityErr := paused.WithProviderIdentity(prior, false)
			if identityErr != nil {
				return identityErr
			}
			publishedIdentity, identityPrepared = next.ProviderIdentity, true
			publishedPairing = next.PairingReceipt
			snapshot.Upsert(next)
		case backend.OperationEnsure:
			if spoofProvision != nil && prior.Desired.ID == "" {
				if err := snapshot.ConsumePendingSpoof(link); err != nil {
					return err
				}
			}
			pairingReceipt := prior.PairingReceipt
			if prior.Desired.ID == "" && isCarrierSenderBackend(link.Backend) && ctx.Value(carrierRecipientKey{}) == true {
				pairingReceipt = state.PairingReceipt{Origin: "recipient"}
			}
			if preparedQUIC.Managed != nil && preparedQUIC.Managed.SenderHandoffSHA256 != "" {
				pairingReceipt = state.PairingReceipt{Origin: "sender", HandoffSHA256: preparedQUIC.Managed.SenderHandoffSHA256}
			}
			if requiresIPsecDevice {
				device, exists := snapshot.FindIPsecXFRMOperation(link.ID)
				if !exists || device != verifiedIPsecDevice ||
					!snapshot.DeleteIPsecXFRMOperation(link.ID) {
					return fmt.Errorf("IPsec XFRM original ifindex/configuration not durably verified")
				}
			}
			if reapplyIPsec {
				op, exists := snapshot.FindIPsecReapplyOperation(link.ID)
				expectedPhase := state.IPsecVICIPrepared
				if requiresVICILoad {
					expectedPhase = state.IPsecVICIConnectionSeen
				}
				expected := preparedIPsecReapply
				expected.Phase = expectedPhase
				if !exists || op != expected || !stateMatchesPrior(*snapshot, link.ID, prior) {
					return fmt.Errorf("IPsec reapply transaction or committed owner is unverified or missing")
				}
				if !snapshot.DeleteIPsecReapplyOperation(link.ID) {
					return fmt.Errorf("IPsec reapply transaction cannot be committed")
				}
			}
			if activateIPsec {
				pending, exists := snapshot.FindPendingIPsec(link.ID)
				op, recorded := snapshot.FindIPsecVICIOperation(link.ID)
				if !exists || pending.Link != link || !recorded || op.Intent != pending ||
					op.Phase != state.IPsecVICIConnectionSeen {
					return fmt.Errorf("IPsec activation journal is not fully observed")
				}
				for i, item := range snapshot.IPsecVICIOperations {
					if item.Intent.Link.ID == link.ID {
						snapshot.IPsecVICIOperations = append(snapshot.IPsecVICIOperations[:i],
							snapshot.IPsecVICIOperations[i+1:]...)
						break
					}
				}
				pairingReceipt = state.PairingReceipt{Origin: pending.Origin, HandoffSHA256: pending.HandoffSHA256}
				if !snapshot.DeletePendingIPsec(link.ID) {
					return fmt.Errorf("IPsec pending intent could not be consumed")
				}
			} else if _, staged := snapshot.FindPendingIPsec(link.ID); staged {
				return fmt.Errorf("IPsec credential intent reserves Link identity")
			}
			if err := rejectEnsureResourceConflicts(ctx, *snapshot, link, resources); err != nil {
				return err
			}
			if pending, exists := snapshot.FindPendingSender(link.ID); exists {
				if senderDigest == "" || pending.Link != link || pending.HandoffSHA256 != senderDigest {
					return fmt.Errorf("pending sender intent changed before commit")
				}
				pairingReceipt = state.PairingReceipt{Origin: "sender", HandoffSHA256: pending.HandoffSHA256}
				snapshot.DeletePendingSender(link.ID)
			} else if senderDigest != "" {
				committed, exists := snapshot.Find(link.ID)
				if !exists || committed.Desired != link {
					return fmt.Errorf("missing exact sender transaction before commit")
				}
			}
			if _, removed := snapshot.FindRemovalReceipt(link.ID); removed {
				return fmt.Errorf("obsolete removal receipt survives ensure")
			}
			originalNonce := prior.WSSOrigin
			birthBoot, birthSource := prior.WSSKernelBootID, prior.WSSKernelBootSource
			restoreProof := prior.WSSColdBootRestore
			if link.Backend == domain.BackendWireGuardWSS {
				if prior.Desired.ID != link.ID {
					originalNonce = preparedWSS.Nonce
				} else {
					current, ok := snapshot.Find(link.ID)
					if !ok || current.Desired != prior.Desired ||
						current.WSSFiles != prior.WSSFiles || current.WSSOrigin != prior.WSSOrigin ||
						current.WSSKernelBootID != prior.WSSKernelBootID ||
						current.WSSKernelBootSource != prior.WSSKernelBootSource ||
						current.WSSColdBootRestore != postPreparePrior.WSSColdBootRestore ||
						!slices.Equal(current.OwnedResources, prior.OwnedResources) {
						return fmt.Errorf("committed WSS original generation changed during Ensure")
					}
				}
				// Never stamp a visible legacy original on ordinary no-op or
				// sidecar-only repair. Only verified creation of a genuinely
				// new original in this transaction may set new birth proof.
				if newWSSOriginal && trustedWSSBoot != "" {
					birthBoot, birthSource = trustedWSSBoot, hostidentity.VerifiedHostBootSourceV1
				}
				if manualWSSRestore {
					restoreProof = state.WSSColdBootRestore{} // spent after successful creation
				}
			}
			if link.Backend == domain.BackendWireGuardQUIC && prior.Desired.ID == link.ID {
				current, present := snapshot.Find(link.ID)
				if !present || !sameQUICRecord(current, prior) {
					return fmt.Errorf("QUIC original owner changed before commit")
				}
			}
			masqueNonce := prior.MASQUELastEffectNonce
			if preparedMASQUE.Nonce != "" && request.Operation == backend.OperationEnsure {
				masqueNonce = preparedMASQUE.Nonce
			}
			next, identityErr := (state.LinkRecord{PairingReceipt: pairingReceipt, Desired: publicationRequest.Link, OwnedResources: resources, MASQUELastEffectNonce: masqueNonce, QUICGeneration: quicGeneration,
				WSSFiles: wssFiles, WSSOrigin: originalNonce,
				WSSKernelBootID: birthBoot, WSSKernelBootSource: birthSource,
				WSSColdBootRestore: restoreProof}).WithProviderIdentity(prior, true)
			if identityErr != nil {
				return identityErr
			}
			publishedIdentity, identityPrepared = next.ProviderIdentity, true
			publishedPairing = next.PairingReceipt
			snapshot.Upsert(next)
		case backend.OperationRemove:
			if _, operational := impl.(*ipsec.OperationalBackend); operational && link.Backend == domain.BackendIPsec {
				journal, present := snapshot.FindIPsecRemoveOperation(link.ID)
				if !present || journal.Intent != link || journal.Phase != state.IPsecRemoveDeviceAbsent ||
					!snapshot.DeleteIPsecRemoveOperation(link.ID) {
					return fmt.Errorf("IPsec Remove still requires durable owner-scoped reconciliation")
				}
			}
			if link.Backend == domain.BackendWireGuardWSS {
				if !state.ValidWSSOriginalTerminationProof(wssOriginalTermination) {
					return fmt.Errorf("WSS Remove lacks original generation retirement proof")
				}
				current, exists := snapshot.Find(link.ID)
				if !exists || current.Desired != prior.Desired || current.WSSOrigin != prior.WSSOrigin ||
					current.WSSFiles != prior.WSSFiles || current.WSSKernelBootID != prior.WSSKernelBootID ||
					current.WSSKernelBootSource != prior.WSSKernelBootSource ||
					current.WSSColdBootRestore != prior.WSSColdBootRestore ||
					!slices.Equal(current.OwnedResources, prior.OwnedResources) {
					return fmt.Errorf("WSS original owner changed before retirement receipt publication")
				}
			}
			if link.Backend == domain.BackendWireGuardQUIC {
				current, present := snapshot.Find(link.ID)
				if !present || !sameQUICRecord(current, prior) || !state.ValidQUICOriginalTerminationProof(quicOriginalTermination) {
					return fmt.Errorf("QUIC original removal owner/proof changed")
				}
			}
			if !snapshot.Delete(link.ID) {
				return state.ErrNotFound
			}
			if link.Backend == domain.BackendWireGuardWSS {
				if _, exists := snapshot.FindRemovalReceipt(link.ID); exists {
					return fmt.Errorf("conflicting WSS removal receipt already exists")
				}
				snapshot.RemovalReceipts = append(snapshot.RemovalReceipts, state.RemovalReceipt{
					LinkID: link.ID, Backend: domain.BackendWireGuardWSS,
					LocalPublicKey: link.WireGuard.LocalPublicKey,
					WSSLink:        link, WSSFiles: prior.WSSFiles,
					WSSOriginalTermination: wssOriginalTermination})
			}
			if link.Backend == domain.BackendWireGuardQUIC {
				if _, exists := snapshot.FindRemovalReceipt(link.ID); exists {
					return fmt.Errorf("QUIC removal receipt already exists")
				}
				snapshot.RemovalReceipts = append(snapshot.RemovalReceipts, state.RemovalReceipt{LinkID: link.ID, Backend: domain.BackendWireGuardQUIC, LocalPublicKey: link.WireGuard.LocalPublicKey, QUICLink: link, QUICGeneration: prior.QUICGeneration, QUICOriginalTermination: quicOriginalTermination})
			}
			if link.Backend == domain.BackendSpoof {
				if _, exists := snapshot.FindSpoofRemovalReceipt(link.ID); exists {
					return fmt.Errorf("Spoof original retirement receipt already exists")
				}
				snapshot.SpoofRemovalReceipts = append(snapshot.SpoofRemovalReceipts, state.SpoofRemovalReceipt{Link: link})
			}
			if link.Backend == domain.BackendMASQUE {
				if _, exists := snapshot.FindMASQUERemovalReceipt(link.ID); exists {
					return fmt.Errorf("MASQUE original material retirement receipt exists")
				}
				snapshot.MASQUERemovalReceipts = append(snapshot.MASQUERemovalReceipts,
					state.MASQUERemovalReceipt{Link: link, MaterialSHA256: link.MASQUE.MaterialSHA256, Purpose: "removed"})
			}
			if link.Backend == domain.BackendIPsec {
				if !ipsecRetirementAbsent && ipsecRetirementDigest == "" {
					return fmt.Errorf("missing protected IPsec retirement identity")
				}
				if _, exists := snapshot.FindIPsecRemovalReceipt(link.ID); exists {
					return fmt.Errorf("IPsec retirement authorization already exists")
				}
				// Persist the receipt in EXACTLY the same state transaction
				// that removes the committed Link, never in a best-effort
				// follow-up that can be lost across a crash.
				snapshot.IPsecRemovalReceipts = append(snapshot.IPsecRemovalReceipts,
					state.IPsecRemovalReceipt{LinkID: link.ID, PSKSHA256: ipsecRetirementDigest, VerifiedAbsent: ipsecRetirementAbsent, Original: link})
			}
		default:
			return fmt.Errorf("unsupported operation %q", request.Operation)
		}
		if preparedWSS.Nonce != "" {
			operation, ok := snapshot.FindWSSCrashOperation(link.ID)
			if !ok || !sameWSSCrashOperation(operation, preparedWSS) {
				return fmt.Errorf("WSS durable crash journal changed during host operation")
			}
			if !snapshot.DeleteWSSCrashOperation(link.ID) {
				return fmt.Errorf("WSS pre-effect journal cannot be consumed atomically")
			}
		}
		if preparedMASQUE.Nonce != "" && !snapshot.DeleteMASQUEOperation(link.ID) {
			return fmt.Errorf("MASQUE original pre-effect journal cannot be consumed atomically")
		}
		if err := consumeManagedQUIC(snapshot, preparedQUIC); err != nil {
			return err
		}
		if preparedLocal.Nonce != "" && !snapshot.DeleteLocalHostOperation(link.ID) {
			return fmt.Errorf("local host recovery journal cannot be consumed atomically")
		}
		// Pending pre-effect journals still need the host restore entry point
		// even after the last ordinary Link is durably removed.
		remaining = outstandingRestoreObligations(*snapshot)
		return nil
	})
	if commitErr != nil {
		commitPublic := contextualize(commitErr, stlerr.CodeState, string(request.Operation), link, "cannot commit local state")
		// A state update can publish state.json before its metadata/directory
		// fsync fails. Compare the visible state under the existing Link and
		// persistence locks before compensating any host changes. If there is
		// ambiguity, retain the host state and report a non-success requiring
		// reconciliation; blindly undoing a published intent is destructive.
		visible, loadErr := e.store.Load(context.WithoutCancel(ctx))
		publicationFiles := wssFiles
		if request.Operation == backend.OperationRemove {
			publicationFiles = prior.WSSFiles
		}
		publishedOrigin := prior.WSSOrigin
		if link.Backend == domain.BackendWireGuardWSS && request.Operation == backend.OperationEnsure &&
			prior.Desired.ID != link.ID {
			publishedOrigin = preparedWSS.Nonce
		}
		published := loadErr == nil && stateMatchesOperation(visible, publicationRequest, resources, publicationFiles,
			publishedOrigin, trustedWSSBoot, newWSSOriginal, manualWSSRestore, prior, wssOriginalTermination, publishedIdentity)
		if link.Backend == domain.BackendWireGuardQUIC {
			published = loadErr == nil && quicPublished(visible, publicationRequest, resources, quicGeneration, prior, quicOriginalTermination)
		}
		oldState := loadErr == nil && stateMatchesPrior(visible, link.ID, postPreparePrior)
		if preparedLocal.Nonce != "" && loadErr == nil {
			_, pending := visible.FindLocalHostOperation(link.ID)
			published = published && !pending
			oldState = oldState && localHostJournalMatches(visible, preparedLocal)
		}
		if link.Backend == domain.BackendWireGuardQUIC && loadErr == nil {
			op, exists := visible.FindQUICCrashOperation(link.ID)
			oldState = oldState && (exists == (preparedQUIC.Managed != nil)) && (!exists || sameQUICOperation(op, preparedQUIC))
		}
		if link.Backend == domain.BackendWireGuardWSS && loadErr == nil {
			op, exists := visible.FindWSSCrashOperation(link.ID)
			published = published && !exists
			oldState = oldState && (exists == (preparedWSS.Nonce != "")) &&
				(!exists || sameWSSCrashOperation(op, preparedWSS))
		}
		if reapplyIPsec && loadErr == nil {
			op, exists := visible.FindIPsecReapplyOperation(link.ID)
			expected := preparedIPsecReapply
			if requiresVICILoad {
				expected.Phase = state.IPsecVICIConnectionSeen
			}
			device, creating := visible.FindIPsecXFRMOperation(link.ID)
			published = published && !exists && !creating
			oldState = oldState && exists && op == expected &&
				creating == requiresIPsecDevice && (!creating || device == verifiedIPsecDevice)
		}
		if link.Backend == domain.BackendMASQUE {
			published = loadErr == nil && masquePublished(visible, publicationRequest, prior, resources, preparedMASQUE)
			oldState = oldState && masqueJournalMatches(visible, link.ID, preparedMASQUE)
		}
		if request.Operation != backend.OperationRemove {
			committed, present := visible.Find(link.ID)
			published = published && identityPrepared && present && committed.ProviderIdentity == publishedIdentity && committed.PairingReceipt == publishedPairing
		}
		var publicationErr *state.PublicationError
		indeterminate := errors.As(commitErr, &publicationErr)
		if published || indeterminate || !oldState {
			evidence.DesiredState = "visible_unconfirmed"
			evidence.Rollback = "not_attempted"
			if changed || persistenceUndo != nil {
				evidence.HostMutation = "retained"
			}
			return Result{LinkID: link.ID, Changed: changed, Removed: request.Operation == backend.OperationRemove},
				stlerr.WithEvidence(stlerr.Wrap(stlerr.CodeState, string(request.Operation), string(link.ID), string(link.Backend),
					"desired-state commit outcome is uncertain; host changes retained for reconciliation", errors.Join(commitErr, loadErr)), evidence)
		}
		evidence.DesiredState = "prior_verified"
		if e.restorePersistence != nil {
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if persistenceUndo != nil {
				if rollbackErr := persistenceUndo(rollbackCtx); rollbackErr != nil {
					commitPublic = stlerr.Wrap(stlerr.CodeRollback, string(request.Operation), string(link.ID), string(link.Backend),
						"state commit failed and restore persistence rollback did not complete", errors.Join(commitPublic, rollbackErr))
				}
			}
			compensationErr := e.rollbackWithContextAtStage(rollbackCtx, request, link, undo,
				"state_commit", evidence.HostMutation, commitPublic)
			return Result{}, stlerr.WithEvidence(compensationErr,
				stlerr.OperationEvidence{Stage: "state_commit", HostMutation: evidence.HostMutation, DesiredState: "prior_verified",
					Rollback: rollbackStatus(undo, persistenceUndo != nil, compensationErr)})
		}
		failed := e.rollbackFailure(ctx, request, link, undo, commitPublic)
		return Result{}, stlerr.WithEvidence(failed,
			stlerr.OperationEvidence{Stage: "state_commit", HostMutation: evidence.HostMutation, DesiredState: "prior_verified",
				Rollback: rollbackStatus(undo, false, failed)})
	}

	// After the desired state is durably committed, owned backend rollback
	// callbacks from Apply must not be invoked by post-commit cleanup. A
	// callback was returned by the successful non-empty Apply, so reporting
	// the earlier pre-Apply "unavailable" value would misstate the outcome.
	evidence.DesiredState = "committed"
	if undo != nil {
		evidence.Rollback = "not_attempted"
	}
	// Only after the final Link and protected pre-effect reservations are
	// durably gone can the owned reboot unit be removed. Cleanup uncertainty
	// is a partial failure; never roll back a committed Link removal for it.
	evidence.Stage = "persistence_cleanup"
	if request.Operation == backend.OperationRemove && remaining == 0 && e.restorePersistence != nil {
		// The final owned unit cleanup may mutate systemd/unit files even
		// when Remove's backend Plan was a verified no-op.
		evidence.HostMutation = "attempted"
		if err := e.restorePersistence.RemoveRestore(ctx); err != nil {
			return Result{LinkID: link.ID, Changed: changed, Removed: true},
				stlerr.Wrap(stlerr.CodeState, "remove", string(link.ID), string(link.Backend),
					"Link removed, but restore persistence cleanup failed", err)
		}
	}

	return Result{
		LinkID:                link.ID,
		ProviderIdentity:      publishedIdentity,
		Changed:               changed,
		Removed:               request.Operation == backend.OperationRemove,
		LocalActivation:       localActivation,
		hostMutationAttempted: evidence.HostMutation != "not_attempted",
	}, nil
}

// Every compensation of mutated backend resources receives its own bounded,
// cancellation-detached cleanup context, even on non-systemd hosts. The
// original cancellation/failure stays observable in the result.
func (e *Engine) rollbackFailure(ctx context.Context, request backend.Request, link domain.Link, undo backend.Rollback, original error) error {
	return e.rollbackFailureAtStage(ctx, request, link, undo, "rollback", "attempted", original)
}

func (e *Engine) rollbackFailureAtStage(ctx context.Context, request backend.Request, link domain.Link,
	undo backend.Rollback, stage, mutation string, original error) error {
	if undo == nil {
		rollback := "unavailable"
		if mutation == "not_attempted" {
			rollback = "not_required"
		} else if stlerr.CodeOf(original) == stlerr.CodeRollback {
			rollback = "incomplete"
		}
		return stlerr.WithEvidence(original, stlerr.OperationEvidence{
			Stage: stage, HostMutation: mutation, DesiredState: "no_commit_attempted", Rollback: rollback,
		})
	}
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return e.rollbackWithContextAtStage(rollbackCtx, request, link, undo, stage, mutation, original)
}

// The caller passes the exact Engine stage reached. Error code and prose are
// not lifecycle evidence. Reuse the shared rollback context where a unit
// compensation has already started.
func (e *Engine) rollbackWithContextAtStage(ctx context.Context, request backend.Request, link domain.Link,
	undo backend.Rollback, stage, mutation string, original error) error {
	evidence := stlerr.OperationEvidence{Stage: stage, HostMutation: mutation,
		DesiredState: "no_commit_attempted", Rollback: "unavailable"}
	if stlerr.CodeOf(original) == stlerr.CodeRollback {
		evidence.Rollback = "incomplete"
	}
	if undo == nil {
		return stlerr.WithEvidence(original, evidence)
	}
	if err := undo(ctx); err != nil {
		evidence.Rollback = "incomplete"
		failure := stlerr.Wrap(stlerr.CodeRollback, string(request.Operation), string(link.ID), string(link.Backend),
			"operation failed and rollback did not complete", errors.Join(original, err))
		if link.Backend == domain.BackendL2TPv3 && errors.Is(err, backend.ErrIndeterminateHostEffect) {
			failure.ReasonCode = "l2tpv3_kernel_effect_indeterminate"
			failure.NextStep = "Preserve the current host state; do not blindly retry, delete the L2TP session or adopt its interface. Inspect with sudo ip -json l2tp show tunnel; sudo ip -json l2tp show session; ip -json address show; ip -json neigh show; and stl link status <ID> --json. Reconcile foreign resources with their owning operator before retrying."
		}
		return stlerr.WithEvidence(failure, evidence)
	}
	// Callback success is not a second independent kernel/state verification,
	// nor does it clear an independent failed compensation reported by Apply.
	if evidence.Rollback != "incomplete" {
		evidence.Rollback = "completed_unverified"
	}
	return stlerr.WithEvidence(original, evidence)
}

// rollbackStatus conservatively projects the typed result of the actual
// compensation call, without claiming independent verification.
func rollbackStatus(undo backend.Rollback, persistenceCompensated bool, operationErr error) string {
	// Persistence-unit compensation may fail even when backend Apply had
	// nothing to undo. Never hide that failure behind "not_required".
	if stlerr.CodeOf(operationErr) == stlerr.CodeRollback {
		return "incomplete"
	}
	if undo == nil && !persistenceCompensated {
		return "not_required"
	}
	// Neither successful callback alone proves full host convergence.
	return "completed_unverified"
}

func contextualize(err error, fallback stlerr.Code, operation string, link domain.Link, detail string) error {
	var typed *stlerr.Error
	if errors.As(err, &typed) {
		safeDetail := typed.Detail
		if safeDetail == "" {
			safeDetail = detail
		}
		wrapped := stlerr.Wrap(typed.Code, operation, string(link.ID), string(link.Backend), safeDetail, err)
		wrapped.ReasonCode, wrapped.NextStep, wrapped.Evidence = typed.ReasonCode, typed.NextStep, typed.Evidence
		return wrapped
	}
	return stlerr.Wrap(fallback, operation, string(link.ID), string(link.Backend), detail, err)
}

// LinkLockClaim is the canonical cross-process exclusion for a Link ID.
// Post-commit CLI file cleanup acquires this same lock after Engine Remove
// returns, so an independently authorized new mutation cannot race it.
func LinkLockClaim(id domain.LinkID) domain.ResourceClaim {
	return domain.ResourceClaim{Kind: "stl-link", Key: string(id)}
}

func linkLock(id domain.LinkID) domain.ResourceClaim { return LinkLockClaim(id) }

func resourceLockClaims(groups ...[]domain.ResourceClaim) ([]domain.ResourceClaim, error) {
	claims := unionClaims(groups...)
	for _, claim := range claims {
		switch claim.Kind {
		case domain.ResourceLinkAddress, domain.ResourceLinkSubnet:
			family, err := addressFamily(claim)
			if err != nil {
				return nil, err
			}
			claims = append(claims, domain.ResourceClaim{Kind: "stl-address-space", Key: family})
		}
	}
	return unionClaims(claims), nil
}

func addressFamily(claim domain.ResourceClaim) (string, error) {
	if err := claim.Validate(); err != nil {
		return "", err
	}
	var addr netip.Addr
	switch claim.Kind {
	case domain.ResourceLinkAddress:
		addr, _ = netip.ParseAddr(claim.Key)
	case domain.ResourceLinkSubnet:
		prefix, _ := netip.ParsePrefix(claim.Key)
		addr = prefix.Addr()
	default:
		return "", fmt.Errorf("resource kind %q has no address family", claim.Kind)
	}
	if addr.Is4() {
		return "ipv4", nil
	}
	return "ipv6", nil
}

func validatedClaims(claims []domain.ResourceClaim) ([]domain.ResourceClaim, error) {
	out := unionClaims(claims)
	for _, claim := range out {
		if err := claim.Validate(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(claim.Kind, "stl-") {
			return nil, fmt.Errorf("resource claim kind %q is reserved by the core engine", claim.Kind)
		}
	}
	return out, nil
}

func unionClaims(groups ...[]domain.ResourceClaim) []domain.ResourceClaim {
	set := make(map[string]domain.ResourceClaim)
	for _, claims := range groups {
		for _, claim := range claims {
			set[claim.Canonical()] = claim
		}
	}
	out := make([]domain.ResourceClaim, 0, len(set))
	for _, claim := range set {
		out = append(out, claim)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Canonical() < out[j].Canonical() })
	return out
}

// restoreLockClaim protects the host-wide unit lifecycle and desired-state
// transition without serializing the independent backend apply steps.
func restoreLockClaim() domain.ResourceClaim {
	return domain.ResourceClaim{Kind: "stl-restore-unit", Key: "host"}
}

// stateMatchesOperation proves the attempted desired-state record became
// visible; equality covers both requested intent and all owned resource claims.
func stateMatchesOperation(snapshot state.Snapshot, request backend.Request,
	resources []domain.ResourceClaim, originalFiles state.WSSFileIdentity, originalNonce, verifiedBoot string,
	newOriginal, manualRestore bool, prior state.LinkRecord, terminationProof string, identity state.ProviderIdentity) bool {
	record, exists := snapshot.Find(request.Link.ID)
	if request.Operation == backend.OperationPause {
		paused := prior
		paused.ProviderIdentity = identity
		paused.Paused = true
		if request.EditTXQueue || request.EditMTU {
			paused.Desired = request.Link
		}
		return stateMatchesPrior(snapshot, request.Link.ID, paused)
	}
	if request.Operation == backend.OperationRemove {
		if exists {
			return false
		}
		if request.Link.Backend == domain.BackendWireGuardWSS {
			receipt, present := snapshot.FindRemovalReceipt(request.Link.ID)
			return present && receipt.Backend == request.Link.Backend &&
				receipt.WSSLink == request.Link &&
				receipt.WSSOriginalTermination == terminationProof &&
				state.ValidWSSOriginalTerminationProof(receipt.WSSOriginalTermination) &&
				receipt.WSSFiles == originalFiles &&
				receipt.WSSFiles.VerifyLink(request.Link) == nil
		}
		return true
	}
	bootID, bootSource := prior.WSSKernelBootID, prior.WSSKernelBootSource
	restoreProof := prior.WSSColdBootRestore
	if request.Link.Backend == domain.BackendWireGuardWSS {
		if newOriginal && verifiedBoot != "" {
			bootID, bootSource = verifiedBoot, hostidentity.VerifiedHostBootSourceV1
		}
		if manualRestore {
			restoreProof = state.WSSColdBootRestore{}
		}
	}
	return exists && !record.Paused && record.Desired == request.Link &&
		record.WSSFiles == originalFiles && record.WSSOrigin == originalNonce &&
		record.WSSKernelBootID == bootID && record.WSSKernelBootSource == bootSource &&
		record.WSSColdBootRestore == restoreProof &&
		slices.Equal(record.OwnedResources, resources)
}

func stateMatchesPrior(snapshot state.Snapshot, id domain.LinkID, prior state.LinkRecord) bool {
	record, exists := snapshot.Find(id)
	if prior.Desired.ID == "" {
		return !exists
	}
	return exists && record.ProviderIdentity == prior.ProviderIdentity && record.PairingReceipt == prior.PairingReceipt && record.Paused == prior.Paused && record.Desired == prior.Desired && record.QUICGeneration == prior.QUICGeneration &&
		record.MASQUELastEffectNonce == prior.MASQUELastEffectNonce &&
		record.WSSFiles == prior.WSSFiles && record.WSSOrigin == prior.WSSOrigin &&
		record.WSSKernelBootID == prior.WSSKernelBootID &&
		record.WSSKernelBootSource == prior.WSSKernelBootSource &&
		record.WSSColdBootRestore == prior.WSSColdBootRestore &&
		record.WSSSupersededBy == prior.WSSSupersededBy &&
		slices.Equal(record.OwnedResources, prior.OwnedResources)
}
