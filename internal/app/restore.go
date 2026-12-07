package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// RestoreAll reapplies persisted desired Links through the same idempotent
// Ensure lifecycle as ordinary operations. Completed results precede a
// failure, so the CLI can report actual partial progress without concealing
// a failed reapply.
func (e *Engine) RestoreAll(ctx context.Context) ([]Result, error) {
	return e.RestoreAllWithLinkTimeout(ctx, 0)
}

// RestoreAllWithLinkTimeout gives each Link its own operation budget, rather
// than making unrelated Links consume a single fixed startup deadline.
// A zero budget leaves the caller's context as the only deadline.
func (e *Engine) RestoreAllWithLinkTimeout(ctx context.Context, perLink time.Duration) ([]Result, error) {
	gateCtx, cancelGate := restoreStepContext(ctx, perLink)
	maintenanceRelease, err := e.acquireMaintenance(gateCtx)
	cancelGate()
	if err != nil {
		return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "maintenance gate unavailable; no restore attempted", err)
	}
	defer maintenanceRelease()

	// A confirmed Link rp_filter policy is applied before restoring helpers.
	// A crash, reboot or interrupted Remove can leave a durable host-setting
	// journal to reconcile even when no desired Links remain. Failed Spoof
	// host policy must not prevent independent GRE/IPsec/etc Link recovery.
	var rpReconcileErr error
	if e.spoofRPFilter != nil {
		rpReconcileErr = e.spoofRPFilter.Reconcile(ctx, e.store)
	}
	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot load persisted Links", err)
	}
	if e.spoofRPFilter == nil && (len(snapshot.SpoofRPFilterClaims) != 0 || len(snapshot.SpoofRPFilterSettings) != 0) {
		rpReconcileErr = errors.New("confirmed Spoof rp_filter journal present but host policy manager unavailable")
	}
	// Recover exact extinct host effects before enumerating committed Links.
	// Keep failures per Link and never block independent backends.
	localRecoveryFailures := e.restoreLocalHostOperations(ctx, snapshot, perLink)
	if len(snapshot.LocalHostOperations) != 0 {
		snapshot, err = e.store.Load(ctx)
		if err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot reload local host recovery journals", err)
		}
	}
	// A committed Spoof Remove receipt is an authorization to resume only
	// that exact original retirement. Do this before considering the host's
	// last restore-unit owner; a crash during Remove cannot strand secrets.
	spoofRetireFailures := e.restorePendingSpoofRetirements(ctx, snapshot, perLink)
	if len(snapshot.SpoofRemovalReceipts) != 0 {
		snapshot, err = e.store.Load(ctx)
		if err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "spoof", "cannot reload Spoof credential retirement receipts", err)
		}
	}

	if rpReconcileErr != nil && len(snapshot.Links) == 0 {
		// Never retire the reboot reconciliation unit while a confirmed,
		// journaled host policy might still require its original cleanup.
		return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "spoof", "pending confirmed rp_filter host policy requires reconciliation before empty-state cleanup", rpReconcileErr)
	}

	if len(snapshot.Links) == 0 && (len(spoofRetireFailures) > 0 || outstandingSpoofRecovery(snapshot) > 0) {
		return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "spoof",
			"pending committed Spoof credential/host policy recovery forbids last restore-unit cleanup", errors.Join(spoofRetireFailures...))
	}

	// A crash journal is NOT a committed, healthy Link, and an empty
	// desired-State snapshot with pending effects is not proof that the
	// host can be cleaned up or ordinary restore safely replayed.
	if len(snapshot.Links) == 0 {
		if pending := uncommittedRecoveryFailures(snapshot); len(pending) != 0 {
			return nil, stlerr.Wrap(stlerr.CodeConflict, "restore_all", "", "",
				"unfinished host operations prevent empty-State restore-unit cleanup", errors.Join(pending...))
		}
	}
	if len(snapshot.Links) == 0 && e.restorePersistence != nil {
		// Recheck under the same narrowly scoped lock used by every desired
		// state/persistence transition. A missing file or mount is not proof
		// that an existing reboot unit should be removed.
		cleanupCtx, cancelCleanup := restoreStepContext(ctx, perLink)
		defer cancelCleanup()
		release, lockErr := e.locks.Acquire(cleanupCtx, []domain.ResourceClaim{restoreLockClaim()})
		if lockErr != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot lock restore persistence", lockErr)
		}
		fresh, reconcileErr := e.store.Load(cleanupCtx)
		if reconcileErr == nil && len(fresh.Links) == 0 {
			if pending := uncommittedRecoveryFailures(fresh); len(pending) != 0 {
				reconcileErr = stlerr.Wrap(stlerr.CodeConflict, "restore_all", "", "",
					"unfinished host operations prevent restore-unit cleanup", errors.Join(pending...))
			}
		}
		if reconcileErr == nil && outstandingRestoreObligations(fresh) > 0 {
			reconcileErr = stlerr.New(stlerr.CodeConflict, "restore_all", "", "spoof", "pending Link or confirmed host recovery forbids restore-unit cleanup")
		}
		if reconcileErr == nil && len(fresh.Links) == 0 {
			committed := false
			if witness, ok := e.store.(interface {
				HasCommittedState(context.Context) (bool, error)
			}); ok {
				committed, reconcileErr = witness.HasCommittedState(cleanupCtx)
			}
			if reconcileErr == nil {
				if committed {
					// A durable empty snapshot permits removing only STL's
					// owned unit (also retries failed last-owner cleanup).
					reconcileErr = e.restorePersistence.RemoveRestore(cleanupCtx)
				} else {
					var installed bool
					installed, reconcileErr = e.restorePersistence.IsRestoreInstalled(cleanupCtx)
					if reconcileErr == nil && installed {
						reconcileErr = stlerr.New(stlerr.CodeState, "restore_all", "", "", "restore unit exists but persisted desired state is missing")
					}
				}
			}
		}
		releaseErr := release()
		if reconcileErr != nil {
			if typed, ok := reconcileErr.(*stlerr.Error); ok {
				return nil, typed
			}
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot reconcile restore persistence", reconcileErr)
		}
		if releaseErr != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot release restore persistence lock", releaseErr)
		}
		snapshot = fresh
	}

	results := make([]Result, 0, len(snapshot.Links))
	perLinkFailures := append(spoofRetireFailures, uncommittedRecoveryFailures(snapshot)...)
	for _, failure := range localRecoveryFailures {
		id := domain.LinkID(stlerr.Public(failure).ObjectID)
		if _, committed := snapshot.Find(id); committed {
			perLinkFailures = append(perLinkFailures, failure)
		}
	}
	if rpReconcileErr != nil {
		perLinkFailures = append(perLinkFailures, stlerr.Wrap(stlerr.CodeState, "restore", "", "spoof", "operator-confirmed rp_filter settings could not be reconciled; unrelated Links will still be attempted", rpReconcileErr))
	}
	for _, record := range restoreDependencyOrder(snapshot.Links) {
		if record.WSSSupersededBy != "" {
			// A superseded original is retained as protected State, not as a
			// desired active service. This applies even after a trusted new
			// kernel generation or a manual cold-boot witness.
			continue
		}
		if _, pending := snapshot.FindLocalHostOperation(record.Desired.ID); pending {
			continue
		}
		if blocked := quicRestoreRecoveryRequired(snapshot, record.Desired.ID); blocked != nil {
			perLinkFailures = append(perLinkFailures, blocked)
			continue
		}
		if blocked := WSSRecoveryRequired(snapshot, record.Desired.ID, "restore"); blocked != nil {
			perLinkFailures = append(perLinkFailures, blocked)
			continue
		}
		if err := ctx.Err(); err != nil {
			return results, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore canceled or timed out", errors.Join(err, errors.Join(perLinkFailures...)))
		}
		linkCtx, cancel := restoreStepContext(ctx, perLink)
		result, present, err := e.restorePersisted(linkCtx, record.Desired.ID)
		cancel()
		if err != nil {
			failure := contextualize(err, stlerr.CodeApply, "restore", record.Desired, "cannot restore persisted Link")
			// A failed backend is independent when rollback completed and the
			// shared state/lock system remains trustworthy. A shared-state,
			// unknown, or incomplete-rollback failure stops the batch.
			if ctx.Err() != nil {
				return results, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore canceled or timed out", errors.Join(ctx.Err(), errors.Join(perLinkFailures...), failure))
			}
			if !canContinueRestore(failure) {
				return results, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore halted after a shared or unrecoverable failure", errors.Join(errors.Join(perLinkFailures...), failure))
			}
			perLinkFailures = append(perLinkFailures, failure)
			continue
		}
		if present {
			results = append(results, result)
		}
	}
	if len(perLinkFailures) != 0 {
		code := stlerr.CodeUnsupported
		for _, failure := range perLinkFailures {
			if stlerr.CodeOf(failure) != stlerr.CodeUnsupported {
				code = stlerr.CodeApply
				break
			}
		}
		return results, stlerr.Wrap(code, "restore_all", "", "",
			fmt.Sprintf("%d independent Link(s) could not be restored", len(perLinkFailures)), errors.Join(perLinkFailures...))
	}
	return results, nil
}

// A fresh deadline bounds one independent operation, not the collection.
func restoreStepContext(ctx context.Context, budget time.Duration) (context.Context, context.CancelFunc) {
	if budget > 0 {
		return context.WithTimeout(ctx, budget)
	}
	return context.WithCancel(ctx)
}

// Restore the underlay producer before any Link that routes through its
// private endpoints, regardless of lexicographic Link ID. A parent MASQUE TUN
// may change kernel ifindex on restart; restoring a child first would
// otherwise bind its FOU/GUE receive mapping to a disappearing interface.
// Independent siblings retain their saved order. Impossible dependency cycles
// are left to the normal per-Link validation rather than blocking siblings.
func restoreDependencyOrder(saved []state.LinkRecord) []state.LinkRecord {
	type endpoints struct {
		local, peer string
	}
	parents := make(map[endpoints][]int, len(saved))
	for i, record := range saved {
		own := record.Desired.Addresses
		if own.Local.IsValid() && own.Peer.IsValid() {
			key := endpoints{local: own.Local.Addr().String(), peer: own.Peer.Addr().String()}
			parents[key] = append(parents[key], i)
		}
	}
	degrees := make([]int, len(saved))
	children := make([][]int, len(saved))
	for i, record := range saved {
		underlay := record.Desired.Underlay
		key := endpoints{local: underlay.Local.String(), peer: underlay.Peer.String()}
		for _, producer := range parents[key] {
			if producer == i || saved[producer].Paused || saved[producer].WSSSupersededBy != "" {
				continue
			}
			degrees[i]++
			children[producer] = append(children[producer], i)
		}
	}
	ordered := make([]state.LinkRecord, 0, len(saved))
	done := make([]bool, len(saved))
	for range saved {
		ready := -1
		for i := range saved {
			if !done[i] && degrees[i] == 0 {
				ready = i
				break
			}
		}
		if ready < 0 {
			// Cyclic or otherwise impossible saved topology: keep independent
			// work done and allow Engine validation to reject each bad Link.
			for i, record := range saved {
				if !done[i] {
					ordered = append(ordered, record)
				}
			}
			break
		}
		done[ready] = true
		ordered = append(ordered, saved[ready])
		for _, child := range children[ready] {
			degrees[child]--
		}
	}
	return ordered
}

// KnownLocalDependents reports persisted topology candidates that use a
// selected Link's local private address as an underlay source, transitively.
// Actual routes and external application dependencies may differ.
func KnownLocalDependents(snapshot state.Snapshot, id domain.LinkID) []domain.LinkID {
	selected, ok := snapshot.Find(id)
	if !ok {
		return nil
	}
	seen := map[domain.LinkID]bool{id: true}
	queue := []domain.Link{selected.Desired}
	var out []domain.LinkID
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		for _, rec := range snapshot.Links {
			child := rec.Desired
			if seen[child.ID] || rec.WSSSupersededBy != "" {
				continue
			}
			if parent.Addresses.Local.IsValid() && child.Underlay.Local == parent.Addresses.Local.Addr() {
				seen[child.ID] = true
				out = append(out, child.ID)
				queue = append(queue, child)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Both the iteration snapshot and the locked refresh must reject every
// pending QUIC operation before paused intent can make restore a no-op.
func quicRestoreRecoveryRequired(snapshot state.Snapshot, id domain.LinkID) *stlerr.Error {
	if blocked := QUICActivationRecoveryRequired(snapshot, id, "restore"); blocked != nil {
		return blocked
	}
	if _, unresolved := snapshot.FindQUICCrashOperation(id); unresolved {
		return stlerr.New(stlerr.CodeConflict, "restore", string(id), "quic",
			"unresolved QUIC pre-effect journal blocks automatic Link replay")
	}
	return nil
}

// restorePersisted holds the per-Link lock while refreshing committed intent.
// Unlike Ensure(userInput), it never replays stale intent captured before a
// concurrent Remove or update. It calls the same normal executeLocked engine.
func (e *Engine) restorePersisted(ctx context.Context, id domain.LinkID) (Result, bool, error) {
	release, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(id)})
	if err != nil {
		// Only a positively observed deadline during exact Link-lock
		// admission is an independent pre-effect conflict. Shared State,
		// other lock failures and uncertain effects keep their stop policy.
		// RestoreAll still gives parent cancellation precedence.
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == context.DeadlineExceeded {
			busy := stlerr.Wrap(stlerr.CodeConflict, "restore", string(id), "", "selected Link lock wait exceeded its operation deadline; no Link effect attempted", err)
			busy.ReasonCode = "restore_link_lock_timeout"
			busy.NextStep = "Wait for the active Link operation to finish, then retry Restore or Repair the selected Link."
			return Result{}, false, stlerr.WithEvidence(busy, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required",
			})
		}
		return Result{}, false, stlerr.Wrap(stlerr.CodeState, "restore", string(id), "", "cannot lock persisted Link", err)
	}
	defer release()

	fresh, err := e.store.Load(ctx)
	if err != nil {
		return Result{}, false, stlerr.Wrap(stlerr.CodeState, "restore", string(id), "", "cannot reload persisted Link intent", err)
	}
	fresh, err = e.reconcileLocalHostLocked(ctx, fresh, id)
	if err != nil {
		return Result{}, true, err
	}
	record, exists := fresh.Find(id)
	if op, pending := fresh.FindReplacement(id); pending {
		// Reboot must never infer a finalization/rollback decision. A stable
		// trial restores only its committed successor, with fresh vacancy
		// proof in the canonical Ensure; interrupted phases need continuation.
		if op.Phase != state.ReplacementTrial && op.Phase != state.ReplacementStaged && op.Phase != state.ReplacementCommitting {
			return Result{}, true, replacementBusy(id)
		}
		if ((op.Phase == state.ReplacementTrial || op.Phase == state.ReplacementCommitting) && id == op.Original.Desired.ID) || (op.Phase == state.ReplacementStaged && id == op.Successor.ID) {
			return Result{}, false, nil
		}
		if record.Paused {
			return Result{}, false, nil
		}
		if err := e.confirmReplacement(ctx, op); err != nil {
			return Result{}, true, stlerr.Wrap(stlerr.CodeState, "restore", string(id), "", "replacement journal durability not confirmed", err)
		}
		ctx = replacementContext(ctx, op, id, backend.OperationEnsure)
	}
	if _, unresolved := fresh.FindMASQUEOperation(id); exists && unresolved {
		return Result{}, true, stlerr.New(stlerr.CodeConflict, "restore", string(id), "masque", "unresolved MASQUE pre-effect journal blocks automatic Link replay")
	}
	if exists && record.Desired.Backend == domain.BackendIPsec {
		if pending := ipsecRecoveryRequired(fresh, id); pending != nil {
			return Result{}, true, stlerr.WithEvidence(pending, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required"})
		}
	}
	if blocked := quicRestoreRecoveryRequired(fresh, id); blocked != nil {
		return Result{}, true, blocked
	}
	if blocked := WSSRecoveryRequired(fresh, id, "restore"); exists && blocked != nil {
		return Result{}, true, blocked
	}
	if exists && (record.WSSSupersededBy != "" || record.Paused) {
		return Result{}, false, nil
	}
	if !exists {
		// Remove won before restore: skip rather than resurrecting the Link.
		return Result{}, false, nil
	}
	if err := record.Desired.Validate(); err != nil {
		return Result{}, true, contextualize(err, stlerr.CodeInvalid, "restore", record.Desired, "invalid persisted Link")
	}

	if e.restoreModules != nil {
		if prepareErr := e.restoreModules(ctx, record.Desired); prepareErr != nil {
			return Result{}, true, stlerr.Wrap(stlerr.CodeUnsupported, "restore", string(id), string(record.Desired.Backend),
				"committed Link's selected kernel dependency could not be restored", prepareErr)
		}
	}
	prior := record.Desired
	result, err := e.executeLocked(ctx, backend.Request{Operation: backend.OperationEnsure, Prior: &prior, Link: record.Desired}, record, "")
	if err != nil || record.Desired.Backend != domain.BackendIPsec {
		return result, true, err
	}
	// Native strongSwan starts with empty IKE/CHILD SAs after a host reboot.
	// Canonical Ensure restores a committed owned XFRM device and private VICI
	// profile, but does NOT initiate an IKE exchange (start_action=none).
	// Only previously committed IPsec Links may reconnect, and only after
	// exact refreshed owner claims, locks and live SA inventory are verified.
	if err := e.reconnectRestoredIPsecLocked(ctx, record.Desired); err != nil {
		return result, true, err
	}
	return result, true, nil
}

// reconnectRestoredIPsecLocked runs under RestoreAll's maintenance lease and
// per-Link lock. It never creates a Link, accepts pending Quick Link staging,
// bypasses Engine transactions or adopts a daemon. Resource locks and
// immutable committed ownership are re-checked before VICI initiation.
func (e *Engine) reconnectRestoredIPsecLocked(ctx context.Context, desired domain.Link) error {
	first, err := e.store.Load(ctx)
	if err != nil {
		return stlerr.New(stlerr.CodeState, "ipsec_restore_connect", string(desired.ID), "ipsec", "committed Link state unavailable after restore")
	}
	record, found := first.Find(desired.ID)
	if !found || record.Desired != desired || len(record.OwnedResources) == 0 {
		return stlerr.New(stlerr.CodeConflict, "ipsec_restore_connect", string(desired.ID), "ipsec", "exact committed IPsec owner missing after restore")
	}
	claims, err := resourceLockClaims(record.OwnedResources)
	if err != nil {
		return stlerr.New(stlerr.CodeState, "ipsec_restore_connect", string(desired.ID), "ipsec", "committed IPsec resource locks invalid")
	}
	release, err := e.locks.Acquire(ctx, claims)
	if err != nil {
		return stlerr.New(stlerr.CodeState, "ipsec_restore_connect", string(desired.ID), "ipsec", "cannot lock restored IPsec resources")
	}
	defer release()
	fresh, err := e.store.Load(ctx)
	if err != nil {
		return stlerr.New(stlerr.CodeState, "ipsec_restore_connect", string(desired.ID), "ipsec", "cannot recheck committed IPsec state")
	}
	exact, present := fresh.Find(desired.ID)
	if !present || exact.Desired != record.Desired ||
		!slices.EqualFunc(exact.OwnedResources, record.OwnedResources,
			func(a, b domain.ResourceClaim) bool { return a.Canonical() == b.Canonical() }) {
		return stlerr.New(stlerr.CodeConflict, "ipsec_restore_connect", string(desired.ID), "ipsec", "committed IPsec resources changed before reconnection")
	}
	if _, pending := fresh.FindPendingIPsec(desired.ID); pending {
		return stlerr.New(stlerr.CodeConflict, "ipsec_restore_connect", string(desired.ID), "ipsec", "staged IPsec credential cannot automatically connect")
	}
	if _, pending := fresh.FindIPsecReapplyOperation(desired.ID); pending {
		return stlerr.New(stlerr.CodeConflict, "ipsec_restore_connect", string(desired.ID), "ipsec", "unreconciled IPsec reapply forbids reconnection")
	}
	if _, pending := fresh.FindIPsecVICIOperation(desired.ID); pending {
		return stlerr.New(stlerr.CodeConflict, "ipsec_restore_connect", string(desired.ID), "ipsec", "unreconciled IPsec VICI transaction forbids reconnection")
	}
	impl, ok := e.backends.Get(domain.BackendIPsec)
	if !ok {
		return stlerr.New(stlerr.CodeUnsupported, "ipsec_restore_connect", string(desired.ID), "ipsec", "IPsec runtime unavailable after restore")
	}
	inspector, ok := impl.(interface {
		DiagnosticState(context.Context, domain.Link) (ipsec.DiagnosticState, error)
	})
	if !ok {
		return stlerr.New(stlerr.CodeUnsupported, "ipsec_restore_connect", string(desired.ID), "ipsec", "IPsec SA verification unavailable")
	}
	observed, err := inspector.DiagnosticState(ctx, exact.Desired)
	if err != nil || !observed.ConnectionConfigured || observed.IfIndex <= 0 {
		return stlerr.New(stlerr.CodeInspect, "ipsec_restore_connect", string(desired.ID), "ipsec", "restored IPsec device or SA inventory unverified")
	}
	if observed.SecurityAssociationPresent {
		// Manual restore of an already-healthy Link does not start extra IKE.
		return nil
	}
	connect, ok := impl.(interface {
		Connect(context.Context, domain.Link, []domain.ResourceClaim) error
	})
	if !ok {
		return stlerr.New(stlerr.CodeUnsupported, "ipsec_restore_connect", string(desired.ID), "ipsec", "IPsec scoped connection initiation unavailable")
	}
	if err := connect.Connect(ctx, exact.Desired, exact.OwnedResources); err != nil {
		// Local Ensure committed successfully. This scoped initiation cannot
		// prove traffic: report a Link-local verification failure so independent
		// siblings still restore. Never retry an indeterminate IKE attempt or
		// expose raw peer/PSK/VICI diagnostics.
		return stlerr.New(stlerr.CodeVerify, "ipsec_restore_connect", string(desired.ID), "ipsec", "restored IPsec configuration is committed but automatic IKE initiation failed or is indeterminate; inspect live SA")
	}
	return nil
}

func canContinueRestore(err error) bool {
	switch stlerr.CodeOf(err) {
	case stlerr.CodeUnsupported, stlerr.CodeInvalid, stlerr.CodeConflict,
		stlerr.CodeInspect, stlerr.CodePlan, stlerr.CodeValidate,
		stlerr.CodeVerify:
		return true
	default:
		return false
	}
}
