package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostaddress"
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
func (e *Engine) RestoreAllWithLinkTimeout(ctx context.Context, perLink time.Duration) (restored []Result, resultErr error) {
	ctx = context.WithValue(ctx, restoreAttemptKey{}, true)
	gateCtx, cancelGate := restoreStepContext(ctx, perLink)
	maintenanceRelease, err := e.acquireMaintenance(gateCtx)
	cancelGate()
	if err != nil {
		return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "maintenance gate unavailable; no restore attempted", err)
	}
	defer func() {
		if unlockErr := maintenanceRelease(); unlockErr != nil {
			resultErr = stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot release restore maintenance gate", errors.Join(resultErr, unlockErr))
		}
	}()

	// A confirmed Link rp_filter policy is applied before restoring helpers.
	// A crash, reboot or interrupted Remove can leave a durable host-setting
	// journal to reconcile even when no desired Links remain. Failed Spoof
	// host policy must not prevent independent GRE/IPsec/etc Link recovery.
	var rpReconcileErr error
	if e.spoofRPFilter != nil {
		rpReconcileErr = e.spoofRPFilter.Reconcile(ctx, e.store)
		if rpReconcileErr != nil && !scopedPreliminaryRestoreFailure(rpReconcileErr) {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "spoof", "shared host policy recovery integrity unverified; no further restore attempted", rpReconcileErr)
		}
	}
	snapshot, err := e.store.Load(ctx)
	if err != nil {
		return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot load persisted Links", err)
	}
	if e.spoofRPFilter == nil && (len(snapshot.SpoofRPFilterClaims) != 0 || len(snapshot.SpoofRPFilterSettings) != 0) {
		rpReconcileErr = stlerr.New(stlerr.CodeUnsupported, "restore", "", "spoof", "confirmed Spoof rp_filter journal present but host policy manager unavailable")
	}
	// Recover exact extinct host effects before enumerating committed Links.
	// Keep failures per Link and never block independent backends.
	localRecoveryFailures := e.restoreLocalHostOperations(ctx, snapshot, perLink)
	for _, failure := range localRecoveryFailures {
		if sharedRestoreError(failure) {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot verify shared state, locks or persistence during local recovery", errors.Join(localRecoveryFailures...))
		}
	}
	if len(snapshot.LocalHostOperations) != 0 {
		snapshot, err = e.store.Load(ctx)
		if err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot reload local host recovery journals", errors.Join(err, errors.Join(localRecoveryFailures...)))
		}
	}
	for _, op := range snapshot.LocalHostOperations {
		if op.PersistenceUncertain {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "shared restore-unit persistence remains unverified", LocalHostRecoveryRequired(snapshot, op.Intent.ID, "restore"))
		}
	}
	// A committed Spoof Remove receipt is an authorization to resume only
	// that exact original retirement. Do this before considering the host's
	// last restore-unit owner; a crash during Remove cannot strand secrets.
	spoofRetireFailures := e.restorePendingSpoofRetirements(ctx, snapshot, perLink)
	for _, failure := range spoofRetireFailures {
		if !scopedPreliminaryRestoreFailure(failure) {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "spoof", "shared retirement recovery integrity unverified; no further restore attempted", errors.Join(spoofRetireFailures...))
		}
	}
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
		if releaseErr != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot release restore persistence lock", errors.Join(reconcileErr, releaseErr))
		}
		if reconcileErr != nil {
			if typed, ok := reconcileErr.(*stlerr.Error); ok {
				return nil, typed
			}
			return nil, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot reconcile restore persistence", reconcileErr)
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
		perLinkFailures = append(perLinkFailures, stlerr.Wrap(stlerr.CodeOf(rpReconcileErr), "restore", "", "spoof", "operator-confirmed rp_filter settings could not be reconciled; unrelated Links will still be attempted", rpReconcileErr))
	}
	// Wait for confirmed missing local addresses/required routes concurrently, but keep all
	// effectful Engine calls serial. Ready independent siblings never wait
	// behind an absent endpoint. Waiting and retry share the original Link
	// operation deadline and do not hold Link or resource locks.
	type delayedRestore struct {
		record       state.LinkRecord
		ctx          context.Context
		cancel       context.CancelFunc
		cancelWait   context.CancelFunc
		stateChanged bool
		target       restoreReadinessTarget
		failure      error
	}
	type networkReady struct {
		id  domain.LinkID
		err error
	}
	pending := make(map[domain.LinkID]delayedRestore)
	ready := make(chan networkReady, len(snapshot.Links))
	var waiters sync.WaitGroup
	defer func() {
		for _, wait := range pending {
			wait.cancel()
		}
		waiters.Wait()
	}()
	pendingFailures := func() error {
		failures := append([]error(nil), perLinkFailures...)
		for _, record := range snapshot.Links {
			if wait, ok := pending[record.Desired.ID]; ok {
				failures = append(failures, wait.failure)
			}
		}
		return errors.Join(failures...)
	}
	attempt := func(record state.LinkRecord, linkCtx context.Context, cancel context.CancelFunc, observed restoreReadinessTarget) error {
		result, present, err := e.restorePersisted(linkCtx, record.Desired.ID)
		if err == nil {
			cancel()
			if present {
				results = append(results, result)
			}
			return nil
		}
		failure := contextualize(err, stlerr.CodeApply, "restore", record.Desired, "cannot restore persisted Link")
		if ctx.Err() != nil {
			cancel()
			return stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore canceled or timed out", errors.Join(ctx.Err(), pendingFailures(), failure))
		}
		if !canContinueRestore(failure) {
			cancel()
			return stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore halted after a shared or unrecoverable failure", errors.Join(pendingFailures(), failure))
		}
		target, wait := e.restoreReadinessWait(failure)
		if errors.Is(failure, hostaddress.ErrAmbiguous) || target.address.IsValid() {
			failure = restoreAddressFailure(record.Desired, failure)
		}
		if wait != nil && target != observed && linkCtx.Err() == nil {
			fresh, loadErr := e.loadRestoreWaitSnapshot(linkCtx)
			if loadErr != nil {
				cancel()
				return stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot verify State before waiting for local network", errors.Join(pendingFailures(), failure, loadErr))
			}
			current, found := fresh.Find(record.Desired.ID)
			// Remove/Pause may win immediately after the failed locked attempt,
			// before its readiness observer is even registered.
			if (!found || current.Paused || current.WSSSupersededBy != "") &&
				!restoreRecoveryPending(fresh, record.Desired.ID) {
				cancel()
				return nil
			}
			if found && current.Desired == record.Desired && !current.Paused &&
				current.WSSSupersededBy == "" && !restoreRecoveryPending(fresh, record.Desired.ID) &&
				!unavailableRestoreProducer(fresh, record.Desired.ID, target.localAddress()) {
				addresses, _ := current.Desired.LocalUnderlayAddresses()
				// WSS managed MTU uses the verified loopback route; other
				// required routes use the original committed underlay.
				if slices.Contains(addresses, target.localAddress()) ||
					(target.route.Source.IsLoopback() && current.Desired.Backend == domain.BackendWireGuardWSS) {
					// Separate observer cancellation from the original Link
					// budget. A concurrent committed mutation can invalidate
					// the target without requiring a new operation deadline.
					waitCtx, cancelWait := context.WithCancel(linkCtx)
					pending[record.Desired.ID] = delayedRestore{
						record: current, ctx: linkCtx, cancel: cancel, cancelWait: cancelWait,
						target: target, failure: failure,
					}
					waiters.Add(1)
					go func(id domain.LinkID, c context.Context, observe func(context.Context) error) {
						defer waiters.Done()
						ready <- networkReady{id, observe(c)}
					}(record.Desired.ID, waitCtx, wait)
					return nil
				}
			}
		}
		cancel()
		perLinkFailures = append(perLinkFailures, failure)
		return nil
	}
	for _, record := range restoreDependencyOrder(snapshot.Links) {
		if record.WSSSupersededBy != "" {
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
			return results, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore canceled or timed out", errors.Join(err, pendingFailures()))
		}
		linkCtx, cancel := restoreStepContext(ctx, perLink)
		if err := attempt(record, linkCtx, cancel, restoreReadinessTarget{}); err != nil {
			return results, err
		}
	}
	if len(pending) != 0 {
		// One collection-wide State observation cadence, only while a
		// network waiter exists. Network retries remain event-driven;
		// unchanged State does not trigger a retry or extend a deadline.
		// Observe independent Remove/Pause/Edit even when no netlink event
		// occurs (for example an old public address was never reassigned).
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		readCurrent := func() (state.Snapshot, error) {
			fresh, err := e.loadRestoreWaitSnapshot(ctx)
			if err != nil {
				return state.Snapshot{}, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "cannot verify committed State during local network wait", errors.Join(pendingFailures(), err))
			}
			return fresh, nil
		}
		obsolete := func(fresh state.Snapshot, id domain.LinkID, wait delayedRestore) bool {
			return !stateMatchesPrior(fresh, id, wait.record) ||
				restoreRecoveryPending(fresh, id) ||
				unavailableRestoreProducer(fresh, id, wait.target.localAddress())
		}
		for len(pending) > 0 {
			select {
			case <-ctx.Done():
				return results, stlerr.Wrap(stlerr.CodeState, "restore_all", "", "", "restore canceled or timed out", errors.Join(ctx.Err(), pendingFailures()))
			case <-ticker.C:
				fresh, err := readCurrent()
				if err != nil {
					return results, err
				}
				for id, wait := range pending {
					if !wait.stateChanged && obsolete(fresh, id, wait) {
						wait.stateChanged = true
						pending[id] = wait
						// Keep the entry until its observer acknowledges
						// cancellation. No stale event can affect a new wait.
						wait.cancelWait()
					}
				}
			case event := <-ready:
				wait := pending[event.id]
				wait.cancelWait()
				// Recheck even on timeout or a racing readiness event.
				// A verified concurrent Remove/Pause is not a failed Restore.
				fresh, err := readCurrent()
				if err != nil {
					return results, err
				}
				delete(pending, event.id)
				current, present := fresh.Find(event.id)
				recovery := restoreRecoveryPending(fresh, event.id)
				if (!present || current.Paused || current.WSSSupersededBy != "") && !recovery {
					wait.cancel()
					continue
				}
				if wait.stateChanged || obsolete(fresh, event.id, wait) {
					// Reevaluate the latest committed owner using the same
					// locked dispatcher and original budget. No stale target
					// or previous observer cancellation authorizes effects.
					if !present {
						current = wait.record
					}
					if err := attempt(current, wait.ctx, wait.cancel, restoreReadinessTarget{}); err != nil {
						return results, err
					}
					continue
				}
				if event.err != nil || wait.ctx.Err() != nil {
					wait.cancel()
					perLinkFailures = append(perLinkFailures, errors.Join(wait.failure, event.err, wait.ctx.Err()))
					continue
				}
				if err := attempt(wait.record, wait.ctx, wait.cancel, wait.target); err != nil {
					return results, err
				}
			}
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

// Only a real committed snapshot can cancel a pending restore. Keep the
// existing Store interface for injected/alternate state implementations.
func (e *Engine) loadRestoreWaitSnapshot(ctx context.Context) (state.Snapshot, error) {
	if store, ok := e.store.(interface {
		LoadCommitted(context.Context) (state.Snapshot, error)
	}); ok {
		return store.LoadCommitted(ctx)
	}
	return e.store.Load(ctx)
}

type restoreReadinessTarget struct {
	address netip.Addr
	route   hostaddress.MissingSourceRoute
}

func (t restoreReadinessTarget) localAddress() netip.Addr {
	if t.address.IsValid() {
		return t.address
	}
	return t.route.Source
}

// Both readiness types share the same per-Link deadline and event scheduler.
// Only the native owning pre-effect check can authorize a deferred retry.
func (e *Engine) restoreReadinessWait(err error) (restoreReadinessTarget, func(context.Context) error) {
	if address, ok := missingRestoreAddress(err); ok {
		target := restoreReadinessTarget{address: address}
		if e.restoreAddressWait == nil {
			return target, nil
		}
		return target, func(c context.Context) error { return e.restoreAddressWait(c, address) }
	}
	ev := stlerr.EvidenceOf(err)
	var route *hostaddress.MissingSourceRoute
	if ev != nil && ev.Stage == "validate" && ev.HostMutation == "not_attempted" && ev.DesiredState == "no_commit_attempted" &&
		errors.As(err, &route) && route.Source.IsValid() && route.Peer.IsValid() {
		target := restoreReadinessTarget{route: *route}
		if e.restoreRouteWait == nil {
			return target, nil
		}
		return target, func(c context.Context) error { return e.restoreRouteWait(c, *route) }
	}
	return restoreReadinessTarget{}, nil
}

// missingRestoreAddress deliberately excludes errors after any attempted
// host effect or uncertain desired-State publication.
func missingRestoreAddress(err error) (netip.Addr, bool) {
	var missing *hostaddress.MissingAddress
	ev := stlerr.EvidenceOf(err)
	if ev != nil && ev.HostMutation == "not_attempted" && ev.DesiredState == "no_commit_attempted" &&
		(ev.Stage == "plan" || ev.Stage == "validate") &&
		errors.As(err, &missing) && missing.Address.IsValid() {
		return missing.Address, true
	}
	return netip.Addr{}, false
}

func restoreAddressFailure(link domain.Link, err error) error {
	public := stlerr.Wrap(stlerr.CodeOf(err), "restore", string(link.ID), string(link.Backend),
		"committed local endpoint is not currently assigned or its readiness could not be verified", err)
	public.ReasonCode = "restore_local_endpoint_unavailable"
	public.NextStep = "Verify the saved local endpoint or local receiver bind and its address assignment with ip -json address show. Restore uses the committed endpoint; correct the host configuration if needed, then retry. Peer reachability is not required for local recovery."
	public.Evidence = stlerr.EvidenceOf(err)
	if errors.Is(err, hostaddress.ErrAmbiguous) {
		public.ReasonCode = "restore_local_endpoint_ambiguous"
		public.Detail = "committed local endpoint is assigned on multiple interfaces; unique local ownership is unverified"
	}
	return public
}

// A pending operation for the selected producer makes a partially present
// local address insufficient proof of usable underlay ownership.
func restoreRecoveryPending(s state.Snapshot, id domain.LinkID) bool {
	_, local := s.FindLocalHostOperation(id)
	_, masque := s.FindMASQUEOperation(id)
	if local || masque || quicRestoreRecoveryRequired(s, id) != nil ||
		WSSRecoveryRequired(s, id, "restore") != nil || ipsecRecoveryRequired(s, id) != nil {
		return true
	}
	if op, exists := s.FindReplacement(id); exists {
		return op.Phase != state.ReplacementTrial && op.Phase != state.ReplacementStaged && op.Phase != state.ReplacementCommitting
	}
	return false
}

// Do not wait for an absent address owned by a producer that Restore cannot
// replay automatically. Paused intent is not a reason to reject an already
// assigned underlay accepted by normal backend admission.
func unavailableRestoreProducer(s state.Snapshot, child domain.LinkID, address netip.Addr) bool {
	for _, parent := range s.Links {
		if parent.Desired.ID != child && parent.WSSSupersededBy == "" &&
			parent.Desired.Addresses.Local.Addr() == address &&
			(parent.Paused || restoreRecoveryPending(s, parent.Desired.ID)) {
			return true
		}
	}
	return false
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
	parents := make(map[string][]int, len(saved))
	for i, record := range saved {
		own := record.Desired.Addresses
		if own.Local.IsValid() {
			key := own.Local.Addr().String()
			parents[key] = append(parents[key], i)
		}
	}
	degrees := make([]int, len(saved))
	children := make([][]int, len(saved))
	for i, record := range saved {
		addresses, _ := record.Desired.LocalUnderlayAddresses() // Invalid saved intent is rejected by locked admission.
		for _, address := range addresses {
			for _, producer := range parents[address.String()] {
				if producer == i || saved[producer].Paused || saved[producer].WSSSupersededBy != "" {
					continue
				}
				degrees[i]++
				children[producer] = append(children[producer], i)
			}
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
			addresses, _ := child.LocalUnderlayAddresses()
			if parent.Addresses.Local.IsValid() && slices.Contains(addresses, parent.Addresses.Local.Addr()) {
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
func (e *Engine) restorePersisted(ctx context.Context, id domain.LinkID) (result Result, present bool, err error) {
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
	defer func() {
		if unlockErr := release(); unlockErr != nil {
			err = stlerr.Wrap(stlerr.CodeState, "restore", string(id), "", "cannot release Link lock", errors.Join(err, unlockErr))
		}
	}()

	fresh, err := e.loadRestoreWaitSnapshot(ctx)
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

	// The source address of this Link is itself owned by an unresolved
	// local producer. A partially present interface/address is not proof
	// that the producer is usable. Other Links keep ordinary admission.
	addresses, err := record.Desired.LocalUnderlayAddresses()
	if err != nil {
		return Result{}, true, contextualize(err, stlerr.CodeInvalid, "restore", record.Desired, "invalid committed local endpoints")
	}
	for _, parent := range fresh.Links {
		if parent.Desired.ID != id && parent.WSSSupersededBy == "" &&
			slices.Contains(addresses, parent.Desired.Addresses.Local.Addr()) &&
			restoreRecoveryPending(fresh, parent.Desired.ID) {
			blocked := stlerr.New(stlerr.CodeConflict, "restore", string(id), string(record.Desired.Backend),
				"committed underlay source belongs to an unresolved Link operation")
			blocked.ReasonCode = "restore_underlay_dependency_unresolved"
			blocked.NextStep = "Reconcile the original underlay-producing Link " + string(parent.Desired.ID) + " before restoring this dependent Link."
			return Result{}, true, stlerr.WithEvidence(blocked, stlerr.OperationEvidence{
				Stage: "preflight", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required"})
		}
	}
	if record.Desired.Backend != domain.BackendMASQUE && record.Desired.Backend != domain.BackendSpoof {
		if manager, ok := e.mtuManager.(interface {
			ValidateRestoreReadiness(context.Context, domain.Link) error
		}); ok && (record.Desired.MTU.Mode == domain.MTUAuto || record.Desired.MTU.Mode == domain.MTUManual) {
			if readyErr := manager.ValidateRestoreReadiness(ctx, record.Desired); readyErr != nil {
				// Same existing MTU policy, evaluated before Link dispatch.
				// Unavailable local route is not a shared-state failure.
				info := stlerr.Public(readyErr)
				detail := info.Detail
				if info.Code == stlerr.CodeInternal || detail == "" {
					detail = "committed managed MTU readiness could not be verified"
				}
				failure := stlerr.Wrap(stlerr.CodeValidate, "restore", string(id), string(record.Desired.Backend), detail, readyErr)
				failure.ReasonCode, failure.NextStep = info.ReasonCode, info.NextStep
				return Result{}, true, stlerr.WithEvidence(failure, stlerr.OperationEvidence{
					Stage: "validate", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required"})
			}
		}
	}
	if e.restoreModules != nil {
		if prepareErr := e.restoreModules(ctx, record.Desired); prepareErr != nil {
			return Result{}, true, stlerr.Wrap(stlerr.CodeUnsupported, "restore", string(id), string(record.Desired.Backend),
				"committed Link's selected kernel dependency could not be restored", prepareErr)
		}
	}
	prior := record.Desired
	result, err = e.executeLocked(ctx, backend.Request{Operation: backend.OperationEnsure, Prior: &prior, Link: record.Desired}, record, "")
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
func (e *Engine) reconnectRestoredIPsecLocked(ctx context.Context, desired domain.Link) (resultErr error) {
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
	defer func() {
		if unlockErr := release(); unlockErr != nil {
			resultErr = stlerr.Wrap(stlerr.CodeState, "ipsec_restore_connect", string(desired.ID), "ipsec", "cannot release restored IPsec resource locks", errors.Join(resultErr, unlockErr))
		}
	}()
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

// These are process-local classifications, not public error codes or
// persistent ownership proofs. They survive the usual error wrapping.
type restoreAttemptKey struct{}

func isRestoreAttempt(ctx context.Context) bool {
	attempt, _ := ctx.Value(restoreAttemptKey{}).(bool)
	return attempt
}

type isolatedRestoreFailure struct{ cause error }

func (e *isolatedRestoreFailure) Error() string { return e.cause.Error() }
func (e *isolatedRestoreFailure) Unwrap() error { return e.cause }

type sharedRestoreFailure struct{ cause error }

func (e *sharedRestoreFailure) Error() string { return e.cause.Error() }
func (e *sharedRestoreFailure) Unwrap() error { return e.cause }

// Managed WSS/QUIC/MASQUE and scoped IPsec have existing immutable
// reservations (IPsec phase journals bind its exact committed claims).
// Confirm those reservations and the shared writer under the already held
// resource locks. Retain all recovery obligations even after an apparently
// successful rollback; this is isolation evidence, not clearance.
func (e *Engine) settleReservedRestoreFailure(ctx context.Context, prior state.LinkRecord, planned, reserved []domain.ResourceClaim, original error, ev stlerr.OperationEvidence, matches func(state.Snapshot) bool) error {
	if ev.HostMutation != "attempted" || ev.DesiredState != "no_commit_attempted" || sharedRestoreError(original) {
		return original
	}
	switch stlerr.CodeOf(original) {
	case stlerr.CodeApply, stlerr.CodeRollback, stlerr.CodeVerify:
	default:
		return original
	}
	switch ev.Stage {
	case "apply", "verify", "mtu_apply", "mtu_verify", "tx_queue_apply", "quic_generation", "quic_boot":
	default:
		return original
	}
	for _, claim := range planned {
		if !slices.ContainsFunc(reserved, func(r domain.ResourceClaim) bool { return r.Canonical() == claim.Canonical() }) {
			return original // No positive reservation for all prospective effects.
		}
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := e.store.Update(cleanup, func(s *state.Snapshot) error {
		if !stateMatchesPrior(*s, prior.Desired.ID, prior) || !matches(*s) {
			return fmt.Errorf("managed recovery reservation or committed owner changed")
		}
		return nil
	}); err != nil {
		return &sharedRestoreFailure{cause: errors.Join(original, err)}
	}
	return &isolatedRestoreFailure{cause: original}
}

func sharedRestoreError(err error) bool {
	var shared *sharedRestoreFailure
	var publication *state.PublicationError
	if errors.As(err, &shared) || errors.As(err, &publication) {
		return true
	}
	// Inspect every joined cause: a scoped rejection must never hide a
	// separate shared State failure behind errors.As's first match.
	return containsStateFailure(err)
}

func containsStateFailure(err error) bool {
	if typed, ok := err.(*stlerr.Error); ok && typed.Code == stlerr.CodeState {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range joined.Unwrap() {
			if containsStateFailure(cause) {
				return true
			}
		}
		return false
	}
	if err != nil {
		return containsStateFailure(errors.Unwrap(err))
	}
	return false
}

// Preliminary operations must positively distinguish scoped policy or
// retirement rejection from unknown shared integrity. A later Load is
// not confirmation of the preceding writer or lock's durability.
func scopedPreliminaryRestoreFailure(err error) bool {
	if sharedRestoreError(err) {
		return false
	}
	return positivelyScopedPreliminaryCause(err)
}

func positivelyScopedPreliminaryCause(err error) bool {
	if typed, ok := err.(*stlerr.Error); ok {
		return typed.Code == stlerr.CodeConflict || typed.Code == stlerr.CodeUnsupported
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !positivelyScopedPreliminaryCause(cause) {
				return false
			}
		}
		return true
	}
	if err != nil {
		return positivelyScopedPreliminaryCause(errors.Unwrap(err))
	}
	return false
}

func canContinueRestore(err error) bool {
	if sharedRestoreError(err) {
		return false
	}
	var local *isolatedRestoreFailure
	if errors.As(err, &local) {
		return true
	}
	if ev := stlerr.EvidenceOf(err); ev != nil && ev.HostMutation != "not_attempted" &&
		ev.DesiredState != "committed" && (ev.Rollback == "incomplete" || ev.Rollback == "unavailable") {
		return false
	}
	switch stlerr.CodeOf(err) {
	case stlerr.CodeUnsupported, stlerr.CodeInvalid, stlerr.CodeConflict,
		stlerr.CodeInspect, stlerr.CodePlan, stlerr.CodeValidate,
		stlerr.CodeVerify:
		return true
	default:
		return false
	}
}
