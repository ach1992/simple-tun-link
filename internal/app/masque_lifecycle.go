package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// prepareMASQUEOperation runs after the canonical Engine's maintenance,
// Link and resource locks, fresh host inventory and backend Validate. Every
// future host service/TUN mutation must be preceded by this durable
// credential-free pre-effect reservation. Unknown process/commit outcomes
// retain it, blocking accidental adoption or unsafe automatic retry.
func (e *Engine) prepareMASQUEOperation(ctx context.Context, request backend.Request,
	prior state.LinkRecord, resources []domain.ResourceClaim) (state.MASQUEOperation, error) {
	if request.Link.Backend != domain.BackendMASQUE ||
		(request.Operation != backend.OperationEnsure && request.Operation != backend.OperationRemove && request.Operation != backend.OperationPause) {
		return state.MASQUEOperation{}, errors.New("MASQUE pre-effect operation invalid")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return state.MASQUEOperation{}, errors.New("MASQUE origin nonce unavailable")
	}
	op := state.MASQUEOperation{
		Intent: request.Link, Operation: string(request.Operation),
		HadCommittedLink: prior.Desired.ID == request.Link.ID,
		Nonce:            hex.EncodeToString(random[:]), Resources: slices.Clone(resources),
		PriorEffectNonce: prior.MASQUELastEffectNonce, PriorPaused: prior.Paused,
	}
	if request.EditTXQueue {
		op.QueueEdit = true
		op.PriorTXQueue = prior.Desired.TXQueue
	}
	if request.EditMTU {
		op.MTUEdit = true
		op.PriorMTU, op.PriorMTUTuning = prior.Desired.MTU, prior.Desired.MASQUE.MTUTuning
	}
	// Resource claims are already sorted/validated by the one Engine.
	if err := e.store.Update(ctx, func(snapshot *state.Snapshot) error {
		if _, blocked := snapshot.FindMASQUEOperation(request.Link.ID); blocked {
			return errors.New("unresolved MASQUE operation already reserves this Link")
		}
		if _, retired := snapshot.FindMASQUERemovalReceipt(request.Link.ID); retired {
			return errors.New("MASQUE removed Link identity cannot be reused")
		}
		existing, found := snapshot.Find(request.Link.ID)
		if !op.MatchesPrior(existing, found) {
			return errors.New("MASQUE committed owner changed before preparing host effects")
		}
		if !found && request.Operation != backend.OperationEnsure {
			return errors.New("MASQUE saved operation requires a committed Link")
		}
		snapshot.MASQUEOperations = append(snapshot.MASQUEOperations, op)
		return nil
	}); err != nil {
		return state.MASQUEOperation{}, fmt.Errorf("MASQUE pre-effect journal publication failed: %w", err)
	}
	return op, nil
}

// masqueJournalMatches also verifies absence when no backend effect was
// planned. A missing or different pending journal is never proof of the
// original transaction's pre-publication state.
func masqueJournalMatches(snapshot state.Snapshot, id domain.LinkID, prepared state.MASQUEOperation) bool {
	current, present := snapshot.FindMASQUEOperation(id)
	if prepared.Nonce == "" {
		return !present
	}
	return present && reflect.DeepEqual(current, prepared)
}

// masquePublished must distinguish a newly committed Ensure/Restore from
// the identical desired Link that existed before it. Only the new effect
// nonce and consumed journal prove publication of this transaction.
func masquePublished(snapshot state.Snapshot, request backend.Request, prior state.LinkRecord, resources []domain.ResourceClaim, prepared state.MASQUEOperation) bool {
	if _, pending := snapshot.FindMASQUEOperation(request.Link.ID); pending {
		return false
	}
	record, present := snapshot.Find(request.Link.ID)
	if request.Operation == backend.OperationRemove {
		receipt, retired := snapshot.FindMASQUERemovalReceipt(request.Link.ID)
		return !present && retired && receipt.Link == request.Link &&
			receipt.MaterialSHA256 == request.Link.MASQUE.MaterialSHA256 && receipt.Purpose == "removed"
	}
	nonce := prior.MASQUELastEffectNonce
	if prepared.Nonce != "" {
		nonce = prepared.Nonce
	}
	return (request.Operation == backend.OperationEnsure || request.Operation == backend.OperationPause) && present && nonce != "" &&
		record.Desired == request.Link && record.Paused == (request.Operation == backend.OperationPause) && record.MASQUELastEffectNonce == nonce &&
		slices.Equal(record.OwnedResources, resources)
}
