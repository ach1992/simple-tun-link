package state

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

type ReplacementPhase string

const (
	ReplacementStaged      ReplacementPhase = "staged"
	ReplacementSwitching   ReplacementPhase = "switching"
	ReplacementTrial       ReplacementPhase = "trial"
	ReplacementCommitting  ReplacementPhase = "committing"
	ReplacementRollingBack ReplacementPhase = "rolling_back"
)

// ReplacementOperation is one durable local handover, not another desired
// Link store. The canonical Link records continue to own actual resources.
// Keeping both exact intents and the prospective successor claims prevents
// another Link from taking a resource between the ordinary Engine steps.
// No secret material or peer-traffic assertion is stored here.
type ReplacementOperation struct {
	Original            LinkRecord             `json:"original"`
	Successor           domain.Link            `json:"successor"`
	SuccessorClaims     []domain.ResourceClaim `json:"successor_claims"`
	ReleasedAddresses   []domain.ResourceClaim `json:"released_addresses"`
	ConfirmedDependents []domain.LinkID        `json:"confirmed_dependents,omitempty"`
	Confirmation        string                 `json:"confirmation"`
	Phase               ReplacementPhase       `json:"phase"`
}

func (s Snapshot) FindReplacement(id domain.LinkID) (ReplacementOperation, bool) {
	for _, op := range s.Replacements {
		if op.Original.Desired.ID == id || op.Successor.ID == id {
			return op, true
		}
	}
	return ReplacementOperation{}, false
}

func (s *Snapshot) UpdateReplacement(op ReplacementOperation) {
	for i, old := range s.Replacements {
		if old.Original.Desired.ID == op.Original.Desired.ID {
			s.Replacements[i] = op
			return
		}
	}
	s.Replacements = append(s.Replacements, op)
}

func (s *Snapshot) DeleteReplacement(original domain.LinkID) bool {
	for i, op := range s.Replacements {
		if op.Original.Desired.ID == original {
			s.Replacements = append(s.Replacements[:i], s.Replacements[i+1:]...)
			return true
		}
	}
	return false
}

// RetainedIdentity excludes the currently committed Link and replacement
// journal. It describes other durable identity reservations, not a new
// policy for ordinary Ensure's existing credential reuse rules.
func (s Snapshot) RetainedIdentity(id domain.LinkID) bool {
	if _, ok := s.FindLocalHostOperation(id); ok {
		return true
	}
	return s.retainedIdentityExceptLocal(id)
}

func (s Snapshot) retainedIdentityExceptLocal(id domain.LinkID) bool {
	if _, ok := s.FindPendingSpoof(id); ok {
		return true
	}
	if _, ok := s.FindPendingSender(id); ok {
		return true
	}
	if _, ok := s.FindPendingIPsec(id); ok {
		return true
	}
	if _, ok := s.FindWSSCrashOperation(id); ok {
		return true
	}
	if _, ok := s.FindQUICCrashOperation(id); ok {
		return true
	}
	if _, ok := s.FindQUICAbandonmentReceipt(id); ok {
		return true
	}
	if _, ok := s.FindMASQUEOperation(id); ok {
		return true
	}
	if _, ok := s.FindRemovalReceipt(id); ok {
		return true
	}
	if _, ok := s.FindIPsecRemovalReceipt(id); ok {
		return true
	}
	if _, ok := s.FindSpoofRemovalReceipt(id); ok {
		return true
	}
	if _, ok := s.FindMASQUERemovalReceipt(id); ok {
		return true
	}
	return false
}

func (op ReplacementOperation) MatchesOriginal(rec LinkRecord) bool {
	return rec.Desired == op.Original.Desired && slices.Equal(rec.OwnedResources, op.Original.OwnedResources) &&
		(op.Original.ProviderIdentity.Incarnation == "" || rec.ProviderIdentity.Incarnation == op.Original.ProviderIdentity.Incarnation)
}

func (op ReplacementOperation) MatchesSuccessor(rec LinkRecord) bool {
	return rec.Desired == op.Successor && !rec.Paused && slices.Equal(rec.OwnedResources, op.SuccessorClaims)
}

func cloneReplacement(op ReplacementOperation) ReplacementOperation {
	op.Original = cloneRecord(op.Original)
	op.SuccessorClaims = slices.Clone(op.SuccessorClaims)
	op.ReleasedAddresses = slices.Clone(op.ReleasedAddresses)
	op.ConfirmedDependents = slices.Clone(op.ConfirmedDependents)
	return op
}

func validReplacementClaims(claims []domain.ResourceClaim) bool {
	if len(claims) == 0 {
		return false
	}
	for i, claim := range claims {
		if claim.Validate() != nil || (i > 0 && claims[i-1].Canonical() >= claim.Canonical()) {
			return false
		}
	}
	return true
}

func validateReplacements(s Snapshot) error {
	participants := make(map[domain.LinkID]bool, 2*len(s.Replacements))
	for _, op := range s.Replacements {
		oldID, nextID := op.Original.Desired.ID, op.Successor.ID
		digest, err := hex.DecodeString(op.Confirmation)
		if op.Original.Desired.Validate() != nil || op.Original.ProviderIdentity.Validate() != nil || op.Successor.Validate() != nil || oldID == nextID ||
			err != nil || len(digest) != 32 || hex.EncodeToString(digest) != op.Confirmation ||
			!validReplacementClaims(op.Original.OwnedResources) || !validReplacementClaims(op.SuccessorClaims) ||
			!validReplacementClaims(op.ReleasedAddresses) || participants[oldID] || participants[nextID] {
			return fmt.Errorf("invalid or overlapping replacement intent")
		}
		participants[oldID], participants[nextID] = true, true
		for _, claim := range op.ReleasedAddresses {
			if claim.Kind != domain.ResourceLinkAddress && claim.Kind != domain.ResourceLinkSubnet {
				return fmt.Errorf("replacement release projection is not an address claim")
			}
		}
		for i, id := range op.ConfirmedDependents {
			if id.Validate() != nil || id == oldID || id == nextID || (i > 0 && op.ConfirmedDependents[i-1] >= id) {
				return fmt.Errorf("invalid replacement dependent identity")
			}
		}
		old, originalPresent := s.Find(oldID)
		next, successorPresent := s.Find(nextID)
		if originalPresent && (!op.MatchesOriginal(old) || op.Original.Paused && !old.Paused) {
			return fmt.Errorf("replacement original committed intent changed")
		}
		if successorPresent && (!op.MatchesSuccessor(next) || originalPresent && !old.Paused) {
			return fmt.Errorf("replacement successor differs or original not paused")
		}
		if s.retainedIdentityExceptLocal(nextID) {
			return fmt.Errorf("replacement successor has unrelated retained identity")
		}
		switch op.Phase {
		case ReplacementStaged:
			if !originalPresent || old.Paused != op.Original.Paused || successorPresent {
				return fmt.Errorf("staged replacement must retain original intent without active successor")
			}
		case ReplacementSwitching, ReplacementRollingBack:
			if !originalPresent {
				return fmt.Errorf("replacement requires retained original")
			}
		case ReplacementTrial:
			if !originalPresent || !old.Paused || !successorPresent {
				return fmt.Errorf("replacement trial requires paused original and committed successor")
			}
		case ReplacementCommitting:
			if !successorPresent || originalPresent && !old.Paused {
				return fmt.Errorf("replacement commit requires active successor and quiesced original")
			}
		default:
			return fmt.Errorf("unknown replacement phase")
		}
	}
	return nil
}

// Only the exact journal can advance. The canonical backend operations remain
// responsible for runtime proof; State enforces durable intent/phase consistency.
func validateReplacementTransition(previous map[domain.LinkID]LinkRecord, oldOps []ReplacementOperation, s Snapshot) error {
	for _, op := range oldOps {
		id := op.Original.Desired.ID
		current, found := s.FindReplacement(id)
		if !found {
			old, oldPresent := s.Find(id)
			next, nextPresent := s.Find(op.Successor.ID)
			switch {
			case op.Phase == ReplacementCommitting && !oldPresent && nextPresent && op.MatchesSuccessor(next):
			case (op.Phase == ReplacementStaged || op.Phase == ReplacementRollingBack) && oldPresent && op.MatchesOriginal(old) && old.Paused == op.Original.Paused && !nextPresent:
			default:
				return fmt.Errorf("replacement journal cannot disappear before terminal State")
			}
			continue
		}
		phase := current.Phase
		current.Phase = op.Phase
		if !reflect.DeepEqual(current, op) {
			return fmt.Errorf("replacement journal identity changed")
		}
		if phase == op.Phase {
			continue
		}
		switch {
		case op.Phase == ReplacementStaged && phase == ReplacementSwitching:
		case op.Phase == ReplacementSwitching && (phase == ReplacementTrial || phase == ReplacementRollingBack):
		case op.Phase == ReplacementTrial && (phase == ReplacementCommitting || phase == ReplacementRollingBack):
		default:
			return fmt.Errorf("invalid replacement phase transition")
		}
	}
	for _, op := range s.Replacements {
		known := false
		for _, old := range oldOps {
			if old.Original.Desired.ID == op.Original.Desired.ID {
				known = true
				break
			}
		}
		if known {
			continue
		}
		record, found := previous[op.Original.Desired.ID]
		_, targetAlreadyCommitted := previous[op.Successor.ID]
		_, targetNowCommitted := s.Find(op.Successor.ID)
		if !found || !reflect.DeepEqual(record, op.Original) || op.Phase != ReplacementStaged || targetAlreadyCommitted || targetNowCommitted {
			return fmt.Errorf("replacement must begin with exact committed original and fresh successor")
		}
	}
	return nil
}
