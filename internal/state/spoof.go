package state

import (
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// SpoofQueueStartupClaim serializes committed queue publication with the
// helper's own TUN startup. It is lock-only, never an ownership claim.
func SpoofQueueStartupClaim(id domain.LinkID) domain.ResourceClaim {
	return domain.ResourceClaim{Kind: "stl-spoof-queue-startup", Key: string(id)}
}

// SpoofRemovalReceipt reserves an exact old Link ID after canonical Remove.
// Protected material is retired only after the same transaction proves the
// host's original helper and TUN are gone. It contains no secret bytes.
type SpoofRemovalReceipt struct {
	Link    domain.Link `json:"link"`
	Retired bool        `json:"retired,omitempty"`
}

func (s Snapshot) FindSpoofRemovalReceipt(id domain.LinkID) (SpoofRemovalReceipt, bool) {
	for _, r := range s.SpoofRemovalReceipts {
		if r.Link.ID == id {
			return r, true
		}
	}
	return SpoofRemovalReceipt{}, false
}
func validateSpoofReceipts(s Snapshot) error {
	seen := map[domain.LinkID]bool{}
	for _, r := range s.SpoofRemovalReceipts {
		if r.Link.Backend != domain.BackendSpoof || r.Link.Validate() != nil {
			return errors.New("invalid Spoof retirement original")
		}
		if seen[r.Link.ID] {
			return errors.New("duplicate Spoof retirement receipt")
		}
		seen[r.Link.ID] = true
		if _, exists := s.Find(r.Link.ID); exists {
			return fmt.Errorf("retired Spoof ID still committed")
		}
	}
	return nil
}
func validateSpoofReceiptTransition(before, after []SpoofRemovalReceipt) error {
	current := map[domain.LinkID]SpoofRemovalReceipt{}
	for _, r := range after {
		current[r.Link.ID] = r
	}
	for _, old := range before {
		next, ok := current[old.Link.ID]
		if !ok || next.Link != old.Link || (old.Retired && !next.Retired) {
			return errors.New("Spoof retirement receipt cannot be removed/reissued/rewritten")
		}
	}
	return nil
}

// A pending setup reserves the exact staged identity, never a live interface.
// Only the corresponding initial Ensure can consume it.
func (s Snapshot) FindPendingSpoof(id domain.LinkID) (domain.Link, bool) {
	for _, l := range s.PendingSpoof {
		if l.ID == id {
			return l, true
		}
	}
	return domain.Link{}, false
}

func (s *Snapshot) ConsumePendingSpoof(link domain.Link) error {
	for i, l := range s.PendingSpoof {
		if l == link {
			s.PendingSpoof = append(s.PendingSpoof[:i], s.PendingSpoof[i+1:]...)
			return nil
		}
	}
	return errors.New("exact pending Spoof identity missing at commit")
}

func validatePendingSpoof(s Snapshot) error {
	links := s.PendingSpoof
	s.PendingSpoof = nil // Check reservations belonging to other lifecycles.
	seen := make(map[domain.LinkID]bool, len(links))
	for _, l := range links {
		_, saved := s.Find(l.ID)
		_, replacing := s.FindReplacement(l.ID)
		if l.Backend != domain.BackendSpoof || l.Validate() != nil || saved || replacing || seen[l.ID] || s.retainedIdentityExceptLocal(l.ID) {
			return errors.New("invalid or conflicting pending Spoof identity")
		}
		if op, found := s.FindLocalHostOperation(l.ID); found && (op.Intent != l || op.Operation != "ensure") {
			return errors.New("pending Spoof identity differs from host operation")
		}
		seen[l.ID] = true
	}
	return nil
}

func validatePendingSpoofTransition(before []domain.Link, after Snapshot) error {
	for _, l := range before {
		if next, ok := after.FindPendingSpoof(l.ID); ok && next == l {
			continue
		}
		if rec, ok := after.Find(l.ID); !ok || rec.Desired != l || rec.ProviderIdentity.Incarnation == "" {
			return errors.New("pending Spoof setup requires exact initial commit")
		}
	}
	return nil
}
