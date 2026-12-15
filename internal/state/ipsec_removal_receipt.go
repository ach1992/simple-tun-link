package state

import (
	"encoding/hex"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// IPsecRemovalReceipt is a non-secret, durable after-Remove authorization
// for exact protected PSK retirement. It is atomically published with the
// canonical Link removal, before any key deletion. The full 256-bit key
// digest does not reveal the raw PSK; it cannot authorize daemon changes.
type IPsecRemovalReceipt struct {
	LinkID    domain.LinkID `json:"link_id"`
	PSKSHA256 string        `json:"psk_sha256,omitempty"`
	// VerifiedAbsent is a separate, strictly read-only retirement mode:
	// no file deletion is authorized because the original PSK was already
	// independently proven absent with no remaining IPsec host resources.
	VerifiedAbsent bool `json:"verified_absent,omitempty"`
	Retired        bool `json:"retired,omitempty"`
	// Original binds new receipts to the complete public sender intent.
	// Legacy receipts without it remain valid and retain digest authority.
	Original       domain.Link         `json:"original,omitzero"`
	HandoffCleanup IPsecHandoffCleanup `json:"handoff_cleanup,omitzero"`
}

// ProtectedHandoffFile records the exact original inode and bytes before
// either menu-owned file is unlinked. All fields are non-secret.
type ProtectedHandoffFile struct {
	SHA256    string `json:"sha256"`
	Device    uint64 `json:"device"`
	Inode     uint64 `json:"inode"`
	Size      int64  `json:"size"`
	CTimeSec  int64  `json:"ctime_sec"`
	CTimeNsec int64  `json:"ctime_nsec"`
	MTimeSec  int64  `json:"mtime_sec"`
	MTimeNsec int64  `json:"mtime_nsec"`
}

func (f ProtectedHandoffFile) valid() bool {
	return validIPsecPendingDigest(f.SHA256) && f.Device != 0 && f.Inode != 0 && f.Size > 0 &&
		f.CTimeNsec >= 0 && f.CTimeNsec < 1000000000 && f.MTimeNsec >= 0 && f.MTimeNsec < 1000000000
}

// IPsecHandoffCleanup is receipt-bound, not an authorization to delete
// arbitrary CLI output. A completed empty proof means both menu entries
// were positively absent. A nonempty proof survives interruption between
// exact offer and provenance unlink.
type IPsecHandoffCleanup struct {
	Offer    ProtectedHandoffFile `json:"offer,omitzero"`
	Origin   ProtectedHandoffFile `json:"origin,omitzero"`
	Complete bool                 `json:"complete,omitempty"`
}

func (h IPsecHandoffCleanup) valid() bool {
	if h.Offer == (ProtectedHandoffFile{}) && h.Origin == (ProtectedHandoffFile{}) {
		return true
	}
	return h.Offer.valid() && h.Origin.valid()
}

func (s Snapshot) FindIPsecRemovalReceipt(id domain.LinkID) (IPsecRemovalReceipt, bool) {
	for _, r := range s.IPsecRemovalReceipts {
		if r.LinkID == id {
			return r, true
		}
	}
	return IPsecRemovalReceipt{}, false
}

func validateIPsecRemovalReceipts(s Snapshot) error {
	seen := map[domain.LinkID]bool{}
	for _, r := range s.IPsecRemovalReceipts {
		if r.LinkID.Validate() != nil || seen[r.LinkID] || !r.HandoffCleanup.valid() ||
			(r.HandoffCleanup != (IPsecHandoffCleanup{}) && !r.Retired) ||
			(r.Original != (domain.Link{}) && (r.Original.ID != r.LinkID || r.Original.Backend != domain.BackendIPsec || r.Original.Validate() != nil)) ||
			(r.VerifiedAbsent && r.PSKSHA256 != "") || (!r.VerifiedAbsent && len(r.PSKSHA256) != 64) {
			return fmt.Errorf("invalid or duplicate IPsec key retirement receipt")
		}
		if !r.VerifiedAbsent {
			b, err := hex.DecodeString(r.PSKSHA256)
			if err != nil || len(b) != 32 || hex.EncodeToString(b) != r.PSKSHA256 {
				return fmt.Errorf("invalid IPsec key retirement digest")
			}
		}
		if _, exists := s.Find(r.LinkID); exists {
			return fmt.Errorf("IPsec retired identity still committed")
		}
		if _, exists := s.FindPendingIPsec(r.LinkID); exists {
			return fmt.Errorf("IPsec retired identity overlaps protected pending intent")
		}
		if _, exists := s.FindPendingSender(r.LinkID); exists {
			return fmt.Errorf("IPsec retired identity overlaps WireGuard pending sender intent")
		}
		if _, exists := s.FindIPsecVICIOperation(r.LinkID); exists {
			return fmt.Errorf("IPsec retired identity overlaps daemon transaction")
		}
		if _, exists := s.FindIPsecReapplyOperation(r.LinkID); exists {
			return fmt.Errorf("IPsec retired identity overlaps reapply transaction")
		}
		seen[r.LinkID] = true
	}
	return nil
}
