package state

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// ProviderIdentity describes a committed record's lifetime and exact saved
// intent revision, not an authentication credential or native interface birth.
// Empty values on historical records deliberately convey unknown incarnation.
type ProviderIdentity struct {
	Incarnation string `json:"incarnation,omitempty"`
	Revision    string `json:"revision,omitempty"`
}

func validProviderToken(value, prefix string) bool {
	if len(value) != len(prefix)+32 || !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := hex.DecodeString(value[len(prefix):])
	return err == nil && hex.EncodeToString(decoded) == value[len(prefix):]
}

func ValidProviderIncarnation(value string) bool { return validProviderToken(value, "i1:") }
func ValidProviderRevision(value string) bool    { return validProviderToken(value, "r1:") }

func (p ProviderIdentity) Validate() error {
	if p == (ProviderIdentity{}) {
		return nil
	}
	if !ValidProviderIncarnation(p.Incarnation) || !ValidProviderRevision(p.Revision) {
		return fmt.Errorf("invalid committed provider identity")
	}
	return nil
}

func newProviderToken(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

// SavedIntentEqual compares committed intent and claims, not the evolving
// native generation witnesses or recovery metadata. No protected bytes or
// their hashes are published. Random revision tokens also distinguish A-B-A
// transitions of an established record, unlike a configuration hash.
func SavedIntentEqual(a, b LinkRecord) bool {
	return a.Desired == b.Desired && a.Paused == b.Paused &&
		a.WSSSupersededBy == b.WSSSupersededBy &&
		slices.Equal(a.OwnedResources, b.OwnedResources)
}

// WithProviderIdentity is used only at a canonical committed publication.
// establish is true after a successful, ownership-verified Ensure (including
// creation or a verified legacy Link). Pause/recovery metadata alone must not
// manufacture historical ownership evidence.
func (next LinkRecord) WithProviderIdentity(prior LinkRecord, establish bool) (LinkRecord, error) {
	next.ProviderIdentity = prior.ProviderIdentity
	if prior.Desired.ID == next.Desired.ID {
		next.PairingReceipt = prior.PairingReceipt
	}
	if prior.Desired.ID != next.Desired.ID {
		next.ProviderIdentity = ProviderIdentity{}
	}
	if next.ProviderIdentity == (ProviderIdentity{}) {
		if !establish {
			return next, nil
		}
		var err error
		next.ProviderIdentity.Incarnation, err = newProviderToken("i1:")
		if err != nil {
			return LinkRecord{}, err
		}
	}
	if next.ProviderIdentity.Revision == "" || !SavedIntentEqual(prior, next) {
		var err error
		next.ProviderIdentity.Revision, err = newProviderToken("r1:")
		if err != nil {
			return LinkRecord{}, err
		}
	}
	return next, nil
}

// A retained committed record cannot silently lose or reissue its incarnation.
func validateProviderTransition(previous map[domain.LinkID]LinkRecord, snapshot Snapshot) error {
	for _, next := range snapshot.Links {
		prior, found := previous[next.Desired.ID]
		if found && next.PairingReceipt != prior.PairingReceipt {
			return fmt.Errorf("committed pairing receipt cannot be changed")
		}
		if !found || prior.ProviderIdentity == (ProviderIdentity{}) {
			continue
		}
		if next.ProviderIdentity.Incarnation != prior.ProviderIdentity.Incarnation ||
			(SavedIntentEqual(prior, next) != (next.ProviderIdentity.Revision == prior.ProviderIdentity.Revision)) {
			return fmt.Errorf("committed provider identity or revision transition is inconsistent")
		}
	}
	return nil
}
