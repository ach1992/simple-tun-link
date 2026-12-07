package backend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// LocalRecoverySnapshot describes only the selected Link's current local
// effects. A digest is a readback comparison, never a deletion authority.
// Exclude incidental counters and replaceable runtime indices from the
// payload; the index is recorded separately for diagnostics. Only an
// independently successful in-process compensation may compare a recreated
// generation against its prior snapshot. Crash recovery cannot use equality
// of these digests alone to adopt a live object.
type LocalRecoverySnapshot struct {
	Digest  string
	Vacant  bool
	IfIndex int
}

type LocalRecoveryObserver interface {
	ObserveLocalRecovery(context.Context, domain.Link) (LocalRecoverySnapshot, error)
}

func MakeLocalRecoverySnapshot(vacant bool, index int, payload any) (LocalRecoverySnapshot, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return LocalRecoverySnapshot{}, err
	}
	sum := sha256.Sum256(data)
	return LocalRecoverySnapshot{Digest: hex.EncodeToString(sum[:]), Vacant: vacant, IfIndex: index}, nil
}
