package state

import (
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// PairingReceipt retains original issuance authority after its pending
// operation is consumed. Zero is historical/unknown, not sender evidence.
// The private offer never enters public intent or command results.
type PairingReceipt struct {
	Origin        string `json:"origin,omitempty"`
	HandoffSHA256 string `json:"handoff_sha256,omitempty"`
}

func (r PairingReceipt) Validate(b domain.Backend) error {
	if r == (PairingReceipt{}) {
		return nil
	}
	switch b {
	case domain.BackendWireGuard, domain.BackendIPsec, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC, domain.BackendMASQUE:
	default:
		return fmt.Errorf("pairing receipt unsupported for backend")
	}
	if (r.Origin == "sender" && validIPsecPendingDigest(r.HandoffSHA256)) ||
		(r.Origin == "recipient" && r.HandoffSHA256 == "") {
		return nil
	}
	return fmt.Errorf("invalid pairing receipt")
}
