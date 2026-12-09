package app

import (
	"context"

	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// RecoverWireGuardSenderHandoff moves only the exact durable sender's original
// SENSITIVE handoff. It never creates a key, reserves a Link, or touches the
// network. The caller supplies a no-clobber file publication callback.
func (e *Engine) RecoverWireGuardSenderHandoff(ctx context.Context, link domain.Link, digest string,
	keys SenderKeyStore, publish func() error) error {
	if publish == nil || keys == nil || link.Backend != domain.BackendWireGuard || link.Encapsulation != domain.EncapUDP {
		return stlerr.New(stlerr.CodeInvalid, "recover_handoff", string(link.ID), "", "invalid WireGuard sender identity")
	}
	_, err := e.recoverSenderHandoff(ctx, link, digest, func() error {
		public, err := keys.LocalPublicIdentity(link.ID)
		if err != nil || public != link.WireGuard.LocalPublicKey {
			return stlerr.New(stlerr.CodeConflict, "recover_handoff", string(link.ID), "",
				"protected WireGuard sender credential is missing, unsafe or not identity-bound")
		}
		return nil
	}, publish)
	return err
}

// RecoverIPsecSenderHandoff requires the exact protected PSK and preexisting
// public sender intent. A recipient-origin pending transaction has NO authority
// to recover or publish a sender's SENSITIVE URL.
func (e *Engine) RecoverIPsecSenderHandoff(ctx context.Context, link domain.Link, digest string,
	secret []byte, keys IPsecCredentialStore, publish func() error) error {
	_, err := e.VerifyIPsecSenderHandoff(ctx, link, digest, secret, keys, publish)
	return err
}

// SenderHandoffVerification describes saved-state evidence only; it never
// asserts that a remote peer received the offer or that a tunnel is active.
type SenderHandoffVerification struct {
	Phase                  string `json:"phase"`
	Proof                  string `json:"proof"`
	ReconciliationRequired bool   `json:"reconciliation_required"`
}

// VerifyIPsecSenderHandoff optionally publishes the original protected file
// under the same lock. Legacy committed records can establish exact current
// public intent and PSK equivalence, but not historical issuance bytes.
func (e *Engine) VerifyIPsecSenderHandoff(ctx context.Context, link domain.Link, digest string,
	secret []byte, keys IPsecCredentialStore, publish func() error) (SenderHandoffVerification, error) {
	if keys == nil || link.Backend != domain.BackendIPsec ||
		(link.Encapsulation != domain.EncapESP && link.Encapsulation != domain.EncapNATT) {
		return SenderHandoffVerification{}, stlerr.New(stlerr.CodeInvalid, "recover_handoff", string(link.ID), "", "invalid IPsec sender identity")
	}
	key, err := ipsec.ParsePSK(secret)
	if err != nil {
		return SenderHandoffVerification{}, stlerr.New(stlerr.CodeInvalid, "recover_handoff", string(link.ID), "", "invalid protected IPsec sender credential")
	}
	key.Zeroize()
	return e.recoverSenderHandoff(ctx, link, digest, func() error {
		if err := keys.RequireExistingExact(link.ID, secret); err != nil {
			return stlerr.New(stlerr.CodeConflict, "recover_handoff", string(link.ID), "",
				"protected IPsec sender PSK is missing, unsafe or different")
		}
		return nil
	}, publish)
}

// Sender intent comparison ignores only endpoint-local tuning.
func sameSenderIntent(saved, sender domain.Link) bool {
	if saved.Backend == domain.BackendMASQUE {
		return saved.SameMASQUEOriginal(sender)
	}
	saved.MTU, sender.MTU = domain.MTUPolicy{}, domain.MTUPolicy{}
	sender.TXQueue = saved.TXQueue
	return saved == sender
}

func committedSenderProof(record state.LinkRecord, link domain.Link, digest string) (string, bool) {
	if !sameSenderIntent(record.Desired, link) || record.WSSSupersededBy != "" {
		return "", false
	}
	switch record.PairingReceipt.Origin {
	case "sender":
		return "original_digest", record.PairingReceipt.HandoffSHA256 == digest
	case "":
		return "legacy_credential_intent", true
	default:
		return "", false
	}
}

func (e *Engine) recoverSenderHandoff(ctx context.Context, link domain.Link, digest string,
	verifyCredential, publish func() error) (result SenderHandoffVerification, err error) {
	const op = "recover_handoff"
	if e == nil || ctx == nil || verifyCredential == nil ||
		link.Validate() != nil || !validSenderDigest(digest) {
		return result, stlerr.New(stlerr.CodeInvalid, op, string(link.ID), "", "invalid exact sender handoff recovery")
	}
	release, err := e.acquireMaintenance(ctx)
	if err != nil {
		return result, stlerr.New(stlerr.CodeState, op, string(link.ID), "", "sender recovery maintenance lock unavailable")
	}
	defer release()
	linkRelease, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(link.ID)})
	if err != nil {
		return result, stlerr.New(stlerr.CodeState, op, string(link.ID), "", "sender recovery Link lock unavailable")
	}
	defer linkRelease()
	snap, err := e.store.Load(ctx)
	if err != nil {
		return result, stlerr.New(stlerr.CodeState, op, string(link.ID), "", "cannot verify original sender recovery state")
	}

	if _, removed := snap.FindRemovalReceipt(link.ID); removed {
		return result, stlerr.New(stlerr.CodeConflict, op, string(link.ID), "", "sender identity was already removed")
	}
	if _, retired := snap.FindIPsecRemovalReceipt(link.ID); retired {
		return result, stlerr.New(stlerr.CodeConflict, op, string(link.ID), "", "prior IPsec retirement reserves the sender Link ID")
	}
	record, committed := snap.Find(link.ID)
	result = SenderHandoffVerification{Phase: "pending", Proof: "original_digest"}
	if committed {
		// Keep the existing native WireGuard pending-file recovery contract.
		proof, match := committedSenderProof(record, link, digest)
		if link.Backend != domain.BackendIPsec || !match {
			return result, stlerr.New(stlerr.CodeConflict, op, string(link.ID), "", "committed Link does not prove the original sender identity")
		}
		result.Phase, result.Proof = "committed", proof
	}
	_, pendingVICI := snap.FindIPsecVICIOperation(link.ID)
	result.ReconciliationRequired = pendingVICI || ipsecRecoveryRequired(snap, link.ID) != nil
	if !committed {
		switch link.Backend {
		case domain.BackendWireGuard:
			pending, ok := snap.FindPendingSender(link.ID)
			if !ok || pending.Link != link || pending.HandoffSHA256 != digest {
				return result, stlerr.New(stlerr.CodeConflict, op, string(link.ID), "", "no exact WireGuard sender pending recovery intent")
			}
		case domain.BackendIPsec:
			pending, ok := snap.FindPendingIPsec(link.ID)
			if !ok || pending.Origin != "sender" || pending.Link != link || pending.HandoffSHA256 != digest {
				return result, stlerr.New(stlerr.CodeConflict, op, string(link.ID), "", "no exact IPsec sender pending recovery intent")
			}
		default:
			return result, stlerr.New(stlerr.CodeUnsupported, op, string(link.ID), "", "unsupported sender backend")
		}
	}
	if err := verifyCredential(); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, stlerr.New(stlerr.CodeState, op, string(link.ID), "", "sender recovery interrupted before publication")
	}
	// No user-controlled error strings reach CLI/JSON: filenames, private URL
	// bytes, or low-level filesystem causes must remain outside these surfaces.
	if publish != nil {
		if err := publish(); err != nil {
			return result, stlerr.New(stlerr.CodeState, op, string(link.ID), "",
				"private handoff recovery failed or has uncertain durability; inspect both paths without rekeying")
		}
	}
	return result, nil
}
