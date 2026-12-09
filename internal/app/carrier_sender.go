package app

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type carrierSenderKey struct{}
type carrierRecipientKey struct{}

// WithCarrierRecipient identifies an explicit native import for new State.
func WithCarrierRecipient(ctx context.Context) context.Context {
	return context.WithValue(ctx, carrierRecipientKey{}, true)
}

type carrierSenderIntent struct {
	digest  string
	create  bool
	publish func() error
}

// WithCarrierSenderHandoff binds a creator's exact private handoff to the
// canonical Ensure transaction. The callback only publishes protected bytes.
func WithCarrierSenderHandoff(ctx context.Context, digest string, publish func() error) context.Context {
	return context.WithValue(ctx, carrierSenderKey{}, carrierSenderIntent{digest: digest, create: true, publish: publish})
}

func carrierSender(ctx context.Context) (carrierSenderIntent, bool) {
	v, ok := ctx.Value(carrierSenderKey{}).(carrierSenderIntent)
	return v, ok
}

func isCarrierSenderBackend(b domain.Backend) bool {
	return b == domain.BackendWireGuardWSS || b == domain.BackendWireGuardQUIC || b == domain.BackendMASQUE
}

// Stage the existing canonical sender reservation, not a second host
// journal. This survives a failed preflight and a proven WSS rollback.
func (e *Engine) stageCarrierSender(ctx context.Context, link domain.Link, intent carrierSenderIntent) error {
	pending := state.PendingSender{Link: link, HandoffSHA256: intent.digest}
	claims, err := pending.ResourceClaims()
	if err != nil {
		return err
	}
	if err = e.store.Update(ctx, func(s *state.Snapshot) error {
		if _, present := s.Find(link.ID); present {
			return fmt.Errorf("sender Link already committed")
		}
		if _, present := s.FindPendingSender(link.ID); present {
			return fmt.Errorf("sender already reserved")
		}
		if err := rejectResourceConflicts(*s, link.ID, claims); err != nil {
			return err
		}
		s.PendingSenders = append(s.PendingSenders, pending)
		return nil
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := intent.publish(); err != nil {
		return stlerr.New(stlerr.CodeState, "carrier_sender", string(link.ID), string(link.Backend), "private handoff publication unconfirmed; preserve exact pending sender and protected material")
	}
	return nil
}

// CarrierSenderHandoff is already decoded by the canonical private-offer
// parser. PeerMaterial is never serialized into State or public diagnostics.
type CarrierSenderHandoff struct {
	Sender, Receiver domain.Link
	Digest           string
	Keys             interface {
		LocalPublicIdentity(domain.LinkID) (string, error)
	}
	PeerMaterial map[string][]byte
	// VerifyLocalPair is supplied by the trusted provider composition, not by decoded input.
	VerifyLocalPair func(string, domain.Link, domain.Link, state.LinkRecord, map[string][]byte) error
}

// VerifyCarrierSenderHandoff is a saved/material-only observation. It cannot
// assert activation, peer delivery, or network health.
func (e *Engine) VerifyCarrierSenderHandoff(ctx context.Context, offer CarrierSenderHandoff) (SenderHandoffVerification, error) {
	proof, _, err := e.carrierSenderHandoff(ctx, offer, false)
	return proof, err
}

// ResumeCarrierSenderHandoff retains the ordinary manual ownership-verified
// repair path, but only for the exact sender and its existing private material.
// The same maintenance and Link locks cover verification and activation.
func (e *Engine) ResumeCarrierSenderHandoff(ctx context.Context, offer CarrierSenderHandoff) (Result, error) {
	_, result, err := e.carrierSenderHandoff(ctx, offer, true)
	return result, err
}

func (e *Engine) carrierSenderHandoff(ctx context.Context, offer CarrierSenderHandoff, resume bool) (SenderHandoffVerification, Result, error) {
	link := offer.Sender
	var proof SenderHandoffVerification
	failure := func(detail string) (SenderHandoffVerification, Result, error) {
		return SenderHandoffVerification{}, Result{}, stlerr.New(stlerr.CodeConflict, "verify_sender_handoff", string(link.ID), string(link.Backend), detail)
	}
	if e == nil || ctx == nil || link.Validate() != nil || !isCarrierSenderBackend(link.Backend) ||
		!validSenderDigest(offer.Digest) || offer.Receiver.Validate() != nil ||
		offer.Receiver.ID != link.ID || offer.Receiver.Backend != link.Backend {
		return failure("invalid sender handoff")
	}
	maintenance, err := e.acquireMaintenance(ctx)
	if err != nil {
		return failure("sender maintenance lock unavailable")
	}
	defer maintenance()
	unlock, err := e.locks.Acquire(ctx, []domain.ResourceClaim{linkLock(link.ID)})
	if err != nil {
		return failure("sender Link lock unavailable")
	}
	defer unlock()
	snap, err := e.store.Load(ctx)
	if err != nil {
		return failure("sender State unavailable")
	}
	_, removed := snap.FindRemovalReceipt(link.ID)
	_, ipsecRetired := snap.FindIPsecRemovalReceipt(link.ID)
	_, masqueRetired := snap.FindMASQUERemovalReceipt(link.ID)
	_, spoofRetired := snap.FindSpoofRemovalReceipt(link.ID)
	_, abandoned := snap.FindQUICAbandonmentReceipt(link.ID)
	_, ipsecPending := snap.FindPendingIPsec(link.ID)
	_, replacing := snap.FindReplacement(link.ID)
	if removed || ipsecRetired || masqueRetired || spoofRetired || abandoned || ipsecPending || replacing {
		return failure("sender identity is retired, reserved by another provider, or in replacement")
	}
	record, committed := snap.Find(link.ID)
	pending, hasPending := snap.FindPendingSender(link.ID)
	quicOp, hasQUIC := snap.FindQUICCrashOperation(link.ID)
	wssOp, hasWSS := snap.FindWSSCrashOperation(link.ID)
	masqueOp, hasMASQUE := snap.FindMASQUEOperation(link.ID)
	if committed {
		strength, match := committedSenderProof(record, link, offer.Digest)
		if !match {
			return failure("committed Link does not match original sender identity")
		}
		proof.Phase, proof.Proof = "committed", strength
		// Never reconfigure saved intent from an old handoff.
		link = record.Desired
	} else if hasPending {
		if pending.Link != link || pending.HandoffSHA256 != offer.Digest {
			return failure("handoff differs from exact reserved sender")
		}
		proof.Phase, proof.Proof = "pending", "original_digest"
	} else if hasQUIC {
		if quicOp.Managed == nil || quicOp.Managed.HadCommittedLink || quicOp.Managed.Intent != link ||
			quicOp.Managed.Operation != "ensure" {
			return failure("QUIC journal does not match original sender")
		}
		if quicOp.Managed.SenderHandoffSHA256 == "" {
			proof.Proof = "legacy_credential_intent"
		} else if quicOp.Managed.SenderHandoffSHA256 == offer.Digest {
			proof.Proof = "original_digest"
		} else {
			return failure("handoff differs from exact QUIC journal")
		}
		proof.Phase = "pending"
	} else {
		if link.Backend == domain.BackendWireGuardQUIC {
			return failure("no original managed QUIC sender reservation or committed Link")
		}
		// Historical WSS/MASQUE creators could publish after staging but
		// before the host journal. Preserve that manual recovery route only
		// with independently verified material, never invent issuance proof.
		proof.Phase, proof.Proof = "staged_legacy", "legacy_credential_intent"
	}
	if hasWSS && (wssOp.Intent != link || wssOp.HadCommittedLink != committed) ||
		hasMASQUE && (!sameSenderIntent(masqueOp.Intent, link) || masqueOp.HadCommittedLink != committed) ||
		hasQUIC && link.Backend != domain.BackendWireGuardQUIC {
		return failure("another unresolved host intent owns this Link")
	}
	proof.ReconciliationRequired = hasWSS || hasMASQUE || hasQUIC ||
		LocalHostRecoveryRequired(snap, link.ID, "verify_sender_handoff") != nil ||
		ipsecRecoveryRequired(snap, link.ID) != nil
	if err := e.verifyCarrierSenderMaterial(ctx, offer, link, record, quicOp); err != nil {
		return failure("original protected sender material or peer identity cannot be verified")
	}
	if err := ctx.Err(); err != nil {
		return failure("sender verification interrupted")
	}
	if !resume {
		return proof, Result{}, nil
	}
	if proof.ReconciliationRequired {
		return proof, Result{}, stlerr.New(stlerr.CodeConflict, "resume_sender_handoff", string(link.ID), string(link.Backend), "original host journal requires existing owner-scoped reconciliation before Resume")
	}
	if hasPending {
		ctx = context.WithValue(ctx, carrierSenderKey{}, carrierSenderIntent{digest: offer.Digest})
	}
	result, err := e.executeEnsureLocked(ctx, link, snap, true, nil, nil)
	return proof, result, err
}

func handoffHash(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

// The proof uses original local material and the peer's matching pairing
// evidence, not a mere Link ID or a public JSON configuration.
func (e *Engine) verifyCarrierSenderMaterial(ctx context.Context, offer CarrierSenderHandoff, link domain.Link, record state.LinkRecord, op state.QUICCrashOperation) error {
	root, err := e.managedQUICRoot()
	if err != nil {
		return err
	}
	if link.Backend != domain.BackendMASQUE {
		if offer.Keys == nil {
			return fmt.Errorf("sender key unavailable")
		}
		public, err := offer.Keys.LocalPublicIdentity(link.ID)
		if err != nil || public != link.WireGuard.LocalPublicKey {
			return fmt.Errorf("sender key differs")
		}
	}
	switch link.Backend {
	case domain.BackendWireGuardWSS, domain.BackendMASQUE:
		if offer.VerifyLocalPair == nil {
			return fmt.Errorf("provider sender verification unavailable")
		}
		return offer.VerifyLocalPair(root, link, offer.Receiver, record, offer.PeerMaterial)
	case domain.BackendWireGuardQUIC:
		plan, err := quic.PlanFromLink(link)
		if err != nil {
			return err
		}
		if record.Desired.ID == link.ID {
			g := record.QUICGeneration
			expected := quicExpectedMaterialIdentity(state.QUICCrashOperation{CertificateSHA256: g.Files.Certificate, TrustCASHA256: g.Files.TrustCA, AuthorizationSHA256: g.Files.Authorization, ObfuscationSHA256: g.Files.ObfuscationSHA256, HelperConfigSHA256: g.Files.HelperConfig, ExecutablePath: g.ExecutablePath, ExecutableSHA256: g.ExecutableSHA256, ExecutableDevice: g.ExecutableDevice, ExecutableInode: g.ExecutableInode})
			files, err := e.quicRecordedMaterial(ctx, root, plan, link.WireGuard.ListenPort, g.MaterialNonce, expected)
			if err != nil || files != g.Files {
				return fmt.Errorf("QUIC original generation differs")
			}
			op.CertificateSHA256, op.TrustCASHA256, op.AuthorizationSHA256, op.ObfuscationSHA256 = g.Files.Certificate, g.Files.TrustCA, g.Files.Authorization, g.Files.ObfuscationSHA256
		} else {
			files, err := e.quicRecordedMaterial(ctx, root, plan, link.WireGuard.ListenPort, op.Nonce, quicExpectedMaterialIdentity(op))
			if err != nil || files.Certificate != op.CertificateSHA256 || files.Authorization != op.AuthorizationSHA256 || files.TrustCA != op.TrustCASHA256 || files.ObfuscationSHA256 != op.ObfuscationSHA256 {
				return fmt.Errorf("QUIC pending material differs")
			}
		}
		peerPlan, err := quic.PlanFromLink(offer.Receiver)
		if err != nil {
			return err
		}
		// The managed-generation receipt above authenticates the local
		// files. The peer's leaf and CA must be reciprocal, not identical.
		if err := quic.VerifySenderPeer(root, plan, peerPlan, offer.PeerMaterial); err != nil {
			return err
		}
		token := offer.PeerMaterial["authorization-token"]
		obfs := offer.PeerMaterial["obfs-secret"]
		if len(token) != 65 || token[64] != '\n' || handoffHash(token[:64]) != op.AuthorizationSHA256 ||
			(op.ObfuscationSHA256 == "" && len(obfs) != 0) ||
			(op.ObfuscationSHA256 != "" && (len(obfs) != 65 || obfs[64] != '\n' || handoffHash(obfs[:64]) != op.ObfuscationSHA256)) {
			return fmt.Errorf("QUIC peer authorization or trust differs")
		}
	}
	return nil
}
