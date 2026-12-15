package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/credentials"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"golang.org/x/sys/unix"
)

// This is the common final protected-file stage for ordinary Remove,
// interrupted Remove reconciliation and explicit retire-ipsec. The durable
// successful-Remove receipt (not a missing Link) authorizes inspecting only
// the guided menu's exact original offer and provenance.
func retireIPsecProtectedHandoff(options *runtimeOptions, id domain.LinkID, prepared *protectedHandoffRemoval) (bool, error) {
	root := createStateRoot(options)
	ctx, cancel := context.WithTimeout(context.Background(), readOperationTimeout)
	defer cancel()
	store := state.NewFileStore(root)
	initial, err := store.LoadCommitted(ctx)
	if err != nil {
		return false, fmt.Errorf("cannot inspect committed removal receipt")
	}
	if _, exists := initial.FindIPsecRemovalReceipt(id); !exists {
		return false, nil
	}
	release, err := state.NewLockManager(root).Acquire(ctx, []domain.ResourceClaim{app.LinkLockClaim(id)})
	if err != nil {
		return true, fmt.Errorf("cannot lock IPsec original handoff cleanup")
	}
	defer release()
	snapshot, err := store.LoadCommitted(ctx)
	if err != nil {
		return true, fmt.Errorf("cannot verify committed IPsec receipt")
	}
	receipt, found := snapshot.FindIPsecRemovalReceipt(id)
	if !found || !receipt.Retired {
		return true, fmt.Errorf("exact original IPsec retirement is not committed")
	}
	if _, present := snapshot.Find(id); present {
		return true, fmt.Errorf("IPsec Link reappeared")
	}
	path, err := protectedMenuHandoffPath(options, id)
	if err != nil {
		return true, err
	}
	originPath, err := menuHandoffOriginPath(options, id)
	if err != nil {
		return true, err
	}
	proof := receipt.HandoffCleanup
	publish := func(next state.IPsecHandoffCleanup) error {
		err := store.Update(ctx, func(s *state.Snapshot) error {
			current, ok := s.FindIPsecRemovalReceipt(id)
			if !ok || current != receipt {
				return fmt.Errorf("original IPsec retirement receipt changed")
			}
			for j := range s.IPsecRemovalReceipts {
				if s.IPsecRemovalReceipts[j].LinkID == id {
					s.IPsecRemovalReceipts[j].HandoffCleanup = next
					return nil
				}
			}
			return fmt.Errorf("original IPsec receipt disappeared")
		})
		if err == nil {
			receipt.HandoffCleanup = next
		}
		return err
	}
	if proof.Complete {
		return true, syncIPsecHandoffAbsence(root, path, originPath)
	}
	if proof == (state.IPsecHandoffCleanup{}) {
		original, stat, readErr := readPrivateHandoffFileWithStat(path)
		marker, markerStat, markerErr := readPrivateHandoffFileWithStat(originPath)
		if errors.Is(readErr, errProtectedMenuOfferMissing) && errors.Is(markerErr, errProtectedMenuOfferMissing) {
			if err := syncIPsecHandoffAbsence(root, path, originPath); err != nil {
				return true, err
			}
			return true, publish(state.IPsecHandoffCleanup{Complete: true})
		}
		if readErr != nil || markerErr != nil || marker != menuHandoffOriginText(id, original, stat) {
			return true, fmt.Errorf("original IPsec menu offer or provenance is unverified")
		}
		offer, err := pairing.DecodeSetupLink(original)
		if err != nil {
			return true, fmt.Errorf("invalid original IPsec receiver offer")
		}
		defer offer.ClearRecipientCredential()
		sender := offer.Link()
		if sender.ID != id || sender.Backend != domain.BackendIPsec || !offer.IsSensitive() ||
			offer.Mode() != pairing.ModeQuick || offer.Preview().SchemaVersion != pairing.SchemaVersion ||
			offer.CredentialKind() != pairing.CredentialIPsecPSK {
			return true, fmt.Errorf("saved receiver offer is not the original IPsec sender")
		}
		if receipt.Original != (domain.Link{}) {
			expected := receipt.Original
			expected.MTU = domain.MTUPolicy{}
			expected.TXQueue = domain.TXQueuePolicy{}
			if sender != expected {
				return true, fmt.Errorf("IPsec receiver offer differs from removed sender")
			}
		}
		secret := offer.RecipientCredential()
		defer clear(secret)
		digest := sha256.Sum256(secret)
		if len(secret) != 32 || (!receipt.VerifiedAbsent && hex.EncodeToString(digest[:]) != receipt.PSKSHA256) ||
			(receipt.VerifiedAbsent && receipt.Original == (domain.Link{})) {
			return true, fmt.Errorf("original IPsec receiver credential cannot be bound to removal receipt")
		}
		proof = state.IPsecHandoffCleanup{
			Offer:  protectedIPsecHandoffIdentity(original, stat),
			Origin: protectedIPsecHandoffIdentity(marker, markerStat),
		}
		if prepared != nil && (prepared.id != id || prepared.originalDesired != receipt.Original ||
			proof.Offer != protectedIPsecHandoffIdentityFromDigest(prepared.digest, prepared.originalStat) ||
			proof.Origin != protectedIPsecHandoffIdentityFromDigest(prepared.originDigest, prepared.originStat)) {
			return true, fmt.Errorf("original IPsec handoff changed after Remove preparation")
		}
		// Durable both-file fingerprint BEFORE the first unlink. A crash
		// after the first unlink cannot turn a substituted marker into the
		// original, and the receipt remains available after PSK retirement.
		if err := publish(proof); err != nil {
			return true, fmt.Errorf("original IPsec handoff cleanup proof not durably recorded")
		}
	}
	for _, entry := range []struct {
		path     string
		identity state.ProtectedHandoffFile
	}{
		{path, proof.Offer}, {originPath, proof.Origin},
	} {
		raw, stat, err := readPrivateHandoffFileWithStat(entry.path)
		if errors.Is(err, errProtectedMenuOfferMissing) {
			continue
		}
		if err != nil || protectedIPsecHandoffIdentity(raw, stat) != entry.identity {
			return true, fmt.Errorf("IPsec original handoff or provenance changed; preserve replacement")
		}
	}
	for _, entry := range []struct {
		path     string
		identity state.ProtectedHandoffFile
	}{
		{path, proof.Offer}, {originPath, proof.Origin},
	} {
		digest, err := hex.DecodeString(entry.identity.SHA256)
		if err != nil || len(digest) != sha256.Size {
			return true, fmt.Errorf("invalid exact handoff fingerprint")
		}
		st := unix.Stat_t{Dev: entry.identity.Device, Ino: entry.identity.Inode, Size: entry.identity.Size,
			Ctim: unix.Timespec{Sec: entry.identity.CTimeSec, Nsec: entry.identity.CTimeNsec},
			Mtim: unix.Timespec{Sec: entry.identity.MTimeSec, Nsec: entry.identity.MTimeNsec}}
		if err := unlinkMatchingProtectedHandoffBound(entry.path, [sha256.Size]byte(digest), &st); err != nil {
			return true, err
		}
	}
	if err := syncIPsecHandoffAbsence(root, path, originPath); err != nil {
		return true, err
	}
	proof.Complete = true
	return true, publish(proof)
}

func protectedIPsecHandoffIdentity(raw string, stat unix.Stat_t) state.ProtectedHandoffFile {
	return protectedIPsecHandoffIdentityFromDigest(sha256.Sum256([]byte(raw+"\n")), stat)
}

func protectedIPsecHandoffIdentityFromDigest(digest [sha256.Size]byte, stat unix.Stat_t) state.ProtectedHandoffFile {
	return state.ProtectedHandoffFile{SHA256: hex.EncodeToString(digest[:]), Device: uint64(stat.Dev), Inode: stat.Ino,
		Size: stat.Size, CTimeSec: stat.Ctim.Sec, CTimeNsec: stat.Ctim.Nsec, MTimeSec: stat.Mtim.Sec, MTimeNsec: stat.Mtim.Nsec}
}

// Independently prove and sync both absent entries, including an entirely
// absent private menu directory. Never treat an unsafe path as absence.
func syncIPsecHandoffAbsence(root, path, origin string) error {
	dir, err := openPrivateHandoffParent(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return credentials.SyncAbsentPrivateChild(root, protectedMenuHandoffDir)
	}
	if err != nil {
		return fmt.Errorf("protected IPsec handoff parent unavailable")
	}
	defer unix.Close(dir)
	for _, p := range []string{path, origin} {
		var st unix.Stat_t
		if err := unix.Fstatat(dir, filepath.Base(p), &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("original IPsec handoff absence not established")
		}
	}
	return unix.Fsync(dir)
}

func ipsecHandoffCleanupFailure(id domain.LinkID) *stlerr.Error {
	e := stlerr.New(stlerr.CodeState, "ipsec_handoff_cleanup", string(id), "ipsec", "original IPsec receiver offer cleanup incomplete")
	e.ReasonCode = "ipsec_handoff_cleanup_incomplete"
	e.NextStep = "The Link is already removed. Inspect the exact original private receiver offer and provenance, then run stl link retire-ipsec " + string(id) + " --confirm " + string(id) + " --json to retry receipt-bound cleanup. Preserve any substituted or unverified files."
	return e
}
