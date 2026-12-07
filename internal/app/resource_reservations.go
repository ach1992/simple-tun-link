package app

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// reservationClaimsForConflict includes compatibility-only reservations
// derivable from committed intent. Old GRE state lacks the shared gre/rx claim,
// but its desired tunnel still reserves that receive identity even when the
// kernel interface is absent (e.g., before recovery). Never persist or use
// these inferred claims as ownership proof for Remove or rollback.
func reservationClaimsForConflict(record state.LinkRecord) []domain.ResourceClaim {
	claims := record.OwnedResources
	if record.Desired.Backend == domain.BackendGRE {
		receive := domain.GREReceiveClaim(record.Desired.Underlay, record.Desired.GRE)
		if !slices.Contains(claims, receive) {
			claims = append(slices.Clone(claims), receive)
		}
	}
	return claims
}

// resourceConflict carries exact identities, not an inferred permission to
// share or transfer them. A consumer can report prospective conflicts without
// reimplementing the Engine's inventory or address-overlap rules.
type reservationOrigin uint8

const (
	committedReservation reservationOrigin = iota
	pendingReservation
	replacementReservation
)

type resourceConflict struct {
	Owner    domain.LinkID
	Wanted   domain.ResourceClaim
	Reserved domain.ResourceClaim
	Origin   reservationOrigin
	detail   string
}

func (c resourceConflict) rejection(id domain.LinkID) error {
	if c.Wanted.Kind == domain.ResourceBackendID && strings.HasPrefix(c.Wanted.Key, "ipip/underlay/") {
		return stlerr.IPIPUnderlayPairOccupied("validate_resources", string(id))
	}
	return stlerr.New(stlerr.CodeConflict, "validate_resources", string(id), "", c.detail)
}

// visitResourceConflicts is the common reservation comparison for committed
// Links and durable pre-effect reservations. visit decides how to report a
// conflict; it never changes State, grants ownership or applies host effects.
// Returning an error stops the scan (the ordinary Ensure gate rejects the
// first conflict). The subject's own reservations remain governed by the
// Engine's separate exact-intent/credential admission.
func visitResourceConflicts(snapshot state.Snapshot, id domain.LinkID, wanted []domain.ResourceClaim, visit func(resourceConflict) error) error {
	compare := func(owner domain.LinkID, reserved []domain.ResourceClaim, origin reservationOrigin, comparison, detail string) error {
		if owner == id {
			return nil
		}
		for _, w := range wanted {
			for _, r := range reserved {
				conflict, err := domain.ResourceClaimsConflict(w, r)
				if err != nil {
					return stlerr.Wrap(stlerr.CodeState, "validate_resources", string(id), "", comparison, err)
				}
				if !conflict {
					continue
				}
				message := detail
				if origin == committedReservation {
					message = fmt.Sprintf("resource %s conflicts with Link %s", w.Kind, owner)
				}
				if err := visit(resourceConflict{Owner: owner, Wanted: w, Reserved: r, Origin: origin, detail: message}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, record := range snapshot.Links {
		if err := compare(record.Desired.ID, reservationClaimsForConflict(record), committedReservation, "cannot compare resource ownership", ""); err != nil {
			return err
		}
	}
	for _, pending := range snapshot.LocalHostOperations {
		if err := compare(pending.Intent.ID, pending.Resources, pendingReservation, "cannot compare local host recovery reservations", "resource reserved by unresolved local host transaction"); err != nil {
			return err
		}
	}
	for _, pending := range snapshot.MASQUEOperations {
		if err := compare(pending.Intent.ID, pending.Resources, pendingReservation, "cannot compare MASQUE pre-effect reservations", "resource reserved by unresolved MASQUE operation"); err != nil {
			return err
		}
	}
	for _, pending := range snapshot.WSSCrashOperations {
		if err := compare(pending.Intent.ID, pending.Resources, pendingReservation, "cannot compare interrupted WSS resource reservation", "resource reserved by unresolved WSS crash operation"); err != nil {
			return err
		}
	}
	for _, pending := range snapshot.QUICCrashOperations {
		if err := compare(pending.Plan.Local.LinkID, pending.Resources, pendingReservation, "cannot compare interrupted QUIC resource reservation", "resource reserved by unresolved QUIC crash operation"); err != nil {
			return err
		}
	}
	// Protected credential staging is also a reservation, even when no
	// corresponding host interface or listener exists yet.
	for _, pending := range snapshot.PendingIPsec {
		if pending.Link.ID == id {
			continue
		}
		profile, err := ipsec.NewProfile(pending.Link)
		if err != nil {
			return stlerr.New(stlerr.CodeState, "validate_resources", string(id), "", "invalid reserved IPsec resource identity")
		}
		if err := compare(pending.Link.ID, profile.ResourceClaims(), pendingReservation, "cannot compare reserved IPsec ownership", "resource reserved by pending IPsec Link"); err != nil {
			return err
		}
	}
	for _, pending := range snapshot.PendingSenders {
		if pending.Link.ID == id {
			continue
		}
		reserved, err := composition.WireGuardProviderClaims(pending.Link.ID, pending.Link.Addresses.Local, pending.Link.WireGuard)
		if err != nil {
			return stlerr.Wrap(stlerr.CodeState, "validate_resources", string(id), "", "cannot inspect reserved WireGuard sender claims", err)
		}
		if err := compare(pending.Link.ID, reserved, pendingReservation, "cannot compare reserved WireGuard sender claims", "resource reserved by pending WireGuard sender"); err != nil {
			return err
		}
	}
	for _, op := range snapshot.Replacements {
		if err := compare(op.Original.Desired.ID, op.ReleasedAddresses, replacementReservation, "cannot compare original replacement reservations", "address reserved by pending Link replacement"); err != nil {
			return err
		}
		// A committed successor already reserves exactly these claims.
		if _, committed := snapshot.Find(op.Successor.ID); committed {
			continue
		}
		if err := compare(op.Successor.ID, op.SuccessorClaims, replacementReservation, "cannot compare replacement reservations", "resource reserved by pending Link replacement"); err != nil {
			return err
		}
	}
	return nil
}

func rejectResourceConflicts(snapshot state.Snapshot, id domain.LinkID, wanted []domain.ResourceClaim) error {
	if _, pending := snapshot.FindReplacement(id); pending {
		return replacementBusy(id)
	}
	return visitResourceConflicts(snapshot, id, wanted, func(c resourceConflict) error { return c.rejection(id) })
}
