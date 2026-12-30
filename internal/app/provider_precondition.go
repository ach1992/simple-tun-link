package app

import (
	"context"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// SavedPrecondition is an optional optimistic guard on committed intent.
// It is neither an ownership proof nor a replacement for the Engine's
// existing native-resource checks. An absent guard preserves standalone use.
type SavedPrecondition struct {
	ExpectedDependents *[]domain.LinkID
	LinkID             domain.LinkID
	Revision           string
	Incarnation        string
	Absent             bool
	pendingSpoof       bool
}

type savedPreconditionKey struct{}

func WithSavedPrecondition(ctx context.Context, p SavedPrecondition) context.Context {
	return context.WithValue(ctx, savedPreconditionKey{}, p)
}

func (p SavedPrecondition) Validate() bool {
	if p.Absent || p.pendingSpoof {
		return p.Absent != p.pendingSpoof && p.Revision == "" && p.Incarnation == ""
	}
	return (p.Revision == "" || state.ValidProviderRevision(p.Revision)) && (p.Incarnation == "" || state.ValidProviderIncarnation(p.Incarnation))
}

// Called only with the exact Link lock held and a fresh State snapshot.
func checkSavedPrecondition(ctx context.Context, s state.Snapshot, id domain.LinkID, operation string) error {
	p, ok := ctx.Value(savedPreconditionKey{}).(SavedPrecondition)
	if !ok {
		return nil
	}
	if p.LinkID != id || !p.Validate() || (p.Absent && operation != "ensure" && operation != "create_wireguard") ||
		(operation == "create_wireguard" && !p.Absent) {
		return stlerr.New(stlerr.CodeInvalid, operation, string(id), "", "invalid saved-intent precondition")
	}
	record, exists := s.Find(id)
	_, replacing := s.FindReplacement(id)
	match := false
	if p.pendingSpoof {
		_, found := s.FindPendingSpoof(id)
		match = operation == "ensure" && !exists && !replacing && found
	} else if p.Absent {
		match = !exists && !replacing && !s.RetainedIdentity(id)
	} else {
		match = exists &&
			(p.Revision == "" || record.ProviderIdentity.Revision == p.Revision) &&
			(p.Incarnation == "" || record.ProviderIdentity.Incarnation == p.Incarnation)
	}
	if match {
		return nil
	}
	denied := stlerr.New(stlerr.CodeConflict, operation, string(id), "", "saved Link precondition no longer matches; no host mutation attempted")
	denied.ReasonCode = "saved_link_precondition_failed"
	denied.NextStep = "Read current committed intent and reconcile the operation before retrying."
	return denied
}
