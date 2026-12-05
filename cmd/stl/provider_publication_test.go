package main

import (
	"testing"

	"github.com/ach1992/simple-tun-link/internal/state"
)

// A committed semantic A-B-A edit restores the old intent, not the old
// revision. The fixture must still compare every other record/journal
// field exactly; never mask an unexpected identity change on a sibling.
func expectProviderPublication(t *testing.T, prior, next state.LinkRecord, published state.ProviderIdentity) state.LinkRecord {
	t.Helper()
	if prior.ProviderIdentity == (state.ProviderIdentity{}) || prior.ProviderIdentity.Validate() != nil ||
		published == (state.ProviderIdentity{}) || published.Validate() != nil ||
		published.Incarnation != prior.ProviderIdentity.Incarnation ||
		(state.SavedIntentEqual(prior, next) != (published.Revision == prior.ProviderIdentity.Revision)) {
		t.Fatal("publication failed exact incarnation/revision transition")
	}
	next.ProviderIdentity = published
	return next
}
