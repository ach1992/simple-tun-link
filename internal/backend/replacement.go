package backend

import (
	"context"
	"slices"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// AddressRelease is a prospective projection of the exact private address
// resources a verified source adapter can relinquish without retiring the
// original Link or its protected material. It is NOT vacancy or authorization
// to skip live admission. Only preview may use it to classify the selected
// original's expected collisions; actual Apply must verify vacancy anew.
type AddressRelease struct {
	Owner     domain.LinkID
	Claims    []domain.ResourceClaim
	Interface string
	Alias     string
}

func (r AddressRelease) Contains(owner domain.LinkID, claim domain.ResourceClaim) bool {
	return owner != "" && owner == r.Owner &&
		(claim.Kind == domain.ResourceLinkAddress || claim.Kind == domain.ResourceLinkSubnet) &&
		slices.Contains(r.Claims, claim)
}

// ContainsObservation classifies only address inventory on the exact source
// interface/marker. Normal host admission never consumes this projection.
func (r AddressRelease) ContainsObservation(name, alias string, claim domain.ResourceClaim) bool {
	return r.Interface != "" && r.Alias != "" && name == r.Interface && alias == r.Alias && r.Contains(r.Owner, claim)
}

// ReplacementSource is implemented by adapters whose canonical Pause releases
// the private address resources while retaining enough exact original intent
// and material for canonical Resume. Administrative-down alone is insufficient.
// ReleaseProjection is read-only and requires the original committed claims.
type ReplacementSource interface {
	ReleaseProjection(Request) (AddressRelease, error)
	PreflightReplacementSource(context.Context, Request, bool) error
	VerifyReplacementRelease(context.Context, Request) error
	ValidateReplacementResume(context.Context, Request, Observation) error
}

// ReplacementTarget describes an independently provisionable successor. It
// must validate the fresh target without adopting a pre-existing target object.
// The optional projection is solely for read-only preview while the original
// is still active. At the effect boundary pass nil and perform ordinary
// Validate, including all live collisions. Vacancy is also needed for recovery
// before reactivating a predecessor; missing proof is not a successful rollback.
type ReplacementTarget interface {
	ValidateReplacementTarget(context.Context, Request, Observation, Plan, *AddressRelease) error
	VerifyReplacementVacancy(context.Context, domain.Link) error
}
