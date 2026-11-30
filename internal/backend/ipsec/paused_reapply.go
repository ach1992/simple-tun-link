package ipsec

import (
	"context"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

// ReconcilePausedReapply is called only under Engine locks with an exact
// paused reconstruction journal. The journal (not a matching daemon name)
// provides the issuance and original device authority. This method never
// loads/unloads VICI objects, initiates IKE, or changes protected material.
func (b *OperationalBackend) ReconcilePausedReapply(ctx context.Context, link domain.Link, claims []domain.ResourceClaim,
	index int, digest string, expectVICI bool) (bool, error) {
	observe := func(c context.Context) (core.LocalActivation, error) {
		currentDigest, err := b.CredentialDigest(link.ID)
		if err != nil {
			return core.LocalActivation{}, fmt.Errorf("original protected IPsec credential is unverified: %w", err)
		}
		if digest == "" || currentDigest != digest {
			return core.LocalActivation{}, fmt.Errorf("original protected IPsec credential identity differs")
		}
		raw, err := b.Inspect(c, link)
		if err != nil {
			return core.LocalActivation{}, err
		}
		o := raw.(operationalObservation)
		if o.Connection != expectVICI || o.Shared != expectVICI {
			return core.LocalActivation{}, fmt.Errorf("scoped VICI inventory differs from the durable issuance phase")
		}
		a, err := b.checkLocalActivation(c, link, claims, o)
		if err != nil {
			return core.LocalActivation{}, err
		}
		if index <= 0 || a.IfIndex != index || (a.State != "down" && a.State != "up") {
			return core.LocalActivation{}, fmt.Errorf("original paused XFRM generation is unverified")
		}
		return a, nil
	}
	before, err := observe(ctx)
	if err != nil || before.State == "down" {
		return false, err
	}
	// Saved intent is still paused. A failure (including a lost ACK)
	// retains the journal; do not compensate by re-enabling the interface.
	attempted := false
	_, err = core.ChangeLocalActivation(ctx, before, false, false, observe,
		func(c context.Context, idx int, up bool) error {
			attempted = true
			return b.SetAdmin(c, idx, up)
		})
	return attempted, err
}
