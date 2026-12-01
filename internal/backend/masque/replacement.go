package masque

import (
	"context"
	"errors"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

// The existing MASQUE Pause stops the owned service and nonpersistent TUN
// without retiring protected material. Project its exact local address and
// peer route for a prospective handover; never infer release from Pause intent.
func (b *Backend) ReleaseProjection(req core.Request) (core.AddressRelease, error) {
	expected, err := expectedClaims(req.Link)
	if err != nil || req.Operation != core.OperationPause || !exactCommittedClaims(req, expected) {
		return core.AddressRelease{}, errors.New("replacement release requires exact committed MASQUE ownership")
	}
	name, err := masque.AgentInterfaceName(req.Link.ID)
	if err != nil {
		return core.AddressRelease{}, err
	}
	release := core.AddressRelease{Owner: req.Link.ID, Interface: name, Alias: "stl:masque:" + string(req.Link.ID)}
	for _, c := range expected {
		if c.Kind == domain.ResourceLinkAddress || c.Kind == domain.ResourceLinkSubnet {
			release.Claims = append(release.Claims, c)
		}
	}
	// The common host inventory expresses the exact peer /32 route as a
	// subnet collision, whereas MASQUE owns a backend-specific route claim.
	release.Claims = append(release.Claims, domain.ResourceClaim{Kind: domain.ResourceLinkSubnet, Key: req.Link.Addresses.Peer.Masked().String()})
	return release, nil
}

// Retaining the old public intent is insufficient if its original material or
// local underlay cannot be reused. Check existing host preflight before cutover.
func (b *Backend) PreflightReplacementSource(ctx context.Context, req core.Request, restoreActive bool) error {
	if _, err := b.ReleaseProjection(req); err != nil {
		return err
	}
	// The existing non-start preflight still verifies material and host admission.
	// A paused original is retained, not restarted, on rollback.
	return b.host.Preflight(ctx, req.Link, !restoreActive)
}

func (b *Backend) VerifyReplacementRelease(ctx context.Context, req core.Request) error {
	if _, err := b.ReleaseProjection(req); err != nil {
		return err
	}
	_, err := b.Verify(ctx, req)
	return err
}

// A source resume uses the same live host address/route inventory as other
// adapters. A paused State record or an absent successor is not address vacancy.
func (b *Backend) ValidateReplacementResume(ctx context.Context, req core.Request, observed core.Observation) error {
	release, err := b.ReleaseProjection(req)
	if err != nil {
		return err
	}
	o, ok := observed.(observation)
	if !ok || o.link != req.Link {
		return errors.New("original MASQUE observation not available")
	}
	inventory, ok := b.host.(interface {
		CheckReplacementAddresses(context.Context, core.AddressRelease, bool) error
	})
	if !ok {
		return errors.New("original address vacancy inspection unavailable")
	}
	return inventory.CheckReplacementAddresses(ctx, release, o.host.RuntimeReady && o.host.UnitOwned && o.host.InterfaceOwned)
}

var _ core.ReplacementSource = (*Backend)(nil)
