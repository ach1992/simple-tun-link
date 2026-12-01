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

func (b *Backend) VerifyReplacementRelease(ctx context.Context, req core.Request) error {
	if _, err := b.ReleaseProjection(req); err != nil {
		return err
	}
	_, err := b.Verify(ctx, req)
	return err
}

var _ core.ReplacementSource = (*Backend)(nil)
