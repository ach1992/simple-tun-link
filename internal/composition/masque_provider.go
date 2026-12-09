package composition

import (
	"github.com/ach1992/simple-tun-link/internal/domain"
	"strconv"
)

func MASQUEInterfaceName(id domain.LinkID) (string, error) {
	if err := id.Validate(); err != nil {
		return "", err
	}
	return "stlm" + string(id)[4:15], nil
}

// MASQUEProviderClaims is the public reservation projection used by both
// sender staging and the canonical backend. It is not host ownership proof.
func MASQUEProviderClaims(link domain.Link) ([]domain.ResourceClaim, error) {
	name, err := MASQUEInterfaceName(link.ID)
	if err != nil {
		return nil, err
	}
	r := []domain.ResourceClaim{
		{Kind: domain.ResourceInterface, Key: name},
		{Kind: domain.ResourceLinkAddress, Key: link.Addresses.Local.Addr().String()},
		{Kind: domain.ResourceLinkSubnet, Key: link.Addresses.Local.Masked().String()},
		{Kind: domain.ResourceRoute, Key: "masque/peer/" + link.Addresses.Peer.String()},
		{Kind: domain.ResourceBackendID, Key: "masque/unit/" + string(link.ID)},
		{Kind: domain.ResourceBackendID, Key: "masque/material/" + string(link.ID) + "/" + link.MASQUE.MaterialSHA256},
	}
	if link.MASQUE.Role == "listen" {
		kind := domain.ResourceTCPListenPort
		if link.MASQUE.TransportName() == domain.MASQUETransportH3 {
			kind = domain.ResourceUDPListenPort
		}
		r = append(r, domain.ResourceClaim{Kind: kind, Key: strconv.Itoa(int(link.MASQUE.Port()))})
	}
	for _, c := range r {
		if err := c.Validate(); err != nil {
			return nil, err
		}
	}
	return r, nil
}
