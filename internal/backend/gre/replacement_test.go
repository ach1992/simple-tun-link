package gre

import (
	"context"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

func TestReplacementPreviewDoesNotGrantLiveCollisionBypass(t *testing.T) {
	ctx := context.Background()
	link := testLink()
	name, _ := InterfaceName(link.ID)
	claim := domain.ResourceClaim{Kind: domain.ResourceLinkAddress, Key: link.Addresses.Local.Addr().String()}
	source := domain.LinkID("lnk_ffffffffffffffffffffffffffffffff")
	release := core.AddressRelease{Owner: source, Claims: []domain.ResourceClaim{claim}, Interface: "stlmfffffffffff", Alias: "stl:masque:" + string(source)}
	exact := linux.ObservedResource{Claim: claim, Interface: release.Interface, Alias: release.Alias, Source: "ip-address"}
	for _, tc := range []struct {
		name     string
		conflict linux.ObservedResource
		want     bool
	}{
		{"exact prospective release", exact, true},
		{"foreign interface", linux.ObservedResource{Claim: claim, Interface: "foreign", Alias: release.Alias}, false},
		{"foreign alias", linux.ObservedResource{Claim: claim, Interface: release.Interface, Alias: "foreign"}, false},
		{"unprojected address", linux.ObservedResource{Claim: domain.ResourceClaim{Kind: domain.ResourceLinkSubnet, Key: link.Addresses.Local.Masked().String()}, Interface: release.Interface, Alias: release.Alias}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBackend(t, &fakeRunner{link: link, name: name}, &fakeFirewall{}, fakeCollisions{items: []linux.ObservedResource{tc.conflict}})
			req := core.Request{Operation: core.OperationEnsure, Link: link}
			obs, err := b.Inspect(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := b.Plan(ctx, req, obs)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.ValidateReplacementTarget(ctx, req, obs, plan, &release); (err == nil) != tc.want {
				t.Fatalf("unexpected preview: %v", err)
			}
			if err := b.ValidateReplacementTarget(ctx, req, obs, plan, nil); err == nil {
				t.Fatal("live admission ignored occupied address")
			}
			if err := b.Validate(ctx, req, obs, plan); err == nil {
				t.Fatal("ordinary Ensure ignored occupied address")
			}
		})
	}
}
