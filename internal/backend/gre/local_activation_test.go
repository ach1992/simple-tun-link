package gre

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestSavedNativeActivation(t *testing.T) {
	link := testLink()
	name, _ := InterfaceName(link.ID)
	runner, firewall := &fakeRunner{link: link, name: name}, &fakeFirewall{}
	adapter := newTestBackend(t, runner, firewall, fakeCollisions{})
	var writes []bool
	var failUp bool
	adapter.setAdmin = func(_ context.Context, index int, up bool) error {
		if index != 77 || !runner.state.Exists {
			return errors.New("unexpected interface generation")
		}
		writes = append(writes, up)
		runner.state.Up = up
		if failUp && up {
			failUp = false
			return errors.New("simulated failed ACK after effect")
		}
		return nil
	}
	backendtest.CheckNativeActivation(t, backendtest.ActivationFixture{
		Backend: adapter, Link: link, IfIndex: 77, Writes: &writes, FailUp: &failUp,
		IsUp: func() bool { return runner.state.Up }, Exists: func() bool { return runner.state.Exists },
		LoseInterface: func() { runner.state = observedLink{} },
	})
}

// A down interface alone is never an activation entitlement. Preserve typed
// conflict semantics for a foreign target and for an alias without State claims.
func TestDownTargetRequiresExactOwnership(t *testing.T) {
	link := testLink()
	name, _ := InterfaceName(link.ID)
	ctx := context.Background()
	for _, owner := range []domain.LinkID{"lnk_ffffffffffffffffffffffffffffffff", link.ID} {
		t.Run(string(owner), func(t *testing.T) {
			runner := &fakeRunner{link: link, name: name, state: observedLink{
				Exists: true, IfIndex: 77, Name: name, Owner: owner,
				Local: link.Underlay.Local, Peer: link.Underlay.Peer, Encapsulation: link.Encapsulation,
				KeyEnabled: link.GRE.KeyEnabled, Key: link.GRE.Key, TTL: link.GRE.TTL,
				TOS: link.GRE.TOS, PMTUD: !link.GRE.DisablePMTUD, Checksum: link.GRE.Checksum, Sequence: link.GRE.Sequence,
				IPv4Addresses: []netip.Prefix{link.Addresses.Local},
			}}
			b := newTestBackend(t, runner, &fakeFirewall{}, fakeCollisions{})
			b.setAdmin = func(context.Context, int, bool) error {
				t.Fatal("foreign or uncommitted interface activation attempted")
				return nil
			}
			req := core.Request{Operation: core.OperationEnsure, Link: link}
			obs, err := b.Inspect(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			p, err := b.Plan(ctx, req, obs)
			if err == nil {
				err = b.Validate(ctx, req, obs, p)
			}
			if stlerr.CodeOf(err) != stlerr.CodeConflict {
				t.Fatalf("down interface without committed ownership must produce typed conflict: %v", err)
			}
			if runner.state.Up || runner.state.Owner != owner {
				t.Fatal("rejected target was altered")
			}
		})
	}
}
