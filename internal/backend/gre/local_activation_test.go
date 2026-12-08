package gre

import (
	"context"
	"errors"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"net/netip"
	"reflect"
	"slices"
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
			// Status must not convert a foreign alias or absent committed
			// claim into a verified local activation observation.
			if _, err := b.ObserveLocalActivation(ctx, link, nil); stlerr.CodeOf(err) != stlerr.CodeConflict {
				t.Fatalf("unrecorded observation accepted: %v", err)
			}
			claim := domain.ResourceClaim{Kind: domain.ResourceInterface, Key: name}
			seen, err := b.ObserveLocalActivation(ctx, link, []domain.ResourceClaim{claim})
			if owner != link.ID {
				if stlerr.CodeOf(err) != stlerr.CodeConflict {
					t.Fatalf("foreign interface observation accepted: %+v %v", seen, err)
				}
			} else if err != nil || seen.State != "down" || seen.IfIndex != 77 {
				t.Fatalf("exact owned down observation lost: %+v %v", seen, err)
			}
		})
	}
}

func TestNativeRemoveRollbackPreservesAdministrativeState(t *testing.T) {
	backendtest.CheckNativeRemoveRollback(t, func(t *testing.T, encap domain.Encapsulation) backendtest.RemoveRollbackFixture {
		link := testLink()
		link.Encapsulation = encap
		if encap != domain.EncapNative {
			link.GRE.UDPPort = 5555
		}
		name, _ := InterfaceName(link.ID)
		sibling := link
		sibling.ID = "lnk_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
		sibling.Underlay.Peer = netip.MustParseAddr("198.51.100.21")
		sibling.Addresses = domain.LinkAddresses{Local: netip.MustParsePrefix("10.80.90.0/31"), Peer: netip.MustParsePrefix("10.80.90.1/31")}
		sibling.Encapsulation = domain.EncapNative
		sibling.GRE.UDPPort = 0
		siblingName, _ := InterfaceName(sibling.ID)
		runner := &fakeRunner{link: link, name: name, extra: []observedLink{{
			Exists: true, IfIndex: 90, Name: siblingName, Owner: sibling.ID, Up: true,
			Local: sibling.Underlay.Local, Peer: sibling.Underlay.Peer, Encapsulation: sibling.Encapsulation,
		}}}
		// A distinct receive mapping must survive any selected-Link rollback.
		runner.mappings = []linux.FOUMapping{{Port: 5556, Encapsulation: domain.EncapGUE, Local: link.Underlay.Local,
			Peer: sibling.Underlay.Peer, PeerPort: 5556, Device: "eth0"}}
		firewall := &fakeFirewall{}
		b := newTestBackend(t, runner, firewall, fakeCollisions{})
		var deletes, upWrites int
		originalSetUp, originalDelete, originalAddress := b.setUp, b.deleteLink, b.addAddress
		b.setUp = func(c context.Context, index int) error { upWrites++; return originalSetUp(c, index) }
		b.setAdmin = func(_ context.Context, index int, up bool) error {
			if index != runner.state.IfIndex || !runner.state.Exists {
				return errors.New("incorrect administrative target")
			}
			if up {
				upWrites++
			}
			runner.state.Up = up
			return nil
		}
		b.deleteLink = func(c context.Context, index int) error {
			if err := originalDelete(c, index); err != nil {
				return err
			}
			deletes++
			return nil
		}
		var before observedLink
		var siblingBefore []observedLink
		var mappingsBefore []linux.FOUMapping
		return backendtest.RemoveRollbackFixture{
			Backend: b, Link: link, Sibling: sibling,
			Arm: func(failCleanup, failReconstruction bool) {
				before = runner.state
				siblingBefore = slices.Clone(runner.extra)
				mappingsBefore = slices.Clone(runner.mappings)
				deletes, upWrites = 0, 0
				runner.failFOUDeleteAfterEffect = failCleanup
				b.addAddress = func(c context.Context, index int, prefix netip.Prefix) error {
					if err := originalAddress(c, index, prefix); err != nil {
						return err
					}
					if failReconstruction && deletes > 0 {
						return errors.New("simulated reconstruction address ACK failure after effect")
					}
					return nil
				}
			},
			Effects: func() (int, int) { return deletes, upWrites },
			AssertRestored: func(t *testing.T) {
				t.Helper()
				if !reflect.DeepEqual(runner.state, before) || !reflect.DeepEqual(runner.extra, siblingBefore) ||
					!firewall.present || len(runner.mappings) != len(mappingsBefore) {
					t.Fatalf("selected or sibling resources changed: target=%+v before=%+v", runner.state, before)
				}
				for _, original := range mappingsBefore {
					if !slices.ContainsFunc(runner.mappings, func(m linux.FOUMapping) bool { return m.Equal(original) }) {
						t.Fatal("original receive mapping was not restored")
					}
				}
			},
		}
	})
}
