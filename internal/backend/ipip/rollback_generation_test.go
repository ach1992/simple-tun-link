package ipip

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestNativeCreateACKUncertaintyDoesNotClaimCleanRollback(t *testing.T) {

	for _, mode := range []domain.Encapsulation{domain.EncapNative, domain.EncapFOU, domain.EncapGUE} {
		for _, after := range []bool{false, true} {
			name := "before-effect"
			if after {
				name = "after-effect"
			}
			t.Run(string(mode)+"/"+name, func(t *testing.T) {
				l := testLink()
				l.Encapsulation = mode
				prefix := "link add "
				if mode != domain.EncapNative {
					l.IPIP.UDPPort = 45678
					prefix = "fou add "
				}
				ifname, _ := InterfaceName(l.ID)
				r := &fakeRunner{link: l, name: ifname}
				b := newTestBackend(t, r, &fakeFirewall{}, fakeCollisions{})
				if after {
					r.failCreateAfter = prefix
				} else {
					r.failCreateBefore = prefix
				}
				ctx := context.Background()
				req := core.Request{Operation: core.OperationEnsure, Link: l}
				obs, err := b.Inspect(ctx, l)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := b.Plan(ctx, req, obs)
				if err != nil {
					t.Fatal(err)
				}
				if err = b.Validate(ctx, req, obs, plan); err != nil {
					t.Fatal(err)
				}
				undo, err := b.Apply(ctx, req, obs, plan)
				if err == nil || undo == nil {
					t.Fatal("expected creation failure")
				}
				err = undo(ctx)
				if after {
					if !errors.Is(err, core.ErrIndeterminateHostEffect) {
						t.Fatalf("ambiguous create reported clean: %v", err)
					}
					if mode == domain.EncapNative && !r.state.Exists || mode != domain.EncapNative && len(r.mappings) != 1 {
						t.Fatal("unacknowledged resources were destroyed")
					}
				} else if err != nil || r.state.Exists || len(r.mappings) != 0 {
					t.Fatalf("vacant failed creation not compensated: %v", err)
				}
			})
		}
	}
}

func TestNativeRollbackVerifiesDeleteReadback(t *testing.T) {
	for _, mode := range []string{"ack-lost", "ack-without-deletion", "other-kind-index-reused"} {
		t.Run(mode, func(t *testing.T) {
			l := testLink()
			name, _ := InterfaceName(l.ID)
			r := &fakeRunner{link: l, name: name}
			b := newTestBackend(t, r, &fakeFirewall{}, fakeCollisions{})
			b.addAddress = func(context.Context, int, netip.Prefix) error { return errors.New("pre-effect address failure") }
			b.deleteLink = func(context.Context, int) error {
				switch mode {
				case "ack-lost":
					r.state = observedLink{}
					return errors.New("delete applied before ACK error")
				case "other-kind-index-reused":
					r.state = observedLink{}
					r.extra = []observedLink{{Exists: true, IfIndex: 77, Name: "foreign-index"}}
				}
				return nil
			}
			ctx := context.Background()
			req := core.Request{Operation: core.OperationEnsure, Link: l}
			obs, err := b.Inspect(ctx, l)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := b.Plan(ctx, req, obs)
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Validate(ctx, req, obs, plan); err != nil {
				t.Fatal(err)
			}
			undo, err := b.Apply(ctx, req, obs, plan)
			if err == nil || undo == nil {
				t.Fatal("missing staged failure")
			}
			err = undo(ctx)
			if mode == "ack-lost" {
				if err != nil || r.state.Exists {
					t.Fatalf("vacancy not verified after delete ACK loss: %v", err)
				}
			} else if !errors.Is(err, core.ErrIndeterminateHostEffect) {
				t.Fatalf("missing uncertain deletion: %v", err)
			}
		})
	}
}
