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

// The original delete may have completed even when userspace sees an error.
// Keep the original committed configuration, or safely clean a failed
// reconstruction and report incomplete restoration instead of success.
func TestNativeRemoveACKLossCompensatesOriginal(t *testing.T) {
	for _, mode := range []string{"before-effect", "after-effect", "after-effect-rebuild-fails", "other-kind-index-reused"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			l := testLink()
			name, _ := InterfaceName(l.ID)
			r := &fakeRunner{link: l, name: name}
			fw := &fakeFirewall{}
			b := newTestBackend(t, r, fw, fakeCollisions{})
			apply := func(req core.Request) (core.Plan, core.Rollback, error) {
				t.Helper()
				obs, err := b.Inspect(ctx, l)
				if err != nil {
					t.Fatal(err)
				}
				p, err := b.Plan(ctx, req, obs)
				if err != nil {
					t.Fatal(err)
				}
				if err := b.Validate(ctx, req, obs, p); err != nil {
					t.Fatal(err)
				}
				undo, err := b.Apply(ctx, req, obs, p)
				return p, undo, err
			}
			ensure := core.Request{Operation: core.OperationEnsure, Link: l}
			create, _, err := apply(ensure)
			if err != nil {
				t.Fatal(err)
			}
			originalIndex := r.state.IfIndex
			deleteCalls := 0
			b.deleteLink = func(_ context.Context, index int) error {
				deleteCalls++
				if mode == "before-effect" {
					return errors.New("delete pre-effect ACK error")
				}
				r.state = observedLink{}
				if mode == "other-kind-index-reused" {
					r.extra = []observedLink{{Exists: true, IfIndex: index, Name: "foreign-index"}}
				}
				if deleteCalls == 1 {
					return errors.New("delete post-effect ACK error")
				}
				return nil
			}
			if mode == "after-effect-rebuild-fails" {
				b.addAddress = func(context.Context, int, netip.Prefix) error { return errors.New("rebuild address failed") }
			}
			_, undo, err := apply(core.Request{Operation: core.OperationRemove, Link: l, Prior: &l, OwnedResources: create.Resources()})
			if err == nil || undo == nil {
				t.Fatal("expected remove failure")
			}
			err = undo(ctx)
			switch mode {
			case "before-effect", "after-effect":
				_, verifyErr := b.Verify(ctx, ensure)
				if err != nil || verifyErr != nil || !fw.present || deleteCalls != 1 {
					t.Fatalf("original committed link not restored: rollback=%v verify=%v firewall=%t deletes=%d", err, verifyErr, fw.present, deleteCalls)
				}
			case "after-effect-rebuild-fails":
				if err == nil || r.state.Exists || deleteCalls != 2 || !fw.present {
					t.Fatalf("partial reconstructed interface leaked or failure hidden: %v", err)
				}
			case "other-kind-index-reused":
				if !errors.Is(err, core.ErrIndeterminateHostEffect) || r.state.Exists || len(r.extra) != 1 || r.extra[0].IfIndex != originalIndex || deleteCalls != 1 {
					t.Fatalf("foreign generation not preserved: %v", err)
				}
			}
		})
	}
}
