package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func attemptNativeRollbackFixture(t *testing.T, b *Backend, l domain.Link) (core.Rollback, error) {
	t.Helper()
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
	return b.Apply(ctx, req, obs, plan)
}

func TestNativeWGCreateACKUncertainty(t *testing.T) {
	for _, failure := range []string{"ip-add", "ip-add-after"} {
		t.Run(failure, func(t *testing.T) {
			b, l, _, k, _ := fixture(t)
			k.fail = failure
			undo, err := attemptNativeRollbackFixture(t, b, l)
			if err == nil || undo == nil {
				t.Fatal("missing create failure")
			}
			err = undo(context.Background())
			if failure == "ip-add-after" {
				if !errors.Is(err, core.ErrIndeterminateHostEffect) || !k.target.Exists {
					t.Fatalf("unknown create misclassified: %v", err)
				}
			} else if err != nil || k.target.Exists {
				t.Fatalf("vacant failed create misclassified: %v", err)
			}
		})
	}
}

func TestNativeWGRollbackVerifiesDeleteReadback(t *testing.T) {
	for _, mode := range []string{"ack-lost", "ack-without-deletion", "other-kind-index-reused"} {
		t.Run(mode, func(t *testing.T) {
			b, l, _, k, _ := fixture(t)
			b.addAddress = func(context.Context, int, netip.Prefix) error { return errors.New("pre-effect address failure") }
			b.deleteLink = func(context.Context, int) error {
				switch mode {
				case "ack-lost":
					k.target = observedLink{}
					return errors.New("delete applied before ACK error")
				case "other-kind-index-reused":
					k.target = observedLink{}
					k.others = []observedLink{{Exists: true, IfIndex: 17, Name: "foreign-index"}}
				}
				return nil
			}
			undo, err := attemptNativeRollbackFixture(t, b, l)
			if err == nil || undo == nil {
				t.Fatal("missing staged failure")
			}
			err = undo(context.Background())
			if mode == "ack-lost" {
				if err != nil || k.target.Exists {
					t.Fatalf("vacancy not verified after delete ACK loss: %v", err)
				}
			} else if !errors.Is(err, core.ErrIndeterminateHostEffect) {
				t.Fatalf("missing uncertain deletion: %v", err)
			}
		})
	}
}
