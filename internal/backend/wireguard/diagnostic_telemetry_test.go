package wireguard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

func TestOptionalWireGuardTelemetryRevalidatesOriginal(t *testing.T) {
	for _, kind := range []domain.Backend{domain.BackendWireGuard, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC} {
		for _, scenario := range []string{"unavailable", "handshake unavailable", "zero", "partial", "foreign peer", "extra peer", "replaced", "required unavailable", "canceled", "interrupted", "interrupted revalidation", "config drift"} {
			t.Run(string(kind)+"/"+scenario, func(t *testing.T) {
				var b *Backend
				var link domain.Link
				var k *fakeKernel
				var ctx context.Context
				switch kind {
				case domain.BackendWireGuardWSS:
					b, link, k, _, ctx = ordinaryWSSFixture(t)
				case domain.BackendWireGuardQUIC:
					b, link, k, ctx = ordinaryQUICFixture(t)
				default:
					b, link, _, k, _ = fixture(t)
					ctx = context.Background()
					req := core.Request{Operation: core.OperationEnsure, Link: link}
					obs, err := b.Inspect(ctx, link)
					if err != nil {
						t.Fatal(err)
					}
					p, err := b.Plan(ctx, req, obs)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = b.Apply(ctx, req, obs, p); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				index := k.target.IfIndex
				peer := link.WireGuard.PeerPublicKey
				k.telemetryRead = func(field string) (linux.CommandResult, error) {
					if field == "latest-handshakes" {
						if scenario == "handshake unavailable" {
							return linux.CommandResult{}, errors.New("handshake unavailable")
						}
						v := "1700000000"
						if scenario == "zero" {
							v = "0"
						}
						return linux.CommandResult{Stdout: []byte(peer + " " + v + "\n")}, nil
					}
					output := peer + " 1234 5678\n"
					switch scenario {
					case "zero":
						output = peer + " 0 0\n"
					case "partial":
						output = peer + " 0 unknown\n"
					case "foreign peer":
						output = link.WireGuard.LocalPublicKey + " 0 0\n"
					case "extra peer":
						output += link.WireGuard.LocalPublicKey + " 0 0\n"
					case "replaced":
						k.target.IfIndex++
						return linux.CommandResult{}, errors.New("unavailable transfer")
					case "required unavailable":
						k.fail = "required-public-key"
						return linux.CommandResult{}, errors.New("unavailable transfer")
					case "config drift":
						k.target.ListenPort++
						return linux.CommandResult{}, errors.New("unavailable transfer")
					case "canceled":
						cancel()
						return linux.CommandResult{}, errors.New("unavailable transfer")
					case "interrupted":
						return linux.CommandResult{}, context.DeadlineExceeded
					case "interrupted revalidation":
						k.fail = "required-public-key"
						k.requiredReadError = context.DeadlineExceeded
						return linux.CommandResult{}, errors.New("unavailable transfer")
					case "unavailable":
						return linux.CommandResult{}, errors.New("unavailable transfer")
					}
					return linux.CommandResult{Stdout: []byte(output)}, nil
				}
				k.calls = nil
				var gotIndex int
				var rx, tx *uint64
				var hs *int64
				var err error
				if kind == domain.BackendWireGuard {
					d, e := b.DiagnosticState(ctx, link)
					gotIndex, rx, tx, hs, err = d.IfIndex, d.RXBytes, d.TXBytes, d.LatestHandshakeUnix, e
				} else {
					var d core.ManagedWGDiagnostic
					if kind == domain.BackendWireGuardWSS {
						d, err = b.WSSDiagnostic(ctx, link)
					} else {
						d, err = b.QUICDiagnostic(ctx, link)
					}
					gotIndex, rx, tx, hs = d.IfIndex, d.RXBytes, d.TXBytes, d.LatestHandshakeUnix
				}
				switch scenario {
				case "unavailable", "handshake unavailable", "zero", "partial":
					if err != nil || gotIndex != index {
						t.Fatalf("verified identity discarded: %d %v", gotIndex, err)
					}
					switch scenario {
					case "unavailable":
						if rx != nil || tx != nil || hs == nil {
							t.Fatal("optional transfer invented or handshake lost")
						}
					case "handshake unavailable":
						if hs != nil || rx == nil || *rx != 1234 || tx == nil || *tx != 5678 {
							t.Fatal("independent telemetry lost")
						}
					case "zero":
						if rx == nil || *rx != 0 || tx == nil || *tx != 0 || hs == nil || *hs != 0 {
							t.Fatal("measured zero lost")
						}
					case "partial":
						if rx == nil || *rx != 0 || tx != nil {
							t.Fatal("partial counter lost or fabricated")
						}
					}
				default:
					if err == nil || gotIndex != 0 {
						t.Fatalf("unverified identity accepted: %d %v", gotIndex, err)
					}
				}
				for _, c := range k.calls {
					if strings.Contains(strings.Join(c, " "), "wg set ") || strings.Contains(strings.Join(c, " "), "ip link set ") {
						t.Fatal(fmt.Sprint("unexpected write: ", c))
					}
				}
			})
		}
	}
}
