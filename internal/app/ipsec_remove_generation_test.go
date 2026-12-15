package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type stoppedGenerationDaemon struct{}

func (stoppedGenerationDaemon) Authorize(context.Context) error {
	return errors.New("fixture daemon stopped")
}
func (stoppedGenerationDaemon) VerifyDaemonAbsent(ctx context.Context) error { return ctx.Err() }

func TestEngineIPsecEarlyRemoveBootRecovery(t *testing.T) {
	const oldBoot = "11111111-2222-4333-8444-555555555555"
	const newBoot = "22222222-3333-4444-8555-666666666666"
	for _, encap := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		for _, scenario := range []string{"old-boot", "current-boot", "legacy", "foreign-alias", "unknown-boot"} {
			t.Run(string(encap)+"/"+scenario, func(t *testing.T) {
				ctx := context.Background()
				root := filepath.Join(t.TempDir(), "owner")
				keys, err := ipsec.NewPSKStore(root)
				if err != nil {
					t.Fatal(err)
				}
				link := stagedIPsecLink("lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "10.84.52.0/31")
				link.Encapsulation = encap
				if err = keys.PutNew(link.ID, []byte(strings.Repeat("x", 32))); err != nil {
					t.Fatal(err)
				}
				digest, err := keys.Digest(link.ID)
				if err != nil {
					t.Fatal(err)
				}
				p, err := ipsec.NewProfile(link)
				if err != nil {
					t.Fatal(err)
				}
				foreign := scenario == "foreign-alias"
				boot := newBoot
				if scenario == "current-boot" {
					boot = oldBoot
				}
				if scenario == "unknown-boot" {
					boot = ""
				}
				impl := &ipsec.OperationalBackend{OperationalOptions: ipsec.OperationalOptions{
					Admission: stoppedGenerationDaemon{}, Keys: keys,
					XFRM: ipsec.XFRMVacancyInspector{Runner: func(ctx context.Context, binary string, args ...string) ([]byte, error) {
						if binary != "ip" {
							return nil, errors.New("unexpected tool")
						}
						switch strings.Join(args, " ") {
						case "-details -json link show":
							if foreign {
								return []byte(fmt.Sprintf(`[{"ifname":"renamed","ifalias":"stl:%s"}]`, link.ID)), nil
							}
							return []byte(`[{"ifname":"unrelated","ifalias":"other"}]`), nil
						case "-json xfrm policy", "-json xfrm state":
							return []byte("[]"), nil
						default:
							return nil, errors.New("unexpected mutation")
						}
					}},
				}}
				reg, err := backend.NewRegistry(impl)
				if err != nil {
					t.Fatal(err)
				}
				st := state.NewFileStore(root)
				journal := state.IPsecRemoveOperation{Intent: link, Nonce: strings.Repeat("a", 32), Phase: state.IPsecRemoveIssuingTerminate, IfIndex: 42, KernelBootID: oldBoot, KernelBootSource: hostidentity.VerifiedHostBootSourceV1}
				if scenario == "legacy" {
					journal.KernelBootID = ""
					journal.KernelBootSource = ""
				}
				sibling := state.LinkRecord{Desired: stagedIPsecLink("lnk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "10.84.54.0/31")}
				if err = st.Update(ctx, func(s *state.Snapshot) error {
					s.Upsert(state.LinkRecord{Desired: link, OwnedResources: p.ResourceClaims()})
					s.Upsert(sibling)
					s.IPsecRemoveOperations = append(s.IPsecRemoveOperations, journal)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				e, err := New(reg, st, state.NewLockManager(root))
				if err != nil {
					t.Fatal(err)
				}
				e.kernelBootID = func() (string, error) { return boot, nil }
				result, err := e.ReconcileIPsec(ctx, link.ID)
				if scenario != "old-boot" {
					if err == nil || result.Removed {
						t.Fatal("unproven removal committed")
					}
					after, readErr := st.Load(ctx)
					if readErr != nil {
						t.Fatal(readErr)
					}
					rec, ok := after.FindIPsecRemoveOperation(link.ID)
					if !ok || rec.Phase != journal.Phase {
						t.Fatal("early journal lost")
					}
					if _, ok := after.Find(link.ID); !ok {
						t.Fatal("committed Link lost")
					}
					if d, err := keys.Digest(link.ID); err != nil || d != digest {
						t.Fatal("key changed")
					}
					if scenario == "legacy" {
						if !rec.LegacyBootArmed || rec.KernelBootID != newBoot || rec.KernelBootSource != hostidentity.VerifiedHostBootSourceV1 {
							t.Fatal("legacy checkpoint not armed")
						}
						if _, err = e.ReconcileIPsec(ctx, link.ID); err == nil {
							t.Fatal("legacy same boot accepted")
						}
						boot = "33333333-4444-4555-8666-777777777777"
					} else {
						if rec != journal {
							t.Fatal("journal altered without authority")
						}
						if scenario == "unknown-boot" {
							boot = newBoot
						}
						if scenario == "current-boot" {
							boot = newBoot
						}
						if scenario == "foreign-alias" {
							foreign = false
						}
					}
					result, err = e.ReconcileIPsec(ctx, link.ID)
				}
				if err != nil || !result.Removed {
					t.Fatalf("recovery failed: %v", err)
				}
				after, err := st.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				receipt, ok := after.FindIPsecRemovalReceipt(link.ID)
				if !ok || !receipt.Retired || receipt.PSKSHA256 != digest || receipt.Original != link {
					t.Fatal("wrong exact removal receipt")
				}
				if _, ok = after.FindIPsecRemoveOperation(link.ID); ok {
					t.Fatal("journal not consumed")
				}
				if rec, ok := after.Find(sibling.Desired.ID); !ok || rec.Desired != sibling.Desired {
					t.Fatal("unrelated Link changed")
				}
				if err = keys.VerifyAbsent(link.ID); err != nil {
					t.Fatal("key retirement incomplete", err)
				}
			})
		}
	}
}
