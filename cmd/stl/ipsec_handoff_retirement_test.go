package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type menuIPsecAbsentDaemon struct{}

func (menuIPsecAbsentDaemon) Authorize(context.Context) error {
	return errors.New("fixture daemon stopped")
}
func (menuIPsecAbsentDaemon) VerifyDaemonAbsent(ctx context.Context) error { return ctx.Err() }

func TestIPsecRecoveredRemoveRetiresExactMenuOffer(t *testing.T) {
	for _, encap := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		for _, scenario := range []string{"ordinary", "reconcile", "substituted", "partial-unlink", "partial-substituted", "repeat-reappeared"} {
			t.Run(string(encap)+"/"+scenario, func(t *testing.T) {
				ctx := context.Background()
				root := filepath.Join(t.TempDir(), "state")
				id := domain.LinkID("lnk_abababababababababababababababab")
				link := domain.Link{ID: id, Backend: domain.BackendIPsec, Encapsulation: encap,
					Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.1"), Peer: netip.MustParseAddr("192.0.2.2")},
					Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.88.92.0/31"), Peer: netip.MustParsePrefix("10.88.92.1/31")}}
				profile, err := ipsec.NewProfile(link)
				if err != nil {
					t.Fatal(err)
				}
				keys, err := ipsec.NewPSKStore(root)
				if err != nil {
					t.Fatal(err)
				}
				secret := bytes.Repeat([]byte{0x42}, 32)
				defer clear(secret)
				if err = keys.PutNew(id, secret); err != nil {
					t.Fatal(err)
				}
				digest, err := keys.Digest(id)
				if err != nil {
					t.Fatal(err)
				}
				impl := &ipsec.OperationalBackend{OperationalOptions: ipsec.OperationalOptions{
					Admission: menuIPsecAbsentDaemon{}, Keys: keys,
					XFRM: ipsec.XFRMVacancyInspector{Runner: func(ctx context.Context, binary string, args ...string) ([]byte, error) {
						if binary != "ip" {
							t.Fatal("unexpected host executable")
						}
						switch strings.Join(args, " ") {
						case "-details -json link show", "-json xfrm policy", "-json xfrm state":
							return []byte("[]"), ctx.Err()
						default:
							t.Fatal("unexpected host mutation")
							return nil, errors.New("unexpected host command")
						}
					}},
				}}
				opts := &runtimeOptions{stateRoot: root, backends: []backend.Backend{impl}}
				st := state.NewFileStore(root)
				if err = st.Update(ctx, func(s *state.Snapshot) error {
					s.Upsert(state.LinkRecord{Desired: link, OwnedResources: profile.ResourceClaims()})
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				offer, err := pairing.NewQuickOffer(link, secret)
				if err != nil {
					t.Fatal(err)
				}
				defer offer.ClearRecipientCredential()
				raw, err := offer.EncodeSetupLink()
				if err != nil {
					t.Fatal(err)
				}
				path, err := prepareProtectedMenuHandoff(opts, id)
				if err != nil {
					t.Fatal(err)
				}
				if err = writeSensitiveHandoff(path, []byte(raw+"\n")); err != nil {
					t.Fatal(err)
				}
				if err = recordMenuHandoffOrigin(opts, id); err != nil {
					t.Fatal(err)
				}
				origin, err := menuHandoffOriginPath(opts, id)
				if err != nil {
					t.Fatal(err)
				}
				external := filepath.Join(root, "operator-owned.stl")
				if err = writeSensitiveHandoff(external, []byte(raw+"\n")); err != nil {
					t.Fatal(err)
				}
				unrelated := filepath.Join(filepath.Dir(path), "lnk_cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd.stl")
				if err = writeSensitiveHandoff(unrelated, []byte("unrelated\n")); err != nil {
					t.Fatal(err)
				}
				if scenario == "partial-unlink" || scenario == "partial-substituted" {
					// Simulate interruption after the receipt-bound first unlink.
					o, oi, err := readPrivateHandoffFileWithStat(path)
					if err != nil {
						t.Fatal(err)
					}
					m, mi, err := readPrivateHandoffFileWithStat(origin)
					if err != nil {
						t.Fatal(err)
					}
					proof := state.IPsecHandoffCleanup{Offer: protectedIPsecHandoffIdentity(o, oi), Origin: protectedIPsecHandoffIdentity(m, mi)}
					if err = st.Update(ctx, func(s *state.Snapshot) error {
						s.Delete(id)
						s.IPsecRemovalReceipts = append(s.IPsecRemovalReceipts, state.IPsecRemovalReceipt{LinkID: id, PSKSHA256: digest, Original: link, Retired: true, HandoffCleanup: proof})
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					if err = keys.RetireMatching(id, digest); err != nil {
						t.Fatal(err)
					}
					if err = os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if scenario == "partial-substituted" {
						if err = os.Rename(origin, origin+".original"); err != nil {
							t.Fatal(err)
						}
						if err = writeSensitiveHandoff(origin, []byte(m+"\n")); err != nil {
							t.Fatal(err)
						}
					}
				} else if scenario != "ordinary" {
					if err = st.Update(ctx, func(s *state.Snapshot) error {
						s.IPsecRemoveOperations = append(s.IPsecRemoveOperations, state.IPsecRemoveOperation{Intent: link, Nonce: strings.Repeat("b", 32), Phase: state.IPsecRemovePrepared})
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					if scenario == "substituted" {
						if err = os.Rename(path, path+".original"); err != nil {
							t.Fatal(err)
						}
						if err = writeSensitiveHandoff(path, []byte(raw+"\n")); err != nil {
							t.Fatal(err)
						}
					}
				}
				command := "reconcile-ipsec"
				if scenario == "ordinary" {
					command = "remove"
				}
				if strings.HasPrefix(scenario, "partial-") {
					command = "retire-ipsec"
				}
				run := func(cmd string) (int, []byte) {
					var out, stderr bytes.Buffer
					code := runWithRuntimeInput([]string{"link", cmd, string(id), "--confirm", string(id), "--json"}, strings.NewReader(""), &out, &stderr, opts)
					if stderr.Len() != 0 || strings.Contains(out.String(), raw) {
						t.Fatal("unexpected protected diagnostic")
					}
					return code, out.Bytes()
				}
				code, reply := run(command)
				wantFail := scenario == "substituted" || scenario == "partial-substituted"
				if (code != 0) != wantFail {
					t.Fatalf("unexpected result code=%d %s", code, reply)
				}
				if wantFail {
					var response lifecycleFailureResponse
					if json.Unmarshal(reply, &response) != nil || response.Error.ReasonCode != "ipsec_handoff_cleanup_incomplete" || response.PartialResult == nil || !response.PartialResult.Removed {
						t.Fatalf("missing explicit retry guidance: %s", reply)
					}
				}
				snap, err := st.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				rec, ok := snap.FindIPsecRemovalReceipt(id)
				if !ok || !rec.Retired || rec.Original != link || rec.HandoffCleanup.Complete == wantFail {
					t.Fatalf("invalid durable cleanup receipt: %+v", rec)
				}
				if _, ok = snap.Find(id); ok {
					t.Fatal("removed Link still committed")
				}
				if _, ok = snap.FindIPsecRemoveOperation(id); ok {
					t.Fatal("remove journal retained")
				}
				if err = keys.VerifyAbsent(id); err != nil {
					t.Fatal("PSK not retired")
				}
				if wantFail {
					keep := path
					if scenario == "partial-substituted" {
						keep = origin
					}
					if _, err = os.Lstat(keep); err != nil {
						t.Fatal("substituted file deleted")
					}
				} else {
					for _, file := range []string{path, origin} {
						if _, err = os.Lstat(file); !os.IsNotExist(err) {
							t.Fatal("owned handoff retained")
						}
					}
					if code, reply = run("retire-ipsec"); code != 0 {
						t.Fatalf("repeat failed %s", reply)
					}
					if scenario == "repeat-reappeared" {
						if err = writeSensitiveHandoff(path, []byte(raw+"\n")); err != nil {
							t.Fatal(err)
						}
						if code, _ = run("retire-ipsec"); code == 0 {
							t.Fatal("completed receipt adopted reappeared file")
						}
						if _, err = os.Lstat(path); err != nil {
							t.Fatal("reappeared file deleted")
						}
					}
				}
				if data, err := os.ReadFile(external); err != nil || string(data) != raw+"\n" {
					t.Fatal("operator copy modified")
				}
				if data, err := os.ReadFile(unrelated); err != nil || string(data) != "unrelated\n" {
					t.Fatal("unrelated file modified")
				}
			})
		}
	}
}
