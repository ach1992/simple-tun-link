package ipip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type receiverOfflineRoute struct{}

func (receiverOfflineRoute) Resolve(context.Context, netip.Addr) (linux.Route, error) {
	return linux.Route{}, errors.New("peer route temporarily unavailable")
}

func TestDiagnosticExactReceiveMapping(t *testing.T) {
	ctx := context.Background()
	for _, encap := range []domain.Encapsulation{domain.EncapFOU, domain.EncapGUE} {
		t.Run(string(encap), func(t *testing.T) {
			link := testLink()
			link.Encapsulation = encap
			link.IPIP.UDPPort = 65535
			name, _ := InterfaceName(link.ID)
			r, fw := &fakeRunner{link: link, name: name}, &fakeFirewall{}
			b := newTestBackend(t, r, fw, fakeCollisions{})
			req := core.Request{Operation: core.OperationEnsure, Link: link}
			obs, err := b.Inspect(ctx, link)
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
			if _, err := b.Apply(ctx, req, obs, p); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Verify(ctx, req); err != nil {
				t.Fatal(err)
			}
			if len(r.mappings) != 1 {
				t.Fatal("fixture has no exact receiver")
			}
			exact := r.mappings[0]
			sibling := exact
			sibling.Port, sibling.PeerPort = 12345, 12345
			original := r.state
			req.OwnedResources = p.Resources()
			for _, tc := range []struct {
				name        string
				mappings    []linux.FOUMapping
				unavailable bool
				reason      string
			}{
				{"exact", []linux.FOUMapping{exact}, false, ""},
				{"independent sibling", []linux.FOUMapping{exact, sibling}, false, ""},
				{"missing", nil, false, "fou_receive_mapping_missing"},
				{"sibling only", []linux.FOUMapping{sibling}, false, "fou_receive_mapping_missing"},
				{"wrong local", []linux.FOUMapping{mutateReceiver(exact, func(m *linux.FOUMapping) { m.Local = netip.MustParseAddr("192.0.2.99") })}, false, "fou_receive_mapping_conflict"},
				{"wrong peer", []linux.FOUMapping{mutateReceiver(exact, func(m *linux.FOUMapping) { m.Peer = netip.MustParseAddr("198.51.100.99") })}, false, "fou_receive_mapping_conflict"},
				{"wrong peer port", []linux.FOUMapping{mutateReceiver(exact, func(m *linux.FOUMapping) { m.PeerPort = 12346 })}, false, "fou_receive_mapping_conflict"},
				{"wrong device", []linux.FOUMapping{mutateReceiver(exact, func(m *linux.FOUMapping) { m.Device = "eth9" })}, false, "fou_receive_mapping_conflict"},
				{"wrong mode", []linux.FOUMapping{mutateReceiver(exact, func(m *linux.FOUMapping) {
					if m.Encapsulation == domain.EncapFOU {
						m.Encapsulation = domain.EncapGUE
						m.IPProto = 0
					} else {
						m.Encapsulation = domain.EncapFOU
						m.IPProto = ipipProtocol
					}
				})}, false, "fou_receive_mapping_conflict"},
				{"exact plus conflict", []linux.FOUMapping{exact, mutateReceiver(exact, func(m *linux.FOUMapping) { m.Device = "eth9" })}, false, "fou_receive_mapping_conflict"},
				{"unknown", nil, true, "fou_receive_mapping_unverified"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r.mappings = slices.Clone(tc.mappings)
					r.failFOUInventory = tc.unavailable
					r.commands = nil
					observed, err := b.DiagnosticState(ctx, link)
					if tc.reason == "" {
						if err != nil || observed.IfIndex != original.IfIndex {
							t.Fatalf("exact receiver not verified: %+v %v", observed, err)
						}
						if !observed.ReceiveMappingVerified {
							t.Fatal("missing positive receiver witness")
						}
					} else {
						if err == nil || stlerr.Public(err).ReasonCode != tc.reason || observed.IfIndex != 0 {
							t.Fatalf("incorrect receiver observation: %+v err=%v", observed, err)
						}
					}
					for _, command := range r.commands {
						if strings.Contains(command, " fou add ") || strings.Contains(command, " fou del ") || strings.Contains(command, " link set ") {
							t.Fatalf("diagnostic mutated runtime: %s", command)
						}
					}
					if !slices.Equal(r.mappings, tc.mappings) || !r.state.Up || r.state.IfIndex != original.IfIndex {
						t.Fatal("diagnostic changed existing Link or sibling")
					}
					if !tc.unavailable {
						// A missing receiver is not a missing/down administrative interface.
						a, err := b.ObserveLocalActivation(ctx, link, req.OwnedResources)
						if err != nil || a.State != "up" || a.IfIndex != original.IfIndex {
							t.Fatalf("admin state: %+v %v", a, err)
						}
						_, err = b.Verify(ctx, req)
						if tc.reason == "" && err != nil || tc.reason != "" && (err == nil || stlerr.Public(err).ReasonCode != tc.reason) {
							t.Fatalf("lifecycle verifier disagrees: %v", err)
						}
					}
				})
			}
			r.failFOUInventory = false
			r.mappings = []linux.FOUMapping{exact}
			b.routes = receiverOfflineRoute{}
			if d, err := b.DiagnosticState(ctx, link); err != nil || !d.ReceiveMappingVerified {
				t.Fatalf("offline local receiver proof failed: %+v %v", d, err)
			}
		})
	}
}

func mutateReceiver(m linux.FOUMapping, edit func(*linux.FOUMapping)) linux.FOUMapping {
	edit(&m)
	return m
}

func TestOptionalCounterAcquisitionRevalidatesRuntime(t *testing.T) {
	for _, mode := range []domain.Encapsulation{domain.EncapNative, domain.EncapFOU, domain.EncapGUE} {
		for _, scenario := range []string{"unavailable", "zero", "contradiction", "replaced", "required unavailable", "receiver missing", "canceled", "counter interrupted", "interrupted revalidation"} {
			if mode == domain.EncapNative && scenario == "receiver missing" {
				continue
			}
			t.Run(string(mode)+"/"+scenario, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				link := testLink()
				link.Encapsulation = mode
				if mode != domain.EncapNative {
					link.IPIP.UDPPort = 65535
				}
				name, _ := InterfaceName(link.ID)
				r, fw := &fakeRunner{link: link, name: name}, &fakeFirewall{}
				b := newTestBackend(t, r, fw, fakeCollisions{})
				req := core.Request{Operation: core.OperationEnsure, Link: link}
				obs, err := b.Inspect(ctx, link)
				if err != nil {
					t.Fatal(err)
				}
				p, err := b.Plan(ctx, req, obs)
				if err != nil {
					t.Fatal(err)
				}
				if err = b.Validate(ctx, req, obs, p); err != nil {
					t.Fatal(err)
				}
				if _, err = b.Apply(ctx, req, obs, p); err != nil {
					t.Fatal(err)
				}
				if _, err = b.Verify(ctx, req); err != nil {
					t.Fatal(err)
				}
				index := r.state.IfIndex
				r.counterRead = func() (linux.CommandResult, error) {
					switch scenario {
					case "zero", "contradiction":
						i := index
						if scenario == "contradiction" {
							i++
						}
						return linux.CommandResult{Stdout: []byte(fmt.Sprintf(`[{"ifindex":%d,"ifname":%q,"stats64":{"rx":{"packets":0},"tx":{"packets":0}}}]`, i, name))}, nil
					case "replaced":
						r.state.IfIndex++
					case "required unavailable":
						r.failCreateBefore = "-details -json link show type"
					case "receiver missing":
						r.mappings = nil
					case "canceled":
						cancel()
					case "counter interrupted":
						return linux.CommandResult{}, context.DeadlineExceeded
					case "interrupted revalidation":
						r.failCreateBefore = "-details -json link show type"
						r.requiredReadError = context.DeadlineExceeded
					}
					return linux.CommandResult{}, errors.New("injected supplementary statistics failure")
				}
				r.commands = nil
				got, err := b.DiagnosticState(ctx, link)
				switch scenario {
				case "unavailable", "zero":
					if err != nil || got.IfIndex != index || got.ReceiveMappingVerified != (mode != domain.EncapNative) {
						t.Fatalf("verified runtime discarded: %+v %v", got, err)
					}
					if scenario == "unavailable" && (got.RXPackets != nil || got.TXPackets != nil) {
						t.Fatal("invented statistics")
					}
					if scenario == "zero" && (got.RXPackets == nil || *got.RXPackets != 0 || got.TXPackets == nil || *got.TXPackets != 0) {
						t.Fatal("measured zero lost")
					}
				default:
					if err == nil || got.IfIndex != 0 {
						t.Fatalf("unverified runtime accepted: %+v %v", got, err)
					}
				}
				for _, cmd := range r.commands {
					if strings.Contains(cmd, " link set ") || strings.Contains(cmd, " fou add ") || strings.Contains(cmd, " fou del ") {
						t.Fatalf("unexpected effect %s", cmd)
					}
				}
			})
		}
	}
}
