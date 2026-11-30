package ipsec

import (
	"context"
	"fmt"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestIPsecLocalActivationPlans(t *testing.T) {
	for _, encap := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		t.Run(string(encap), func(t *testing.T) {
			ctx := context.Background()
			link := testIPsecLink(t, encap)
			profile, err := NewProfile(link)
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := makePSKStore(t)
			if err := keys.PutNew(link.ID, []byte("0123456789abcdef0123456789abcdef")); err != nil {
				t.Fatal(err)
			}
			alias, _ := domain.OwnerTag(link.ID)
			xfrm := goodXFRMFixture()
			b := &OperationalBackend{OperationalOptions: OperationalOptions{Keys: keys, XFRM: XFRMVacancyInspector{Runner: xfrm.Run}}}
			owned := operationalObservation{Profile: profile, Connection: true, Shared: true,
				Iface: xfrmLink{Exists: true, Index: 42, ID: profile.InterfaceID, Alias: alias, Up: true, HasAddress: true}}
			down := owned
			down.Iface.Up = false
			absent := operationalObservation{Profile: profile}
			foreign := down
			foreign.Iface.Alias = "foreign"
			partial := owned
			partial.Shared = false
			cases := []struct {
				name                                                                   string
				op                                                                     core.Operation
				observation                                                            operationalObservation
				restart, resume, noPrior, noClaims, deny, change, create, load, remove bool
			}{
				{name: "pause", op: core.OperationPause, observation: owned, change: true},
				{name: "pause-repeat", op: core.OperationPause, observation: down},
				{name: "pause-absent", op: core.OperationPause, observation: absent},
				{name: "pause-foreign", op: core.OperationPause, observation: foreign, deny: true},
				{name: "pause-partial", op: core.OperationPause, observation: partial, deny: true},
				{name: "pause-no-owner", op: core.OperationPause, observation: owned, noPrior: true, deny: true},
				{name: "pause-no-claims", op: core.OperationPause, observation: owned, noClaims: true, deny: true},
				{name: "resume", op: core.OperationEnsure, observation: down, resume: true, change: true},
				{name: "resume-repeat", op: core.OperationEnsure, observation: owned, resume: true},
				{name: "resume-after-reboot", op: core.OperationEnsure, observation: absent, resume: true, create: true, load: true},
				{name: "restart", op: core.OperationEnsure, observation: owned, restart: true, change: true},
				{name: "restart-down", op: core.OperationEnsure, observation: down, restart: true, change: true},
				{name: "repair-down", op: core.OperationEnsure, observation: down, change: true},
				{name: "resume-foreign", op: core.OperationEnsure, observation: foreign, resume: true, deny: true},
				{name: "resume-no-claims", op: core.OperationEnsure, observation: down, resume: true, noClaims: true, deny: true},
				{name: "remove-paused", op: core.OperationRemove, observation: down, remove: true},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					req := core.Request{Operation: tc.op, Link: link, Prior: &link, OwnedResources: profile.ResourceClaims(), RestartLocal: tc.restart, ResumePaused: tc.resume}
					if tc.noPrior {
						req.Prior = nil
					}
					if tc.noClaims {
						req.OwnedResources = nil
					}
					plan, err := b.Plan(ctx, req, tc.observation)
					if tc.deny {
						if err == nil {
							t.Fatal("unverified local identity accepted")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					got := plan.(operationalPlan)
					if got.ActivationChange != tc.change || got.Create != tc.create || got.Load != tc.load || got.Remove != tc.remove ||
						got.Empty() == (tc.change || tc.create || tc.load || tc.remove) {
						t.Fatalf("unexpected plan effects: %+v", got)
					}
					if got.ActivationBefore.State != "" && got.ActivationBefore != tc.observation.LocalActivation() {
						t.Fatal("plan did not retain original index/admin state")
					}
					if got.ActivationBefore.IfIndex > 0 {
						replaced := tc.observation
						replaced.Iface.Index++
						if got.VerifyAppliedObservation(replaced) == nil {
							t.Fatal("replacement accepted")
						}
					}
				})
			}
			xfrm.rows["ip -json xfrm policy"] = []byte(fmt.Sprintf(`[{"if_id":%d}]`, profile.InterfaceID))
			req := core.Request{Operation: core.OperationPause, Link: link, Prior: &link, OwnedResources: profile.ResourceClaims()}
			if _, err := b.Plan(ctx, req, absent); err == nil {
				t.Fatal("orphan XFRM policy accepted as vacant")
			}
		})
	}
}
