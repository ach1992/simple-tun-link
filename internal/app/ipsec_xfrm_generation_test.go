package app

import (
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type xfrmGenerationWitness struct{ local backend.LocalActivation }

func (w xfrmGenerationWitness) LocalActivation() backend.LocalActivation { return w.local }
func (xfrmGenerationWitness) ObservedResources() []domain.ResourceClaim  { return nil }

func TestConfiguredIPsecDeviceRequiresOriginalGeneration(t *testing.T) {
	link := stagedIPsecLink("lnk_35353535353535353535353535353535", "10.84.60.0/31")
	original := state.IPsecXFRMOperation{Intent: link, Phase: state.IPsecXFRMConfigured, IfIndex: 42, Nonce: "original"}
	snap := state.Snapshot{IPsecXFRMOperations: []state.IPsecXFRMOperation{original}}
	for _, tc := range []struct {
		name  string
		local backend.LocalActivation
		want  bool
	}{
		{"original", backend.LocalActivation{State: "up", IfIndex: 42}, true},
		{"replacement", backend.LocalActivation{State: "up", IfIndex: 43}, false},
		{"down", backend.LocalActivation{State: "down", IfIndex: 42}, false},
		{"missing", backend.LocalActivation{State: "absent"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := configuredIPsecDevice(snap, link, xfrmGenerationWitness{tc.local})
			if ok != tc.want || (ok && got != original) {
				t.Fatalf("unexpected generation admission: %v", ok)
			}
		})
	}
	snap.IPsecXFRMOperations[0].Phase = state.IPsecXFRMAliased
	if _, ok := configuredIPsecDevice(snap, link, xfrmGenerationWitness{backend.LocalActivation{State: "up", IfIndex: 42}}); ok {
		t.Fatal("incomplete creation accepted")
	}
}
