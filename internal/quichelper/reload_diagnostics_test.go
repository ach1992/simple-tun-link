package quichelper

import (
	"errors"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

func TestReloadAmbiguityNeverAuthorizesQUICUnitOrConcealsMismatch(t *testing.T) {
	original := testUnitSpec(t)
	managed := managedTestSpec(t)
	cases := []struct {
		name   string
		values map[string]string
		verify func(map[string]string) error
	}{
		{"original", runningProperties(original), func(v map[string]string) error { return verifyUnitProperties(v, original) }},
		{"managed", managedRunningProperties(managed), func(v map[string]string) error { return verifyManagedUnitProperties(v, managed, true) }},
		{"vacant", vacantProperties(original), func(v map[string]string) error { return verifyUnitVacant(v, original) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.verify(tc.values); err != nil {
				t.Fatal(err)
			}
			tc.values["NeedDaemonReload"] = "yes"
			if err := tc.verify(tc.values); !errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
				t.Fatal("reload ambiguity not distinguished", err)
			}
			for _, bad := range []string{"", "unknown"} {
				tc.values["NeedDaemonReload"] = bad
				if err := tc.verify(tc.values); err == nil || errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
					t.Fatal("incomplete flag treated as known pending reload", err)
				}
			}
			tc.values["NeedDaemonReload"] = "yes"
			tc.values["Names"] = "foreign.service"
			if err := tc.verify(tc.values); err == nil || errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
				t.Fatal("actual identity mismatch obscured", err)
			}
		})
	}
}

func TestReloadDiagnosticPreservesMachineCodeAndUncertainEffects(t *testing.T) {
	for _, changed := range []bool{false, true} {
		cause := error(systemdunit.ErrDefinitionReloadUnverified)
		if changed {
			cause = errors.Join(core.ErrIndeterminateHostEffect, cause)
		}
		err := managedError(domain.Link{ID: fixtureID}, "helper_inspect", "unit_unverified", "managed QUIC unit or process identity could not be verified", cause, changed)
		public := stlerr.Public(err)
		want := "not_attempted"
		if changed {
			want = "outcome_uncertain"
		}
		if public.ReasonCode != "quic_unit_unverified" || public.Evidence == nil || public.Evidence.HostMutation != want ||
			!strings.Contains(public.Detail, "freshness is unverified") ||
			!strings.Contains(public.NextStep, "pending STL operation") ||
			!errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) ||
			errors.Is(err, core.ErrIndeterminateHostEffect) != changed {
			t.Fatalf("incorrect diagnostic/effect evidence: %+v", public)
		}
	}
}
