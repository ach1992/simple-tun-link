package quichelper

import (
	"context"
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

func TestOriginalReloadDiagnosticRetainsAttemptAndRedactsCause(t *testing.T) {
	for _, stage := range []string{"preflight", "first-observation", "post-receipt"} {
		t.Run(stage, func(t *testing.T) {
			f := newOriginFixture(t)
			const secret = "PRIVATE-CAUSE-MUST-NOT-LEAK"
			cause := errors.Join(systemdunit.ErrDefinitionReloadUnverified, errors.New(secret))
			if stage == "preflight" {
				prior := f.ops.preflight
				f.ops.preflight = func(c context.Context, s unitSpec) (hostIdentity, error) {
					h, _ := prior(c, s)
					return h, cause
				}
			} else {
				prior := f.ops.observe
				calls := 0
				f.ops.observe = func(c context.Context, s unitSpec) (*processPin, error) {
					calls++
					if stage == "first-observation" || calls == 2 {
						return nil, cause
					}
					return prior(c, s)
				}
			}
			_, err := startAdmitted(context.Background(), f.root, f.plan, f.op, f.ops)
			if !errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) || strings.Contains(err.Error(), secret) {
				t.Fatal("missing or unsafe freshness diagnostic", err)
			}
			wantAttempt := stage != "preflight"
			if markerExists(t, f, false) != wantAttempt || markerExists(t, f, true) != (stage == "post-receipt") {
				t.Fatal("freshness failure changed durable quarantine evidence")
			}
			if wantAttempt {
				if _, err := startAdmitted(context.Background(), f.root, f.plan, f.op, f.ops); err == nil || f.starts != 1 {
					t.Fatal("original attempt was replayed")
				}
			} else if f.starts != 0 {
				t.Fatal("preflight failure dispatched a start")
			}
		})
	}
}
