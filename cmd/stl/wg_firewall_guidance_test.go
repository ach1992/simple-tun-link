package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestManagedWGFirewallAdmissionGuidance(t *testing.T) {
	id := domain.LinkID("lnk_0123456789abcdef0123456789abcdef")
	evidence := stlerr.OperationEvidence{Stage: "validate", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required", CredentialProvision: "attempted"}
	for _, backend := range []domain.Backend{domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC} {
		for _, reason := range []string{"wg_firewall_pre_guard_conflict", "wg_firewall_inventory_unverified"} {
			t.Run(string(backend)+"/"+reason, func(t *testing.T) {
				observed := stlerr.Wrap(stlerr.CodeValidate, "ensure", string(id), string(backend), "safe firewall observation", fmt.Errorf("SECRET_FOREIGN_RULE"))
				observed.ReasonCode = reason
				observed.NextStep = "Inspect firewall ownership."
				failure := stlerr.WithEvidence(observed, evidence)
				for _, machine := range []bool{false, true} {
					var out, errOut bytes.Buffer
					var rc int
					if backend == domain.BackendWireGuardWSS {
						rc = wssActivationFailure("import-wss", machine, id, app.Result{}, failure, "failed", &out, &errOut)
					} else {
						rc = quicActivationFailure("import-quic", machine, id, app.Result{}, failure, "failed", &out, &errOut)
					}
					combined := out.String() + errOut.String()
					if rc != 1 || strings.Contains(combined, "SECRET_FOREIGN_RULE") || !strings.Contains(combined, reason) || !strings.Contains(combined, "protected key write was also attempted") {
						t.Fatalf("unexpected response: %d %s", rc, combined)
					}
					if machine {
						var response lifecycleFailureResponse
						if err := json.Unmarshal(out.Bytes(), &response); err != nil {
							t.Fatal(err)
						}
						if response.Error == nil || response.Error.Evidence == nil || *response.Error.Evidence != evidence || response.Error.Detail != "safe firewall observation" {
							t.Fatal("missing safe typed evidence")
						}
					}
				}
			})
		}
	}
}
