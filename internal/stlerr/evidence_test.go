package stlerr

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestInitiatingEvidenceSurvivesRollbackAndRedactsCauses(t *testing.T) {
	secret := errors.New("secret initiating command output")
	initial := WithInitiatingFailure(secret, "l2tp_address_write", "errno_17")
	initial = WithInitiatingFailure(initial, "outer_boundary", "fallback")
	rollback := errors.New("secret rollback output")
	wrapped := Wrap(CodeRollback, "ensure", "id", "l2tpv3", "rollback incomplete", errors.Join(initial, rollback))
	result := WithEvidence(wrapped, OperationEvidence{Stage: "apply", Rollback: "incomplete"})
	evidence := EvidenceOf(result)
	if evidence == nil || evidence.InitiatingStage != "l2tp_address_write" || evidence.InitiatingReason != "errno_17" ||
		evidence.Rollback != "incomplete" || !errors.Is(result, secret) || !errors.Is(result, rollback) {
		t.Fatalf("lost original or rollback evidence: %+v", evidence)
	}
	raw, err := json.Marshal(Public(result))
	if err != nil || strings.Contains(string(raw), "secret") || strings.Contains(result.Error(), "secret") {
		t.Fatal("raw diagnostic leaked")
	}
}
