package app

import (
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestIPIPReservationConflictKeepsSpecificCause(t *testing.T) {
	c := resourceConflict{Wanted: domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "ipip/underlay/192.0.2.10/198.51.100.20"}, detail: "generic conflict"}
	err := stlerr.Public(c.rejection("lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	if err.Code != stlerr.CodeConflict || err.ReasonCode != "ipip_underlay_pair_occupied" || err.Backend != "ipip" || err.NextStep == "" {
		t.Fatal("IPIP reservation lost actionable pair conflict")
	}
	c.Wanted.Kind = domain.ResourceInterface
	if stlerr.Public(c.rejection("lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).ReasonCode == "ipip_underlay_pair_occupied" {
		t.Fatal("unrelated interface conflict misclassified")
	}
}
