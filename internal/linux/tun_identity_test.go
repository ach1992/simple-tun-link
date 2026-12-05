package linux

import (
	"net"
	"testing"
)

func TestTunFDInfoMustNameExactInterface(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"pos:\t0\nflags:\t04002\niff:\tstlm0123456789a\n", true},
		{"iff:\tstlm0123456789b\n", false},
		{"iff:\tstlm0123456789a\niff:\tstlm0123456789a\n", false},
		{"pos:\t0\n", false},
	} {
		if got := TUNFDInfoMatches([]byte(tc.raw), "stlm0123456789a"); got != tc.ok {
			t.Fatalf("fdinfo match %v != %v", got, tc.ok)
		}
	}
}

func TestTUNInterfaceGenerationEvidence(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		index  int
		reason string
	}{
		{iface.Name, iface.Index, ""},
		{iface.Name, 0, "interface_generation_changed"},
		{"interface-name-beyond-linux-ifnamsiz", iface.Index, "interface_lookup_unavailable"},
	} {
		reason, err := verifyTUNInterfaceGeneration(tc.name, tc.index)
		if reason != tc.reason || (err != nil) != (tc.reason != "") {
			t.Fatalf("interface generation evidence: want %q, got %q (err=%v)", tc.reason, reason, err)
		}
	}
}
