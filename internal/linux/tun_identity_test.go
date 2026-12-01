package linux

import "testing"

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
