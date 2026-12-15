package linux

import (
	"context"
	"testing"
)

func TestKernelFamilyConfigEvidence(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   bool
	}{
		{"CONFIG_L2TP=m", true}, {"# CONFIG_L2TP is not set", true}, {"CONFIG_L2TP=y", false},
		{"CONFIG_L2TP=m\nCONFIG_L2TP=y", false}, {"CONFIG_L2TP=m\nCONFIG_L2TP=m", false}, {"CONFIG_L2TP_IP=m", false}, {"", false},
	} {
		if got := nonBuiltinKernelFeature([]byte(tc.config), "CONFIG_L2TP"); got != tc.want {
			t.Errorf("%q: got %v", tc.config, got)
		}
	}
	for _, tc := range []struct {
		modules string
		want    bool
	}{
		{"", true}, {"ip_gre 16384 0 - Live 0x0\n", true}, {"l2tp_core 16384 0 - Live 0x0\n", false}, {"l2tp_core 16384 0 - Loading 0x0\n", false}, {"invalid", false},
	} {
		if got := moduleAbsentFromProc([]byte(tc.modules), "l2tp_core"); got != tc.want {
			t.Errorf("%q: got %v", tc.modules, got)
		}
	}
	if LocalKernelFamilyInactive(context.Background(), resourceRunner{}, "l2tp_core") {
		t.Fatal("runner without local evidence inferred vacancy")
	}
}
