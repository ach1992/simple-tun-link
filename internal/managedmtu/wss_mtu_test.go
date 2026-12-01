package managedmtu

import (
	"context"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

func TestManagedWSSMTUUsesLoopbackAndExactOwner(t *testing.T) {
	_, m, r, l, claims := quicMTUFixture(t)
	l.Backend = domain.BackendWireGuardWSS
	l.QUIC = domain.QUICOptions{}
	const nonce = "11111111111111111111111111111111"
	ctx, err := backend.WithWSSOrigin(context.Background(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	entry := r.ifaces[claims[0].Key]
	entry.IfAlias, err = linux.WSSOwnerTag(l.ID, nonce)
	if err != nil {
		t.Fatal(err)
	}
	r.ifaces[claims[0].Key] = entry
	r.ifaces["lo"] = mtuInterface{IfIndex: 1, IfName: "lo", MTU: 65536}
	// TCP segmentation must not impose the physical Ethernet MTU on WG.
	for _, tc := range []struct{ requested, loopback, want int }{
		{2000, 65536, 2000},
		{65472, 65536, 65472},
		{65473, 65536, 0},
		{1400, 1400, 0},
		{1280, 1400, 1280},
	} {
		l.MTU = domain.MTUPolicy{Mode: domain.MTUManual, Bytes: tc.requested}
		lo := r.ifaces["lo"]
		lo.MTU = tc.loopback
		r.ifaces["lo"] = lo
		undo, changed, err := m.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: l}, false, claims, entry.IfIndex)
		if tc.want == 0 {
			if err == nil || changed || undo != nil {
				t.Fatalf("invalid capacity admitted: %+v: %v", tc, err)
			}
			continue
		}
		if err != nil || !changed || r.ifaces[claims[0].Key].MTU != tc.want {
			t.Fatalf("apply %+v: %v", tc, err)
		}
		if err := undo(ctx); err != nil {
			t.Fatal(err)
		}
	}
	l.MTU = domain.MTUPolicy{Mode: domain.MTUAuto}
	if _, changed, err := m.Apply(context.Background(), backend.Request{Operation: backend.OperationEnsure, Link: l}, false, claims, entry.IfIndex); err == nil || changed {
		t.Fatal("unverified WSS owner accepted")
	}
	if _, changed, err := m.Apply(ctx, backend.Request{Operation: backend.OperationEnsure, Link: l}, false, claims, entry.IfIndex+1); err == nil || changed {
		t.Fatal("replacement index accepted")
	}
}
