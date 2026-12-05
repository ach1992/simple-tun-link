package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
	"testing"
)

func TestLegacyProviderGolden(t *testing.T) {
	// Derived by executing the same fixture against immutable v0.1.40 (2f8262149d2e975ba020ca796365cea17e95f216).
	expected := map[domain.Backend][2]string{
		"gre":       {"v1:f7285b9da089cf263a1ce685c8dce1c860e36c19479bcd61e68c13633bacd158", "5ab5349672affa08d5ca976383a5119b99a83c18fbf761c9c73c324c78616a92"},
		"ipip":      {"v1:4aec9eea61d6f3bd0ee58d8c1f90f7b597d844b32ed912a1f725e66535ba8def", "13606d728280ffa353a62567cad33f162225c0a30247e5d4ad37eef28ff5d254"},
		"wireguard": {"v1:b39965fd380caa5d304a4c6daff2816c1d1ed3f96ff86320a31594f9a8a71bf4", "b0774ceb22faf57b0ab1e3278c5d14b7e61dcadd75265dd912f3fd093dfbf820"},
	}
	for _, kind := range []domain.Backend{domain.BackendGRE, domain.BackendIPIP, domain.BackendWireGuard} {
		l := fixtureReadLink("lnk_99999999999999999999999999999999", "10.80.40.0/31", "10.80.40.1/31", kind)
		var cred []byte
		if kind == domain.BackendWireGuard {
			a, err := wireguard.DecodePrivateKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x45}, 32)))
			if err != nil {
				t.Fatal(err)
			}
			b, err := wireguard.DecodePrivateKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x67}, 32)))
			if err != nil {
				t.Fatal(err)
			}
			ap, err := a.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			bp, err := b.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			l.Encapsulation = domain.EncapUDP
			l.WireGuard = domain.WireGuardOptions{LocalPublicKey: ap, PeerPublicKey: bp, ListenPort: 51871, PeerPort: 51872, LocalKeepalive: 25}
			cred = []byte(b.SecretWireValue())
		}
		offer, err := pairing.NewQuickOffer(l, cred)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := offer.EncodeSetupLink()
		if err != nil {
			t.Fatal(err)
		}
		// All values are deterministic, synthetic test material only.
		sum := sha256.Sum256([]byte(wire))
		if throughputLinkRevision(state.LinkRecord{Desired: l}) != expected[kind][0] || hex.EncodeToString(sum[:]) != expected[kind][1] {
			t.Fatalf("legacy default contract changed for %s", kind)
		}
	}
}
