package masquehost

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestSenderPairGeneratedMaterial(t *testing.T) {
	for _, public := range []bool{false, true} {
		for _, trust := range []string{"", domain.MASQUEServerTrustSystem} {
			for _, transport := range []string{"", domain.MASQUETransportH3} {
				t.Run(fmt.Sprintf("public=%t/trust=%s/transport=%s", public, trust, transport), func(t *testing.T) {
					l, d := generateTestLinks(t)
					l.MASQUE.PublicTLS, d.MASQUE.PublicTLS = public, public
					l.MASQUE.ServerTrust, d.MASQUE.ServerTrust = trust, trust
					l.MASQUE.Transport, d.MASQUE.Transport = transport, transport
					if transport == domain.MASQUETransportH3 {
						l.MASQUE.UDPPort, l.MASQUE.TCPPort = l.MASQUE.TCPPort, 0
						d.MASQUE.UDPPort, d.MASQUE.TCPPort = d.MASQUE.TCPPort, 0
					}
					root := t.TempDir()
					issue, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 7)
					if err != nil {
						t.Fatal(err)
					}
					defer issue.Clear()
					l, lf, err := BuildMaterial(root, l, issue)
					if err != nil {
						t.Fatal(err)
					}
					defer ClearFiles(lf)
					d, df, err := BuildMaterial(root, d, issue)
					if err != nil {
						t.Fatal(err)
					}
					defer ClearFiles(df)
					for _, link := range []domain.Link{l, d} {
						own, peer := lf, df
						if link.MASQUE.Role == "dial" {
							own, peer = df, lf
						}
						if err := verifySenderPairMaterial(link, own, peer); err != nil {
							t.Fatalf("generated reciprocal %s material rejected: %v", link.MASQUE.Role, err)
						}
					}
					// Even two individually valid generations must not be mistaken for
					// one another. The synthetic second issuance shares topology, not keys.
					other, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 7)
					if err != nil {
						t.Fatal(err)
					}
					defer other.Clear()
					_, otherDial, err := BuildMaterial(root, d, other)
					if err != nil {
						t.Fatal(err)
					}
					defer ClearFiles(otherDial)
					if err := verifySenderPairMaterial(l, lf, otherDial); err == nil {
						t.Fatal("accepted unrelated peer authentication material")
					}
					if trust != domain.MASQUEServerTrustSystem {
						// Isolate the trust mismatch while retaining the original bearer/SPKI.
						originalCA := df["server-ca.pem"]
						defer clear(originalCA)
						df["server-ca.pem"] = bytes.Clone(other.ServerCA)
						if err := verifySenderPairMaterial(l, lf, df); err == nil {
							t.Fatal("accepted unrelated server CA")
						}
					}
				})
			}
		}
	}
}
