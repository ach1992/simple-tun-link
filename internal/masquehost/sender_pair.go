package masquehost

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path/filepath"

	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

// VerifySenderPair reads the exact saved private generation without staging
// or running a service. Check the two endpoints' existing auth relationship,
// including legacy material where no original handoff digest is available.
func VerifySenderPair(root string, sender, receiver domain.Link, peer map[string][]byte) error {
	if err := VerifyStagedFiles(root, sender); err != nil {
		return err
	}
	if err := VerifyOfferMaterial(root, receiver, peer); err != nil {
		return err
	}
	h := &Host{root: root}
	dir, err := h.materialPath(sender.ID)
	if err != nil {
		return err
	}
	own := make(map[string][]byte)
	defer ClearFiles(own)
	for _, name := range materialNames(sender) {
		raw, err := trustedFile(filepath.Join(dir, name), 1<<20)
		if err != nil {
			return err
		}
		own[name] = raw
	}
	if materialDigest(own) != sender.MASQUE.MaterialSHA256 {
		return fmt.Errorf("MASQUE original material changed")
	}
	if err := verifySenderPairMaterial(sender, own, peer); err != nil {
		return err
	}
	return VerifyStagedFiles(root, sender)
}

// Both bundles have already passed their respective generation checks.
// This cross-check proves their reciprocal authentication relationship.
func verifySenderPairMaterial(sender domain.Link, own, peer map[string][]byte) error {
	listen, dial := own, peer
	if sender.MASQUE.Role == "dial" {
		listen, dial = peer, own
	}
	if sender.MASQUE.PublicTLS {
		if subtle.ConstantTimeCompare(listen["bearer-token"], dial["bearer-token"]) != 1 {
			return fmt.Errorf("MASQUE peer bearer differs")
		}
	} else {
		var cfg masque.ListenAgentConfig
		if json.Unmarshal(listen["agent.json"], &cfg) != nil {
			return fmt.Errorf("MASQUE peer listener identity invalid")
		}
		cert, err := senderPairCertificate(dial["client-cert.pem"])
		if err != nil || cfg.PeerSPKIBase64 != base64.StdEncoding.EncodeToString(cert.RawSubjectPublicKeyInfo) {
			return fmt.Errorf("MASQUE peer client identity differs")
		}
	}
	if sender.MASQUE.ServerTrust != domain.MASQUEServerTrustSystem {
		// Native issuance writes the server leaf followed by its CA, not a
		// single PEM certificate. Use the same TLS key-pair parser as the
		// provider's material validation, then verify the actual leaf against
		// the dialer's original trust anchor. Never change either bundle.
		identity, err := tls.X509KeyPair(listen["server-cert.pem"], listen["server-key.pem"])
		if err != nil {
			return fmt.Errorf("MASQUE peer server certificate/key invalid")
		}
		leaf, err := x509.ParseCertificate(identity.Certificate[0])
		if err != nil {
			return fmt.Errorf("MASQUE peer server leaf invalid")
		}
		ca, err := senderPairCertificate(dial["server-ca.pem"])
		if err != nil || leaf.CheckSignatureFrom(ca) != nil {
			return fmt.Errorf("MASQUE peer server trust differs")
		}
	}
	return nil
}

func senderPairCertificate(raw []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid paired certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}
