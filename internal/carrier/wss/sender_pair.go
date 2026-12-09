package wss

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func handoffHash(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

// VerifySenderPair compares the retained local WSS material with the original
// reciprocal peer offer. It reads only protected files, never provisions.
func VerifySenderPair(root string, link, receiver domain.Link, record state.LinkRecord, material map[string][]byte) error {
	peer := material
	ca, cert, key, auth := "server-ca.pem", "client-cert.pem", "client-key.pem", "authorization-headers"
	prefix := []byte("Authorization: Bearer ")
	if receiver.WSS.Role == "listen" {
		ca, cert, key, auth = "client-ca.pem", "server-cert.pem", "server-key.pem", "authorization-token"
		prefix = nil
	}
	raw := peer[auth]
	if len(raw) != len(prefix)+65 || !bytes.HasPrefix(raw, prefix) || raw[len(raw)-1] != '\n' {
		return fmt.Errorf("WSS peer authorization differs")
	}
	token := raw[len(prefix) : len(raw)-1]
	pair, err := tls.X509KeyPair(peer[cert], peer[key])
	block, rest := pem.Decode(peer[ca])
	if err != nil || len(pair.Certificate) != 1 || block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("WSS peer TLS identity invalid")
	}
	authority, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.CheckSignatureFrom(authority) != nil {
		return fmt.Errorf("WSS peer trust differs")
	}
	if record.Desired.ID == link.ID {
		files, err := CaptureFileIdentity(root, link)
		localAuth := append(bytes.Clone(token), '\n')
		defer clear(localAuth)
		if link.WSS.Role == "dial" {
			localAuth = append([]byte("Authorization: Bearer "), localAuth...)
			defer clear(localAuth)
		}
		if err != nil || files != record.WSSFiles || files.TrustCA != handoffHash(peer[ca]) || files.Authorization != handoffHash(localAuth) {
			return fmt.Errorf("WSS original credential identity differs")
		}
	} else {
		own, err := InspectCredentials(link, composition.CarrierForLink(link), root)
		if err != nil || own.TrustCASHA256 != handoffHash(peer[ca]) || own.AuthorizationSHA256 != handoffHash(token) {
			return fmt.Errorf("WSS staged pairing differs")
		}
	}

	return nil
}
