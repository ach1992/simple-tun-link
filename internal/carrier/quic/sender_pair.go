package quic

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/credentials"
	"golang.org/x/sys/unix"
)

// VerifySenderPeer checks the original reciprocal trust relationship. QUIC
// issues separate client and server CAs; equality of their PEM is incorrect.
func VerifySenderPeer(root string, local, peer Plan, files map[string][]byte) error {
	if _, err := validateRoleMaterial(peer, files); err != nil {
		return err
	}
	ownNames, err := roleFiles(local.Role)
	if err != nil {
		return err
	}
	peerNames, err := roleFiles(peer.Role)
	if err != nil || local.Role == peer.Role || local.LinkID != peer.LinkID {
		return fmt.Errorf("invalid QUIC peer role")
	}
	fd, err := openRoleDir(root, local.LinkID, false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ownCA, err := credentials.ReadPrivateFile(fd, ownNames[2])
	if err != nil {
		return err
	}
	defer clear(ownCA)
	ownCert, err := credentials.ReadPrivateFile(fd, ownNames[0])
	if err != nil {
		return err
	}
	defer clear(ownCert)
	ownKey, err := credentials.ReadPrivateFile(fd, ownNames[1])
	if err != nil {
		return err
	}
	defer clear(ownKey)
	verify := func(cert, key, ca []byte) error {
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil || len(pair.Certificate) != 1 {
			return fmt.Errorf("invalid paired QUIC leaf")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return err
		}
		issuer, err := parseSingleCA(ca)
		if err != nil || leaf.CheckSignatureFrom(issuer) != nil {
			return fmt.Errorf("QUIC reciprocal trust differs")
		}
		return nil
	}
	if err := verify(files[peerNames[0]], files[peerNames[1]], ownCA); err != nil {
		return err
	}
	return verify(ownCert, ownKey, files[peerNames[2]])
}
