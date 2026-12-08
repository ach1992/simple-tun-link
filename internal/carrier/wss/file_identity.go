package wss

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/credentials"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"golang.org/x/sys/unix"
)

// CaptureFileIdentity reads exact private issuance files under descriptor
// verified owner-only directories, returning only SHA-256 fingerprints.
func CaptureFileIdentity(root string, link domain.Link) (state.WSSFileIdentity, error) {
	return captureFileIdentity(root, link, credentials.ReadPrivateFile)
}

func captureFileIdentity(root string, link domain.Link, read func(int, string) ([]byte, error)) (state.WSSFileIdentity, error) {
	if link.Backend != domain.BackendWireGuardWSS || link.ID.Validate() != nil {
		return state.WSSFileIdentity{}, fmt.Errorf("invalid WSS identity capture Link")
	}
	names, err := WSSRoleFiles(link)
	if err != nil {
		return state.WSSFileIdentity{}, err
	}
	var values [5]string
	err = withWSSMaterialDir(root, link, func(fd int) error {
		for i, name := range names {
			if name == "" {
				continue
			}
			raw, err := read(fd, name)
			if err != nil {
				return wssSelectedMaterialError(link, err)
			}
			value := sha256.Sum256(raw)
			clear(raw)
			values[i] = hex.EncodeToString(value[:])
		}
		return nil
	})
	if err != nil {
		return state.WSSFileIdentity{}, err
	}
	result := state.WSSFileIdentity{
		Certificate: values[0], TLSKey: values[1], TrustCA: values[2],
		Authorization: values[3], Restrictions: values[4],
	}
	if err := result.VerifyLink(link); err != nil {
		return state.WSSFileIdentity{}, err
	}
	return result, nil
}

// Shared protected roots are an integrity boundary, not a selected Link
// credential mismatch. Use the same pinned directory chain for semantic
// preflight, original fingerprints and authorization readback.
func withWSSMaterialDir(root string, link domain.Link, inspect func(int) error) error {
	if link.ID.Validate() != nil {
		return fmt.Errorf("invalid WSS material scope")
	}
	rootFD, err := credentials.OpenProtected(root, false)
	if err != nil {
		return wssSharedMaterialError(link, err)
	}
	defer unix.Close(rootFD)
	parentFD, err := credentials.OpenOwnedPrivateDir(rootFD, "wss", false)
	if err != nil {
		return wssSharedMaterialError(link, err)
	}
	defer unix.Close(parentFD)
	linkFD, err := credentials.OpenOwnedPrivateDir(parentFD, string(link.ID), false)
	var inspectErr error
	if err != nil {
		inspectErr = wssSelectedMaterialError(link, err)
	} else {
		defer unix.Close(linkFD)
		inspectErr = inspect(linkFD)
	}
	// Reattest the canonical shared parents even after a successful read,
	// or before attributing any rejection to just the selected Link.
	freshParent, err := credentials.ReopenSharedParent(root, "wss", rootFD, parentFD)
	if err != nil {
		return wssSharedMaterialError(link, errors.Join(inspectErr, err))
	}
	defer unix.Close(freshParent)
	if linkFD >= 0 {
		freshLink, err := credentials.OpenOwnedPrivateDir(freshParent, string(link.ID), false)
		if err != nil {
			return errors.Join(wssSelectedMaterialError(link, err), inspectErr)
		}
		defer unix.Close(freshLink)
		if err := credentials.VerifySameDirectory(linkFD, freshLink); err != nil {
			return errors.Join(wssSelectedMaterialError(link, err), inspectErr)
		}
	}
	return inspectErr
}

func wssSharedMaterialError(link domain.Link, err error) error {
	return stlerr.Wrap(stlerr.CodeState, "wss_identity", string(link.ID), "wireguard-wss", "shared WSS credential parent unverified", err)
}

func wssSelectedMaterialError(link domain.Link, err error) error {
	if errors.Is(err, credentials.ErrEntryConflict) {
		return stlerr.Wrap(stlerr.CodeConflict, "wss_identity", string(link.ID), "wireguard-wss",
			"selected original WSS credential is missing or differs; preserve the committed identity and material", err)
	}
	return stlerr.Wrap(stlerr.CodeState, "wss_identity", string(link.ID), "wireguard-wss", "WSS protected credential inspection scope unverified", err)
}

func WSSRoleFiles(link domain.Link) ([5]string, error) {
	switch link.WSS.Role {
	case "listen":
		return [5]string{"server-cert.pem", "server-key.pem", "client-ca.pem", "authorization-token", "restrictions.yaml"}, nil
	case "dial":
		return [5]string{"client-cert.pem", "client-key.pem", "server-ca.pem", "authorization-headers", ""}, nil
	default:
		return [5]string{}, errors.New("invalid WSS retirement role")
	}
}
