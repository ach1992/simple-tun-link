package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Revision v1 binds public configuration and nonsecret owned generation
// identifiers. It never hashes private material, material digests, display
// names, or arbitrary file paths. It is not a credential or history proof.
func throughputLinkRevision(r state.LinkRecord) string {
	l := r.Desired
	l.DisplayName, l.Spoof.SourceFile = "", ""
	l.MASQUE.MaterialSHA256, l.Spoof.MaterialSHA256 = "", ""
	claims := append([]domain.ResourceClaim(nil), r.OwnedResources...)
	sort.Slice(claims, func(i, j int) bool {
		if claims[i].Kind != claims[j].Kind {
			return claims[i].Kind < claims[j].Kind
		}
		return claims[i].Key < claims[j].Key
	})
	projection := struct {
		Link                                                                 domain.Link
		Claims                                                               []domain.ResourceClaim
		Paused                                                               bool
		Superseded                                                           domain.LinkID
		WSSOrigin, WSSBoot, QUICOrigin, QUICMaterial, QUICBoot, MASQUEEffect string
		QUICIfIndex                                                          int
	}{l, claims, r.Paused, r.WSSSupersededBy, r.WSSOrigin, r.WSSKernelBootID,
		r.QUICGeneration.OriginNonce, r.QUICGeneration.MaterialNonce, r.QUICGeneration.KernelBootID, r.MASQUELastEffectNonce, r.QUICGeneration.WGIfIndex}
	raw, err := json.Marshal(projection)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "v1:" + hex.EncodeToString(sum[:])
}

func validThroughputRevision(v string) bool {
	if len(v) != 67 || v[:3] != "v1:" {
		return false
	}
	raw, err := hex.DecodeString(v[3:])
	return err == nil && hex.EncodeToString(raw) == v[3:]
}
