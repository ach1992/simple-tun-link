package masquehost

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"golang.org/x/sys/unix"
)

// BuildMaterial is pure pairing/planning: no service, State, filesystem or
// firewall changes. It returns exact fixed-name, protected per-Link files.
// Each endpoint gets only its own TLS private key; never a peer private key.
func BuildMaterial(root string, link domain.Link, pair masque.PairMaterial) (domain.Link, map[string][]byte, error) {
	if link.MASQUE.MTUTuning != (domain.MASQUEMTUTuning{}) {
		return domain.Link{}, nil, fmt.Errorf("MASQUE local MTU tuning cannot issue original material")
	}
	if link.ID.Validate() != nil || link.Backend != domain.BackendMASQUE ||
		(link.MASQUE.Role != "dial" && link.MASQUE.Role != "listen") ||
		pair.ClientSPKIBase64 == "" || len(pair.ServerCA) == 0 ||
		len(pair.ServerCertificate) == 0 || len(pair.ClientCertificate) == 0 {
		return link, nil, errors.New("MASQUE pairing material or role invalid")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return link, nil, errors.New("MASQUE material target root must be canonical")
	}
	// Validate the chosen request-authorization material before copying
	// any private TLS bytes into a new buffer on error paths.
	if link.MASQUE.PublicTLS && !masque.ValidBearerToken(pair.BearerToken) {
		return link, nil, errors.New("MASQUE request bearer material invalid")
	}
	dir := filepath.Join(root, materialDir, string(link.ID))
	name, err := masque.AgentInterfaceName(link.ID)
	if err != nil {
		return link, nil, err
	}
	mtu := link.MASQUEMaterialMTU()
	files := make(map[string][]byte)
	switch link.MASQUE.Role {
	case "listen":
		cfg := masque.ListenAgentConfig{
			SchemaVersion: 1, LinkID: link.ID, Interface: name, Transport: link.MASQUE.Transport,
			PrivateIPv4: link.Addresses.Local.Addr().String(),
			PeerIPv4:    link.Addresses.Peer.Addr().String(),
			MTU:         mtu, ListenAddress: net.JoinHostPort(link.Underlay.Local.String(), strconv.Itoa(int(link.MASQUE.Port()))),
			TLSServerName:  link.MASQUE.TLSServerName,
			ServerCertFile: filepath.Join(dir, "server-cert.pem"),
			ServerKeyFile:  filepath.Join(dir, "server-key.pem"),
			PeerSPKIBase64: pair.ClientSPKIBase64,
		}
		if link.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem {
			cfg.SystemTrust = true
			cfg.ServerCertFile, cfg.ServerKeyFile = "", ""
		} else {
			files["server-cert.pem"] = bytes.Clone(pair.ServerCertificate)
			files["server-key.pem"] = bytes.Clone(pair.ServerPrivateKey)
		}
		if link.MASQUE.PublicTLS {
			cfg.PublicTLS = true
			cfg.PeerSPKIBase64 = ""
			cfg.BearerFile = filepath.Join(dir, "bearer-token")
			files["bearer-token"] = bytes.Clone(pair.BearerToken)
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			return link, nil, err
		}
		files["agent.json"] = raw
	case "dial":
		cfg := masque.DialAgentConfig{
			SchemaVersion: 1, LinkID: link.ID, Interface: name, Transport: link.MASQUE.Transport,
			PrivateIPv4: link.Addresses.Local.Addr().String(),
			PeerIPv4:    link.Addresses.Peer.Addr().String(),
			MTU:         mtu, Address: net.JoinHostPort(link.Underlay.Peer.String(), strconv.Itoa(int(link.MASQUE.Port()))),
			ServerName:     link.MASQUE.TLSServerName,
			CACertFile:     filepath.Join(dir, "server-ca.pem"),
			ClientCertFile: filepath.Join(dir, "client-cert.pem"),
			ClientKeyFile:  filepath.Join(dir, "client-key.pem"),
		}
		if link.MASQUE.TransportName() == domain.MASQUETransportH3 {
			cfg.LocalUnderlay = link.Underlay.Local.String()
		}
		if link.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem {
			cfg.SystemTrust = true
			cfg.CACertFile = ""
		} else {
			files["server-ca.pem"] = bytes.Clone(pair.ServerCA)
		}
		if link.MASQUE.PublicTLS {
			cfg.PublicTLS = true
			cfg.ClientCertFile = ""
			cfg.ClientKeyFile = ""
			cfg.BearerFile = filepath.Join(dir, "bearer-token")
			files["bearer-token"] = bytes.Clone(pair.BearerToken)
		} else {
			files["client-cert.pem"] = bytes.Clone(pair.ClientCertificate)
			files["client-key.pem"] = bytes.Clone(pair.ClientPrivateKey)
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			return link, nil, err
		}
		files["agent.json"] = raw
	}
	link.MASQUE.MaterialSHA256 = materialDigest(files)
	if err = link.Validate(); err != nil {
		ClearFiles(files)
		return link, nil, err
	}
	return link, files, nil
}

// materialDigest is the exact protected generation identity, not a digest of
// renewable external certificate contents. Local references are hashed once.
func materialDigest(files map[string][]byte) string {
	hasher := sha256.New()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		writeMaterialHash(hasher, name, files[name])
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// BindLocalListenerOptions finalizes local listener options after
// the operator has verified the original handoff. It is pure: only the exact
// local protected config changes, never the externally managed certificate or web origin.
func BindLocalListenerOptions(root string, link domain.Link, files map[string][]byte, cert, key, origin string) (domain.Link, error) {
	if link.MASQUE.Role != "listen" {
		return link, errors.New("MASQUE local listener options require the listener role")
	}
	if origin != "" {
		if !link.MASQUE.PublicTLS || link.MASQUE.TransportName() != domain.MASQUETransportH3 {
			return link, errors.New("web origin requires public TLS HTTP/3")
		}
		if err := masque.ValidateWebOrigin(origin); err != nil {
			return link, err
		}
	}

	if err := VerifyOfferMaterial(root, link, files); err != nil {
		return link, err
	}
	if link.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem {
		if err := masque.ValidateManagedCertificatePaths(cert, key); err != nil {
			return link, err
		}
	} else if cert != "" || key != "" {
		return link, errors.New("managed certificate references require system trust")
	}
	var cfg masque.ListenAgentConfig
	if err := json.Unmarshal(files["agent.json"], &cfg); err != nil {
		return link, errors.New("invalid MASQUE unbound listener template")
	}
	if cfg.SystemTrust {
		cfg.ServerCertFile, cfg.ServerKeyFile = cert, key
	}
	cfg.WebOrigin = origin
	raw, err := json.Marshal(cfg)
	if err != nil {
		return link, err
	}
	// Validate before replacing the caller's original template.
	bound := make(map[string][]byte, len(files))
	for name, data := range files {
		bound[name] = data
	}
	bound["agent.json"] = raw
	desired := link
	desired.MASQUE.MaterialSHA256 = materialDigest(bound)
	if err := VerifyMaterialBundle(root, desired, bound); err != nil {
		clear(raw)
		return link, err
	}
	clear(files["agent.json"])
	files["agent.json"] = raw
	return desired, nil
}

func ClearFiles(files map[string][]byte) {
	for name, raw := range files {
		clear(raw)
		delete(files, name)
	}
}

// VerifyMaterialBundle rejects altered/truncated private handoffs before any
// protected filesystem publication, instead of leaving a partially staged
// credential generation that the Engine cannot safely activate.
func VerifyMaterialBundle(root string, link domain.Link, files map[string][]byte) error {
	return verifyMaterialBundle(root, link, files, false)
}

// VerifyOfferMaterial never permits a peer to choose a local certificate
// path, even if the caller supplies the corresponding handoff hash.
func VerifyOfferMaterial(root string, link domain.Link, files map[string][]byte) error {
	if link.MASQUE.MTUTuning != (domain.MASQUEMTUTuning{}) {
		return fmt.Errorf("MASQUE local MTU tuning is not transferable")
	}
	return verifyMaterialBundle(root, link, files, true)
}

func verifyMaterialBundle(root string, link domain.Link, files map[string][]byte, offer bool) error {
	if link.Backend != domain.BackendMASQUE || link.Validate() != nil ||
		!filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return errors.New("MASQUE imported Link/material root invalid")
	}
	names := materialNames(link)
	if len(names) != len(files) {
		return errors.New("MASQUE private material contains an unexpected file set")
	}
	hasher := sha256.New()
	for _, name := range names {
		raw, ok := files[name]
		if !ok || len(raw) == 0 || len(raw) > 1<<20 {
			return errors.New("MASQUE protected file missing or oversized")
		}
		writeMaterialHash(hasher, name, raw)
	}
	if hex.EncodeToString(hasher.Sum(nil)) != link.MASQUE.MaterialSHA256 {
		return errors.New("MASQUE imported file digest does not match the Link")
	}
	dir := filepath.Join(root, materialDir, string(link.ID))
	name, _ := masque.AgentInterfaceName(link.ID)
	mtu := link.MASQUEMaterialMTU()
	switch link.MASQUE.Role {
	case "listen":
		var cfg masque.ListenAgentConfig
		dec := json.NewDecoder(bytes.NewReader(files["agent.json"]))
		dec.DisallowUnknownFields()
		if dec.Decode(&cfg) != nil || cfg.SchemaVersion != 1 ||
			cfg.LinkID != link.ID || cfg.Interface != name || cfg.Transport != link.MASQUE.Transport ||
			cfg.PrivateIPv4 != link.Addresses.Local.Addr().String() ||
			cfg.PeerIPv4 != link.Addresses.Peer.Addr().String() || cfg.MTU != mtu ||
			cfg.ListenAddress != net.JoinHostPort(link.Underlay.Local.String(), strconv.Itoa(int(link.MASQUE.Port()))) ||
			cfg.TLSServerName != link.MASQUE.TLSServerName ||
			cfg.SystemTrust != (link.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem) ||
			(!cfg.SystemTrust && (cfg.ServerCertFile != filepath.Join(dir, "server-cert.pem") ||
				cfg.ServerKeyFile != filepath.Join(dir, "server-key.pem"))) {
			return errors.New("MASQUE imported listener config differs from expected Link")
		}
		if cfg.PublicTLS != link.MASQUE.PublicTLS ||
			cfg.BearerFile != credentialPath(!link.MASQUE.PublicTLS, dir, "bearer-token") {
			return errors.New("MASQUE imported listener authentication mode differs from desired Link")
		}
		if link.MASQUE.PublicTLS && !masque.ValidBearerToken(files["bearer-token"]) {
			return errors.New("MASQUE listener protected request bearer invalid")
		}
		validate := cfg.Validate
		if offer {
			validate = cfg.ValidateOffer
		}
		if _, _, err := validate(); err != nil {
			return err
		}
		if cfg.SystemTrust {
			return nil
		}
		cert, err := tls.X509KeyPair(files["server-cert.pem"], files["server-key.pem"])
		if err != nil {
			return errors.New("MASQUE imported TLS listener certificate/key invalid")
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil || leaf.VerifyHostname(link.MASQUE.TLSServerName) != nil {
			return errors.New("MASQUE imported TLS listener name not verified")
		}
	case "dial":
		var cfg masque.DialAgentConfig
		dec := json.NewDecoder(bytes.NewReader(files["agent.json"]))
		dec.DisallowUnknownFields()
		if dec.Decode(&cfg) != nil || cfg.SchemaVersion != 1 ||
			cfg.LinkID != link.ID || cfg.Interface != name || cfg.Transport != link.MASQUE.Transport ||
			cfg.PrivateIPv4 != link.Addresses.Local.Addr().String() ||
			cfg.PeerIPv4 != link.Addresses.Peer.Addr().String() || cfg.MTU != mtu ||
			cfg.LocalUnderlay != masqueDialUnderlay(link) || cfg.Address != net.JoinHostPort(link.Underlay.Peer.String(), strconv.Itoa(int(link.MASQUE.Port()))) ||
			cfg.ServerName != link.MASQUE.TLSServerName ||
			cfg.PublicTLS != link.MASQUE.PublicTLS ||
			cfg.ClientCertFile != credentialPath(link.MASQUE.PublicTLS, dir, "client-cert.pem") ||
			cfg.ClientKeyFile != credentialPath(link.MASQUE.PublicTLS, dir, "client-key.pem") ||
			cfg.BearerFile != credentialPath(!link.MASQUE.PublicTLS, dir, "bearer-token") ||
			cfg.SystemTrust != (link.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem) ||
			cfg.CACertFile != credentialPath(cfg.SystemTrust, dir, "server-ca.pem") ||
			cfg.User != "" || cfg.PasswordFile != "" || cfg.RequestPath != "" {
			return errors.New("MASQUE imported dial config differs from expected Link")
		}
		if _, _, err := cfg.Validate(); err != nil {
			return err
		}
		if link.MASQUE.PublicTLS {
			if !masque.ValidBearerToken(files["bearer-token"]) {
				return errors.New("MASQUE imported protected request bearer invalid")
			}
		} else if _, err := tls.X509KeyPair(files["client-cert.pem"], files["client-key.pem"]); err != nil {
			return errors.New("MASQUE imported client certificate/key invalid")
		}
		if !cfg.SystemTrust {
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(files["server-ca.pem"]) {
				return errors.New("MASQUE imported server trust root invalid")
			}
		}
	}
	return nil
}

// StageFiles must run exclusively inside the canonical Engine's Link lock.
// Create-only, descriptor-relative writes protect existing private identities;
// no foreign directory or pre-existing material is ever adopted or replaced.
func StageFiles(root string, link domain.Link, files map[string][]byte) error {
	if os.Geteuid() != 0 || link.Backend != domain.BackendMASQUE || link.Validate() != nil ||
		!filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return errors.New("MASQUE stage requires root and validated Link")
	}
	if err := VerifyMaterialBundle(root, link, files); err != nil {
		return err
	}
	if link.MASQUE.Role == "listen" && link.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem {
		var cfg masque.ListenAgentConfig
		if err := json.Unmarshal(files["agent.json"], &cfg); err != nil {
			return errors.New("MASQUE managed certificate config invalid")
		}
		if err := masque.VerifyManagedCertificateSource(cfg.ServerCertFile, cfg.ServerKeyFile, cfg.TLSServerName); err != nil {
			return err
		}
	}
	if err := safeRootDirectory(root); err != nil {
		return err
	}
	parent := filepath.Join(root, materialDir)
	if err := os.Mkdir(parent, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := safeRootDirectory(parent); err != nil {
		return err
	}
	dir := filepath.Join(parent, string(link.ID))
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			// An identical, complete, protected generation is safe to retry
			// under the Engine Link lock after a pre-host interruption. Never
			// repair a partial set or accept a different original key.
			return verifyExistingStage(root, link, files)
		}
		return fmt.Errorf("MASQUE material generation cannot be reserved: %w", err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	names := materialNames(link)
	if len(names) != len(files) {
		return errors.New("MASQUE staged material has unexpected file count")
	}
	hasher := sha256.New()
	for _, name := range names {
		raw, ok := files[name]
		if !ok || len(raw) == 0 || len(raw) > 1<<20 || strings.ContainsAny(name, "/\\\x00") {
			return errors.New("MASQUE staged file set is incomplete or malformed")
		}
		writeMaterialHash(hasher, name, raw)
	}
	if hex.EncodeToString(hasher.Sum(nil)) != link.MASQUE.MaterialSHA256 {
		return errors.New("MASQUE staged protected material differs from Link binding")
	}
	for _, name := range names {
		fdFile, openErr := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if openErr != nil {
			return fmt.Errorf("MASQUE protected file already exists or unavailable: %w", openErr)
		}
		file := os.NewFile(uintptr(fdFile), "masque-staged")
		n, writeErr := file.Write(files[name])
		if writeErr == nil && n != len(files[name]) {
			writeErr = io.ErrShortWrite
		}
		if writeErr == nil {
			writeErr = file.Sync()
		}
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return errors.New("MASQUE protected credential write/durability failed")
		}
	}
	if err = unix.Fsync(fd); err != nil {
		return errors.New("MASQUE material directory durability failed")
	}
	// Every stage remains uncommitted until Engine's later backend Verify and
	// State publication; callers must not infer service success from this.
	return nil
}

// verifyExistingStage is deliberately read-only. Exact original bytes and
// a closed file set are required, not merely a matching path, Link ID or an
// owned directory. Partially written or foreign material stays quarantined.
func verifyExistingStage(root string, link domain.Link, files map[string][]byte) error {
	host := &Host{root: root}
	dir, err := host.materialPath(link.ID)
	if err != nil {
		return err
	}
	if _, _, err := host.inspectMaterial(link); err != nil {
		return fmt.Errorf("existing MASQUE generation is incomplete or different; preserve it for recovery: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("cannot enumerate existing MASQUE generation")
	}
	expected := materialNames(link)
	if len(entries) != len(expected) {
		return errors.New("existing MASQUE generation has unexpected entries; preserve for recovery")
	}
	for _, name := range expected {
		if !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == name && e.Type().IsRegular() }) {
			return errors.New("existing MASQUE generation contains an unexpected file type or name")
		}
		original, err := trustedFile(filepath.Join(dir, name), 1<<20)
		if err != nil {
			return errors.New("existing MASQUE generation is not trusted")
		}
		same := bytes.Equal(original, files[name])
		clear(original)
		if !same {
			return errors.New("existing MASQUE original credential bytes differ; never replace them")
		}
	}
	return nil
}

func VerifyStagedFiles(root string, link domain.Link) error {
	h := &Host{root: root}
	_, _, err := h.inspectMaterial(link)
	return err
}
