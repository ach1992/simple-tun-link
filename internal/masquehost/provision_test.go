package masquehost

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func generateTestLinks(t *testing.T) (domain.Link, domain.Link) {
	t.Helper()
	listener := domain.Link{
		ID:      "lnk_0123456789abcdef0123456789abcdef",
		Backend: domain.BackendMASQUE, Encapsulation: domain.EncapTLS,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("2a01:4f8::1"), Peer: netip.MustParseAddr("2a10:ed40::2")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.252.99.1/32"), Peer: netip.MustParsePrefix("10.252.99.2/32")},
		MASQUE:    domain.MASQUEOptions{Role: "listen", TCPPort: 443, TLSServerName: "masque.example.org"},
	}
	dial := listener
	dial.Underlay.Local, dial.Underlay.Peer = listener.Underlay.Peer, listener.Underlay.Local
	dial.Addresses.Local, dial.Addresses.Peer = listener.Addresses.Peer, listener.Addresses.Local
	dial.MASQUE.Role = "dial"
	return listener, dial
}

func TestMaterialBuildPairUsesIndependentTLSKeysAndHashes(t *testing.T) {
	l, d := generateTestLinks(t)
	issue, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 365)
	if err != nil {
		t.Fatal(err)
	}
	defer issue.Clear()
	root := t.TempDir()
	l, lFiles, err := BuildMaterial(root, l, issue)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(lFiles)
	d, dFiles, err := BuildMaterial(root, d, issue)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(dFiles)
	if l.MASQUE.MaterialSHA256 == d.MASQUE.MaterialSHA256 {
		t.Fatal("sender and receiver must have distinct original material identities")
	}
	if bytes.Equal(lFiles["server-key.pem"], dFiles["client-key.pem"]) {
		t.Fatal("sender must not have receiver's protected key")
	}
	if err := VerifyMaterialBundle(root, l, lFiles); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMaterialBundle(root, d, dFiles); err != nil {
		t.Fatal(err)
	}
	mutated := bytes.Clone(dFiles["client-cert.pem"])
	mutated[len(mutated)-2] = 'x'
	dFiles["client-cert.pem"] = mutated
	if err := VerifyMaterialBundle(root, d, dFiles); err == nil {
		t.Fatal("accepted byte-mutated recipient material")
	}
}

func TestMASQUEMaterialHandoffCannotChangeOtherLink(t *testing.T) {
	l, _ := generateTestLinks(t)
	issue, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 365)
	if err != nil {
		t.Fatal(err)
	}
	defer issue.Clear()
	root := t.TempDir()
	link, files, err := BuildMaterial(root, l, issue)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(files)
	link.ID = "lnk_ffffffffffffffffffffffffffffffff"
	if err := VerifyMaterialBundle(root, link, files); err == nil {
		t.Fatal("accepted material for a different Link owner")
	}
}

// Public TLS keeps the same exact per-Link protected-generation and retirement
// ownership model, but stores a request bearer instead of a client TLS key.
func TestMASQUEPublicTLSMaterialIsModeAndLinkBound(t *testing.T) {
	listener, dialer := generateTestLinks(t)
	listener.MASQUE.PublicTLS = true
	dialer.MASQUE.PublicTLS = true
	issued, err := masque.GeneratePair(listener.ID, listener.MASQUE.TLSServerName, 365)
	if err != nil {
		t.Fatal(err)
	}
	defer issued.Clear()
	root := t.TempDir()
	bad := issued
	bad.BearerToken = []byte("noncanonical")
	if _, files, err := BuildMaterial(root, listener, bad); err == nil || files != nil {
		t.Fatal("invalid public bearer must fail before creating private material copies")
	}
	listener, listenerFiles, err := BuildMaterial(root, listener, issued)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(listenerFiles)
	dialer, dialFiles, err := BuildMaterial(root, dialer, issued)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(dialFiles)
	if err := VerifyMaterialBundle(root, listener, listenerFiles); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMaterialBundle(root, dialer, dialFiles); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(listenerFiles["bearer-token"], dialFiles["bearer-token"]) ||
		!masque.ValidBearerToken(listenerFiles["bearer-token"]) {
		t.Fatal("public Link bearer not bound to both protected material sets")
	}
	for _, files := range []map[string][]byte{listenerFiles, dialFiles} {
		if len(files["client-key.pem"]) != 0 || len(files["client-cert.pem"]) != 0 {
			t.Fatal("public TLS material unnecessarily retains a client TLS identity")
		}
	}
	if _, ok := listenerFiles["server-key.pem"]; !ok {
		t.Fatal("public TLS listener lost its server TLS private key")
	}
	if _, ok := dialFiles["server-ca.pem"]; !ok {
		t.Fatal("public TLS dialer lost server CA verification")
	}
	for _, link := range []domain.Link{listener, dialer} {
		link.MASQUE.PublicTLS = false
		if err := VerifyMaterialBundle(root, link, listenerFiles); err == nil {
			t.Fatal("accepted public bearer generation as private mTLS material")
		}
	}
	corrupted := append([]byte(nil), dialFiles["bearer-token"]...)
	// The random URL-safe bearer may already contain '-'. Flip between two
	// valid URL-safe characters so this negative test always mutates bytes.
	if dialFiles["bearer-token"][1] == '-' {
		dialFiles["bearer-token"][1] = '_'
	} else {
		dialFiles["bearer-token"][1] = '-'
	}
	if err := VerifyMaterialBundle(root, dialer, dialFiles); err == nil {
		t.Fatal("accepted mutated request bearer in protected receiver material")
	}
	copy(dialFiles["bearer-token"], corrupted)
	dialer.ID = "lnk_ffffffffffffffffffffffffffffffff"
	if err := VerifyMaterialBundle(root, dialer, dialFiles); err == nil {
		t.Fatal("accepted original public bearer for a different Link")
	}
}

func TestSystemTrustMaterialRequiresLocalBindingAndPreservesAuthentication(t *testing.T) {
	for _, bearer := range []bool{false, true} {
		t.Run(map[bool]string{false: "mtls", true: "bearer"}[bearer], func(t *testing.T) {
			l, d := generateTestLinks(t)
			l.MASQUE.ServerTrust = domain.MASQUEServerTrustSystem
			d.MASQUE.ServerTrust = domain.MASQUEServerTrustSystem
			l.MASQUE.PublicTLS = bearer
			d.MASQUE.PublicTLS = bearer
			pair, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 30)
			if err != nil {
				t.Fatal(err)
			}
			defer pair.Clear()
			root := t.TempDir()
			unbound, files, err := BuildMaterial(root, l, pair)
			if err != nil {
				t.Fatal(err)
			}
			defer ClearFiles(files)
			dial, dialFiles, err := BuildMaterial(root, d, pair)
			if err != nil {
				t.Fatal(err)
			}
			defer ClearFiles(dialFiles)
			if err := VerifyOfferMaterial(root, unbound, files); err != nil {
				t.Fatal(err)
			}
			if err := VerifyMaterialBundle(root, unbound, files); err == nil {
				t.Fatal("unbound listener stage accepted")
			}
			if err := VerifyMaterialBundle(root, dial, dialFiles); err != nil {
				t.Fatal(err)
			}
			for _, set := range []map[string][]byte{files, dialFiles} {
				for _, n := range []string{"server-key.pem", "server-cert.pem", "server-ca.pem"} {
					if _, ok := set[n]; ok {
						t.Fatal("retained unnecessary server identity material:", n)
					}
				}
			}
			var lc masque.ListenAgentConfig
			if err := json.Unmarshal(files["agent.json"], &lc); err != nil {
				t.Fatal(err)
			}
			if !lc.SystemTrust || lc.ServerCertFile != "" || lc.ServerKeyFile != "" ||
				(bearer && lc.PeerSPKIBase64 != "") || (!bearer && lc.PeerSPKIBase64 != pair.ClientSPKIBase64) {
				t.Fatal("unbound receiver auth/trust mismatch")
			}
			// Repeat original import with identical local paths: exactly the
			// same protected generation, independent of certificate bytes.
			copyFiles := map[string][]byte{}
			for n, v := range files {
				copyFiles[n] = bytes.Clone(v)
			}
			defer ClearFiles(copyFiles)
			cert, key := "/etc/letsencrypt/live/example/fullchain.pem", "/etc/letsencrypt/live/example/privkey.pem"
			bound, err := BindLocalListenerOptions(root, unbound, files, cert, key, "")
			if err != nil {
				t.Fatal(err)
			}
			retry, err := BindLocalListenerOptions(root, unbound, copyFiles, cert, key, "")
			if err != nil || retry != bound || !bytes.Equal(copyFiles["agent.json"], files["agent.json"]) {
				t.Fatal("retry changed generation", err)
			}
			if bound.MASQUE.MaterialSHA256 == unbound.MASQUE.MaterialSHA256 {
				t.Fatal("local certificate reference not identity bound")
			}
			if err := VerifyMaterialBundle(root, bound, files); err != nil {
				t.Fatal(err)
			}
			if err := VerifyOfferMaterial(root, bound, files); err == nil {
				t.Fatal("peer-provided certificate file references accepted")
			}
			// Neither material inventory nor retirement may include an
			// external certificate/key path. It owns only fixed file names.
			for _, n := range materialNames(bound) {
				if n != "agent.json" && n != "bearer-token" {
					t.Fatal("unexpected owned file", n)
				}
			}
			if err := json.Unmarshal(files["agent.json"], &lc); err != nil {
				t.Fatal(err)
			}
			if lc.ServerCertFile != cert || lc.ServerKeyFile != key {
				t.Fatal("local path binding lost")
			}
			if err := VerifyMaterialBundle(root, unbound, files); err == nil {
				t.Fatal("bound config accepted under unbound digest")
			}
			if _, err := BindLocalListenerOptions(root, dial, dialFiles, cert, key, ""); err == nil {
				t.Fatal("dialer accepted listener-local references")
			}
		})
	}
}

func TestManagedCertificateStagingSystemTrustLab(t *testing.T) {
	if os.Getenv("STL_MANAGED_CERTIFICATE_FILE_LAB") != "approved" {
		t.Skip("requires dedicated root-mapped disposable file root")
	}
	if os.Geteuid() != 0 {
		t.Fatal("requires mapped root")
	}
	// Only the dedicated test process uses this CA store. The test neither
	// changes host trust configuration nor connects to an external endpoint.
	root := t.TempDir()
	caDir := filepath.Join(root, "ca-dir")
	stateDir := filepath.Join(root, "state")
	archive := filepath.Join(root, "archive")
	live := filepath.Join(root, "live")
	for _, dir := range []string{caDir, stateDir, archive, live} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	l, _ := generateTestLinks(t)
	l.MASQUE.ServerTrust = domain.MASQUEServerTrustSystem
	l.MASQUE.PublicTLS = true
	first, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Clear()
	second, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Clear()
	ca := filepath.Join(root, "ca.pem")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(ca, append(bytes.Clone(first.ServerCA), second.ServerCA...))
	t.Setenv("SSL_CERT_FILE", ca)
	t.Setenv("SSL_CERT_DIR", caDir)
	write(filepath.Join(archive, "cert1.pem"), first.ServerCertificate)
	write(filepath.Join(archive, "key1.pem"), first.ServerPrivateKey)
	write(filepath.Join(archive, "cert2.pem"), second.ServerCertificate)
	write(filepath.Join(archive, "key2.pem"), second.ServerPrivateKey)
	cert, key := filepath.Join(live, "fullchain.pem"), filepath.Join(live, "privkey.pem")
	point := func(path, target string) {
		t.Helper()
		next := path + ".next"
		if err := os.Symlink(target, next); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, path); err != nil {
			t.Fatal(err)
		}
	}
	point(cert, "../archive/cert1.pem")
	point(key, "../archive/key1.pem")
	unbound, files, err := BuildMaterial(stateDir, l, first)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(files)
	if err := StageFiles(stateDir, unbound, files); err == nil {
		t.Fatal("unbound template staged")
	}
	bound, err := BindLocalListenerOptions(stateDir, unbound, files, cert, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := StageFiles(stateDir, bound, files); err != nil {
		t.Fatal("valid trusted pair failed stage:", err)
	}
	if err := VerifyStagedFiles(stateDir, bound); err != nil {
		t.Fatal(err)
	}
	point(cert, "../archive/cert2.pem")
	if err := masque.VerifyManagedCertificateSource(cert, key, l.MASQUE.TLSServerName); err == nil {
		t.Fatal("inconsistent certificate/key accepted")
	}
	if err := VerifyStagedFiles(stateDir, bound); err != nil {
		t.Fatal("external renewal broke exact material ownership:", err)
	}
	point(key, "../archive/key2.pem")
	if err := StageFiles(stateDir, bound, files); err != nil {
		t.Fatal("same generation retry after renewal failed:", err)
	}
	if err := VerifyStagedFiles(stateDir, bound); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStagedFiles(stateDir, bound); err != nil {
		t.Fatal("missing external certificate broke immutable material inspection:", err)
	}
	for _, name := range []string{"cert1.pem", "key1.pem", "cert2.pem", "key2.pem"} {
		if _, err := os.Stat(filepath.Join(archive, name)); err != nil {
			t.Fatal("external generation changed", name, err)
		}
	}
	t.Log("PASS: real system trust + descriptor-safe ACME-style symlinks + staging/retry + ownership continuity")
}

func TestMASQUEH3WebOriginBoundLocallyAndRetryStable(t *testing.T) {
	root := t.TempDir()
	link, _ := generateTestLinks(t)
	link.MASQUE.Transport = domain.MASQUETransportH3
	link.MASQUE.UDPPort = link.MASQUE.TCPPort
	link.MASQUE.TCPPort = 0
	link.MASQUE.PublicTLS = true
	pair, err := masque.GeneratePair(link.ID, link.MASQUE.TLSServerName, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	unbound, files, err := BuildMaterial(root, link, pair)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearFiles(files)
	duplicate := make(map[string][]byte, len(files))
	for k, v := range files {
		duplicate[k] = bytes.Clone(v)
	}
	defer ClearFiles(duplicate)
	bound, err := BindLocalListenerOptions(root, unbound, files, "", "", "http://127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	retry, err := BindLocalListenerOptions(root, unbound, duplicate, "", "", "http://127.0.0.1:8080")
	if err != nil || retry != bound || !bytes.Equal(duplicate["agent.json"], files["agent.json"]) {
		t.Fatal("local retry changed identity", err)
	}
	if bound.MASQUE.MaterialSHA256 == unbound.MASQUE.MaterialSHA256 {
		t.Fatal("local web origin not material bound")
	}
	if VerifyOfferMaterial(root, bound, files) == nil {
		t.Fatal("peer-origin configuration was accepted")
	}
	if err := VerifyMaterialBundle(root, bound, files); err != nil {
		t.Fatal(err)
	}
	if VerifyMaterialBundle(root, unbound, files) == nil {
		t.Fatal("changed config used old digest")
	}
}

func TestMASQUEQueuePolicyDoesNotRewriteCredentialGeneration(t *testing.T) {
	l, d := generateTestLinks(t)
	issue, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer issue.Clear()
	root := t.TempDir()
	for _, link := range []domain.Link{l, d} {
		original, files, err := BuildMaterial(root, link, issue)
		if err != nil {
			t.Fatal(err)
		}
		edited := original
		edited.TXQueue = domain.TXQueuePolicy{Managed: true}
		if err := VerifyMaterialBundle(root, edited, files); err != nil {
			t.Fatal(err)
		}
		rebuilt, more, err := BuildMaterial(root, edited, issue)
		if err != nil || rebuilt.MASQUE.MaterialSHA256 != original.MASQUE.MaterialSHA256 || !bytes.Equal(files["agent.json"], more["agent.json"]) {
			t.Fatal("queue policy altered original protected material")
		}
		ClearFiles(files)
		ClearFiles(more)
		h, err := New(root, "/usr/local/bin/stl")
		if err != nil {
			t.Fatal(err)
		}
		args, err := h.helperArgs(edited)
		if err != nil || len(args) != 6 || args[4] != "--tx-queue-length" || args[5] != "0" {
			t.Fatalf("zero queue not bound to exact unit argv: %v %v", args, err)
		}
		args, err = h.helperArgs(original)
		if err != nil || len(args) != 4 {
			t.Fatal("unmanaged changed legacy unit argv")
		}
	}
}

func TestMASQUEMTUTuningPreservesProtectedMaterialAndOriginalArgv(t *testing.T) {
	l, d := generateTestLinks(t)
	issue, err := masque.GeneratePair(l.ID, l.MASQUE.TLSServerName, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer issue.Clear()
	root := t.TempDir()
	for _, link := range []domain.Link{l, d} {
		original, files, err := BuildMaterial(root, link, issue)
		if err != nil {
			t.Fatal(err)
		}
		edited, err := original.WithLocalMTU(domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1400})
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyMaterialBundle(root, edited, files); err != nil {
			t.Fatal(err)
		}
		if err := VerifyOfferMaterial(root, edited, files); err == nil {
			t.Fatal("local tuning accepted as pairing input")
		}
		h, err := New(root, "/usr/local/bin/stl")
		if err != nil {
			t.Fatal(err)
		}
		args, err := h.helperArgs(edited)
		if err != nil || len(args) != 6 || args[4] != "--mtu" || args[5] != "1400" {
			t.Fatalf("wrong exact helper argv: %v %v", args, err)
		}
		optout, err := edited.WithLocalMTU(domain.MTUPolicy{Mode: domain.MTUUnmanagedExplicit})
		if err != nil {
			t.Fatal(err)
		}
		after, err := h.helperArgs(optout)
		if err != nil || !slices.Equal(args, after) {
			t.Fatal("opt-out changes helper generation")
		}
		auto, err := edited.WithLocalMTU(domain.MTUPolicy{Mode: domain.MTUAuto})
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := h.helperArgs(auto)
		if err != nil || len(legacy) != 4 {
			t.Fatal("default size changed legacy helper argv")
		}
		tampered := edited
		tampered.MASQUE.MTUTuning.MaterialBytes++
		if err := VerifyMaterialBundle(root, tampered, files); err == nil {
			t.Fatal("forged baseline accepted")
		}
		ClearFiles(files)
	}
}
