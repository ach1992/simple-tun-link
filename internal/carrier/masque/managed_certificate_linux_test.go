package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/sys/unix"
)

func TestManagedCertificateDescriptorRead(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"live", "archive", "unsafe"} {
		if err := os.Mkdir(filepath.Join(root, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put := func(name, value string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(name, target string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	put("archive/key1.pem", "first", 0600)
	put("archive/key2.pem", "second", 0640)
	put("archive/chain.pem", "public-chain", 0644)
	put("archive/unsafe-key.pem", "world readable", 0644)
	if err := os.Chmod(filepath.Join(root, "archive/unsafe-key.pem"), 0644); err != nil {
		t.Fatal(err)
	}
	link("live/key.pem", "../archive/key1.pem")
	link("live/chain.pem", "/archive/chain.pem")
	link("live/loop", "loop")
	link("live/unsafe.pem", "/unsafe/key.pem")
	put("unsafe/key.pem", "writable parent", 0600)
	if err := os.Chmod(filepath.Join(root, "unsafe"), 0777); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "archive/fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	read := func(name string, private bool) ([]byte, error) {
		return readManagedCertificateAt(fd, uint32(os.Geteuid()), name, private)
	}
	got, err := read("/live/key.pem", true)
	if err != nil || string(got) != "first" {
		t.Fatalf("relative symlink: %v", err)
	}
	got, err = read("/live/chain.pem", false)
	if err != nil || string(got) != "public-chain" {
		t.Fatalf("absolute symlink: %v", err)
	}
	link("live/next", "../archive/key2.pem")
	if err := os.Rename(filepath.Join(root, "live/next"), filepath.Join(root, "live/key.pem")); err != nil {
		t.Fatal(err)
	}
	got, err = read("/live/key.pem", true)
	if err != nil || string(got) != "second" {
		t.Fatalf("atomic renewal: %v", err)
	}
	for _, name := range []string{"/archive/unsafe-key.pem", "/live/unsafe.pem", "/live/loop", "/archive/fifo", "/missing", "/live", "/live/../archive/key1.pem"} {
		if _, err := read(name, true); err == nil {
			t.Fatalf("unsafe source accepted: %s", name)
		}
	}
}

func TestManagedCertificateRenewalRealH2(t *testing.T) {
	testManagedCertificateRenewalReal(t, false)
}

func TestManagedCertificateRenewalRealH3(t *testing.T) {
	testManagedCertificateRenewalReal(t, true)
}

func testManagedCertificateRenewalReal(t *testing.T, h3 bool) {
	t.Helper()
	const name = "masque-test.invalid"
	const id domain.LinkID = "lnk_0123456789abcdef0123456789abcdef"
	pair, err := GeneratePair(id, name, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	renewed, err := GeneratePair(id, name, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer renewed.Clear()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pair.ServerCA) || !roots.AppendCertsFromPEM(renewed.ServerCA) {
		t.Fatal("test CA")
	}
	var mu sync.Mutex
	now := time.Now()
	cert, key := pair.ServerCertificate, pair.ServerPrivateKey
	read := func(_ string, private bool) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if private {
			return bytes.Clone(key), nil
		}
		return bytes.Clone(cert), nil
	}
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	swap := func(c, k []byte, at time.Time) { mu.Lock(); defer mu.Unlock(); cert, key, now = c, k, at }
	source, err := newManagedCertificateSource("/live/fullchain.pem", "/live/privkey.pem", name, roots, read, clock)
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x57}, 32))
	pipe := &channelPrivatePipe{toServer: make(chan []byte, 8), toClient: make(chan []byte, 8)}
	var addr string
	var serve func(context.Context) error
	cfgServer := H2ListenConfig{
		ListenAddress: addr, TLSServerName: name, GetCertificate: source.getCertificate, PublicTLS: true,
		BearerToken: []byte(token), LocalIPv4: netip.MustParseAddr("10.251.95.1"), PeerIPv4: netip.MustParseAddr("10.251.95.2"),
	}
	if h3 {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		addr = socket.LocalAddr().String()
		cfgServer.ListenAddress = addr
		server, err := NewH3Server(cfgServer, pipe)
		if err != nil {
			t.Fatal(err)
		}
		serve = func(ctx context.Context) error { return server.ServePacketConn(ctx, socket) }
	} else {
		addr = availableListener(t)
		cfgServer.ListenAddress = addr
		server, err := NewH2Server(cfgServer, pipe)
		if err != nil {
			t.Fatal(err)
		}
		if !server.TLSConfig().SessionTicketsDisabled {
			t.Fatal("managed expiration could be bypassed by TLS resumption")
		}
		serve = server.Serve
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan error, 1)
	go func() { done <- serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	if !h3 {
		for i := 0; i < 50; i++ {
			conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
			if err == nil {
				conn.Close()
				break
			}
			if i == 49 {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	handshake := func(want []byte, ok bool) {
		t.Helper()
		var peer []byte
		var err error
		handshakeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		if h3 {
			conn, e := quic.DialAddr(handshakeCtx, addr, &tls.Config{RootCAs: roots, ServerName: name, NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13}, h3QUICConfig())
			err = e
			if e == nil {
				peer = conn.ConnectionState().TLS.PeerCertificates[0].Raw
				defer conn.CloseWithError(0, "closed")
			}
		} else {
			raw, e := (&net.Dialer{}).DialContext(handshakeCtx, "tcp", addr)
			if e != nil {
				t.Fatal(e)
			}
			defer raw.Close()
			conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: name, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
			err = conn.HandshakeContext(handshakeCtx)
			if err == nil {
				peer = conn.ConnectionState().PeerCertificates[0].Raw
			}
		}
		if !ok {
			if err == nil {
				t.Fatal("invalid certificate still offered")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(peer, want) {
			t.Fatal("served wrong certificate generation")
		}
	}
	first, _ := tls.X509KeyPair(pair.ServerCertificate, pair.ServerPrivateKey)
	second, _ := tls.X509KeyPair(renewed.ServerCertificate, renewed.ServerPrivateKey)
	handshake(first.Certificate[0], true)
	cfg := H2Config{Address: addr, ServerName: name, Roots: roots, ExpectedIPv4: netip.MustParseAddr("10.251.95.2"), ConnectTimeout: 2 * time.Second, BearerToken: token}
	bad := cfg
	bad.BearerToken = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 32))
	var send func([]byte) error
	if h3 {
		local := netip.MustParseAddr("127.0.0.1")
		if client, err := DialH3(ctx, bad, local); err == nil {
			client.Close()
			t.Fatal("wrong bearer admitted")
		}
		link, err := DialH3(ctx, cfg, local)
		if err != nil {
			t.Fatal(err)
		}
		defer link.Close()
		clientPipe := &channelPrivatePipe{toServer: make(chan []byte, 8), toClient: make(chan []byte, 8)}
		runCtx, stop := context.WithCancel(ctx)
		runDone := make(chan error, 1)
		go func() { runDone <- link.Run(runCtx, clientPipe, cfg.ExpectedIPv4, cfgServer.LocalIPv4) }()
		defer func() {
			stop()
			link.Close()
			select {
			case <-runDone:
			case <-time.After(3 * time.Second):
				t.Error("H3 session did not retire")
			}
		}()
		send = func(packet []byte) error {
			select {
			case clientPipe.toClient <- packet:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	} else {
		if client, err := DialH2(ctx, bad); err == nil {
			client.Close()
			t.Fatal("wrong bearer admitted")
		}
		link, err := DialH2(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer link.Close()
		send = func(packet []byte) error { return link.SendPackets(ctx, [][]byte{packet}) }
	}
	// A certificate manager may replace files independently. Never present
	// a mismatched generation, and do not tear down the active session.
	swap(renewed.ServerCertificate, pair.ServerPrivateKey, clock().Add(6*time.Second))
	handshake(first.Certificate[0], true)
	swap(renewed.ServerCertificate, renewed.ServerPrivateKey, clock().Add(6*time.Second))
	handshake(second.Certificate[0], true)
	packet := testPacket()
	if err := send(packet); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-pipe.toServer:
		if !bytes.Equal(got, packet) {
			t.Fatal("active Link data changed during renewal")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// A bad refresh is acceptable only while the previous complete chain
	// remains valid. A fake clock avoids waiting for a real expiry.
	leaf, err := x509.ParseCertificate(second.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	swap(nil, nil, leaf.NotAfter.Add(time.Second))
	handshake(nil, false)
	// Existing authenticated streams are not terminated by certificate
	// refresh or expiry of the certificate used at their own handshake.
	if err := send(packet); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pipe.toServer:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestManagedCertificateRejectsUntrustedAndWrongName(t *testing.T) {
	pair, err := GeneratePair("lnk_0123456789abcdef0123456789abcdef", "masque-test.invalid", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	read := func(_ string, private bool) ([]byte, error) {
		if private {
			return bytes.Clone(pair.ServerPrivateKey), nil
		}
		return bytes.Clone(pair.ServerCertificate), nil
	}
	roots := x509.NewCertPool()
	if _, err := loadManagedCertificate("/chain", "/key", "masque-test.invalid", roots, time.Now(), read); err == nil {
		t.Fatal("untrusted CA accepted")
	}
	roots.AppendCertsFromPEM(pair.ServerCA)
	if _, err := loadManagedCertificate("/chain", "/key", "wrong.invalid", roots, time.Now(), read); err == nil {
		t.Fatal("wrong SAN accepted")
	}
}
