//go:build linux

package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestWebOriginOnlyLocalFixedAuthority(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:8080", "https://[::1]:443"} {
		if err := ValidateWebOrigin(u); err != nil {
			t.Fatal(u, err)
		}
	}
	for _, u := range []string{"https://example.com:443", "http://localhost:80", "http://169.254.169.254:80", "http://127.0.0.1", "http://u:p@127.0.0.1:80", "http://127.0.0.1:80/private", "http://127.0.0.1:80?x=1", "file:///etc/passwd", "http://127.0.0.1:0", "http://[::ffff:127.0.0.1]:80"} {
		if ValidateWebOrigin(u) == nil {
			t.Fatalf("accepted %s", u)
		}
	}
}

func TestH3RealWebOriginAndPrivateSessionIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var visits atomic.Int64
	secret := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{23}, 32))
	payload := bytes.Repeat([]byte("actual-origin-response-"), 32768)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visits.Add(1)
		if strings.Contains(r.Header.Get("Authorization"), secret) || r.Header.Get("Capsule-Protocol") != "" || r.Header.Get("Proxy-Authorization") != "" ||
			r.Header.Get("X-Forwarded-For") == "spoofed" || r.Header.Get("X-Forwarded-Proto") != "https" || !strings.HasPrefix(r.Host, "masque-test.invalid:") {
			t.Error("unexpected origin request authority/credentials")
			http.Error(w, "bad", 400)
			return
		}
		if r.Method == http.MethodPost {
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != "website content" || r.URL.RawQuery != "a=1" || r.Header.Get("Authorization") != "Basic website-auth" {
				t.Error("legitimate request semantics lost")
			}
			w.Header().Set("X-Actual-Origin", "yes")
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte("accepted"))
			return
		}
		if r.URL.Path != "/real-site" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Actual-Origin", "yes")
		if r.Method == http.MethodGet {
			w.Write(payload)
		}
	}))
	defer origin.Close()
	cert, roots := testTLS(t)
	own, peer := netip.MustParseAddr("10.251.95.1"), netip.MustParseAddr("10.251.95.2")
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	serverPipe := &channelPrivatePipe{toClient: make(chan []byte, 8), toServer: make(chan []byte, 8)}
	cfg := H2ListenConfig{ListenAddress: socket.LocalAddr().String(), TLSServerName: "masque-test.invalid", ServerCert: cert,
		PublicTLS: true, BearerToken: []byte(secret), LocalIPv4: own, PeerIPv4: peer, WebOrigin: origin.URL}
	srv, err := NewH3Server(cfg, serverPipe)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServePacketConn(ctx, socket) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server shutdown blocked")
		}
	}()
	c, err := DialH3(ctx, H2Config{Address: cfg.ListenAddress, ServerName: cfg.TLSServerName, Roots: roots, BearerToken: secret, ExpectedIPv4: peer}, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pipe := &channelPrivatePipe{toClient: make(chan []byte, 8), toServer: make(chan []byte, 8)}
	peerDone := make(chan error, 1)
	go func() { peerDone <- c.Run(ctx, pipe, peer, own) }()
	defer func() {
		c.Close()
		select {
		case <-peerDone:
		case <-time.After(3 * time.Second):
			t.Error("private workers not retired")
		}
	}()
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots},
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, cfg.ListenAddress, tc, qc)
		}}
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	_, port, _ := net.SplitHostPort(cfg.ListenAddress)
	base := "https://" + net.JoinHostPort(cfg.TLSServerName, port)
	request := func(method, path, body, auth, host string, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.Header.Set("X-Forwarded-For", "spoofed")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || resp.ProtoMajor != 3 {
			t.Fatalf("method %s path %s status=%d proto=%s error=%v", method, path, resp.StatusCode, resp.Proto, err)
		}
		if want == 200 || want == 201 {
			if resp.Header.Get("X-Actual-Origin") != "yes" {
				t.Fatal("not real origin")
			}
		}
		return b
	}
	if got := request("GET", "/real-site", "", "", "", 200); !bytes.Equal(got, payload) {
		t.Fatal("origin body not streamed intact")
	}
	if got := request("HEAD", "/real-site", "", "", "", 200); len(got) != 0 {
		t.Fatal("HEAD has a body")
	}
	if got := request("POST", "/submit?a=1", "website content", "Basic website-auth", "", 201); string(got) != "accepted" {
		t.Fatal("POST body not preserved")
	}
	previous := visits.Load()
	request("GET", "/real-site", "", "bearer "+secret, "", 403)
	request("GET", "/real-site", "", "", "foreign.invalid", 403)
	request("GET", connectIPPath, "", "", "", 403)
	if visits.Load() != previous {
		t.Fatal("forbidden requests reached origin")
	}
	packet := testPacket()
	packet[8] = 64
	pipe.toClient <- packet
	select {
	case got := <-serverPipe.toServer:
		if !bytes.Equal(got, packet) {
			t.Fatal("private path disturbed by web origin")
		}
	case <-ctx.Done():
		t.Fatal("private packet unavailable")
	}
	origin.Close()
	request("GET", "/real-site", "", "", "", 502)
	reply := bytes.Clone(packet)
	copy(reply[12:16], own.AsSlice())
	copy(reply[16:20], peer.AsSlice())
	serverPipe.toClient <- reply
	select {
	case got := <-pipe.toServer:
		if !bytes.Equal(got, reply) {
			t.Fatal("origin outage affected private path")
		}
	case <-ctx.Done():
		t.Fatal("private reverse packet unavailable")
	}
}
