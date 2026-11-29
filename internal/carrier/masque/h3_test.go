//go:build linux

package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestNativeH3AuthenticatedDatagramsAndReconnect(t *testing.T) {
	for _, public := range []bool{false, true} {
		name := "mtls"
		if public {
			name = "bearer"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cert, roots := testTLS(t)
			identity, pin := testClientIdentity(t)
			own := netip.MustParseAddr("10.251.95.1")
			peer := netip.MustParseAddr("10.251.95.2")
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			serverPipe := &channelPrivatePipe{toClient: make(chan []byte, 8), toServer: make(chan []byte, 8)}
			events := newSessionEvents("lnk_0123456789abcdef0123456789abcdef", "listen", "h3")
			var observed []SessionEvent
			events.write = func(e SessionEvent) { observed = append(observed, e) }
			cfg := H2ListenConfig{events: events, ListenAddress: socket.LocalAddr().String(), TLSServerName: "masque-test.invalid", ServerCert: cert, PeerSPKI: pin, LocalIPv4: own, PeerIPv4: peer}
			cc := H2Config{Address: cfg.ListenAddress, ServerName: cfg.TLSServerName, Roots: roots, ClientCert: &identity, ExpectedIPv4: peer, ConnectTimeout: 2 * time.Second}
			if public {
				cfg.PublicTLS = true
				cfg.PeerSPKI = nil
				cfg.BearerToken = []byte(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{23}, 32)))
				cc.ClientCert = nil
				cc.BearerToken = string(cfg.BearerToken)
			}
			server, err := NewH3Server(cfg, serverPipe)
			if err != nil {
				t.Fatal(err)
			}
			serverDone := make(chan error, 1)
			go func() { serverDone <- server.ServePacketConn(ctx, socket) }()
			defer func() {
				cancel()
				select {
				case err := <-serverDone:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(3 * time.Second):
					t.Error("server did not retire")
				}
				events.mu.Lock()
				defer events.mu.Unlock()
				if len(observed) < 5 || observed[0].Event != "attempt_started" || observed[1].Event != "session_established" || observed[2].Event != "session_ended" || observed[3].Attempt != 2 {
					t.Errorf("H3 listener event/reconnect history incorrect: %+v", observed)
				}
			}()
			local := netip.MustParseAddr("127.0.0.1")
			bad := cc
			if public {
				bad.BearerToken = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{24}, 32))
			} else {
				other, _ := testClientIdentity(t)
				bad.ClientCert = &other
			}
			if c, e := DialH3(ctx, bad, local); e == nil {
				c.Close()
				t.Fatal("unauthorized client admitted")
			}
			wrong := cc
			wrong.ServerName = "incorrect.invalid"
			if c, e := DialH3(ctx, wrong, local); e == nil {
				c.Close()
				t.Fatal("wrong server name admitted")
			}
			c, err := DialH3(ctx, cc, local)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.conn.ConnectionState().TLS.Version != tls.VersionTLS13 || c.conn.ConnectionState().TLS.NegotiatedProtocol != "h3" {
				t.Fatal("not TLS1.3/H3")
			}
			if second, e := DialH3(ctx, cc, local); e == nil {
				second.Close()
				t.Fatal("concurrent private ownership granted")
			}
			clientPipe := &channelPrivatePipe{toClient: make(chan []byte, 8), toServer: make(chan []byte, 8)}
			runCtx, stop := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- c.Run(runCtx, clientPipe, peer, own) }()
			defer stop()
			send := testPacket()
			send[8] = 64
			clientPipe.toClient <- send
			select {
			case got := <-serverPipe.toServer:
				if !bytes.Equal(send, got) {
					t.Fatalf("packet changed: %x != %x", send, got)
				}
			case <-ctx.Done():
				t.Fatal("client to server timed out")
			}
			reply := bytes.Clone(send)
			copy(reply[12:16], own.AsSlice())
			copy(reply[16:20], peer.AsSlice())
			serverPipe.toClient <- reply
			select {
			case got := <-clientPipe.toServer:
				if !bytes.Equal(reply, got) {
					t.Fatal("reverse datagram changed")
				}
			case <-ctx.Done():
				t.Fatal("server to client timed out")
			}
			big := make([]byte, 8000)
			copy(big, send)
			binary.BigEndian.PutUint16(big[2:4], uint16(len(big)))
			big[9] = 17
			big[6] = 0x40
			clientPipe.toClient <- big
			select {
			case got := <-clientPipe.toServer:
				if got[9] != 1 || got[20] != 3 || got[21] != 4 || h3Checksum(got[:20]) != 0 || h3Checksum(got[20:]) != 0 {
					t.Fatalf("invalid ICMP feedback: %x", got)
				}
				if size := binary.BigEndian.Uint16(got[26:28]); size < 68 || int(size) >= len(big) {
					t.Fatal("invalid datagram budget", size)
				}
			case <-ctx.Done():
				t.Fatal("oversized datagram feedback missing")
			}
			stop()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("client session workers did not retire")
			}
			var next *H3Client
			for i := 0; i < 20; i++ {
				next, err = DialH3(ctx, cc, local)
				if err == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if err != nil {
				t.Fatal("reconnect failed:", err)
			}
			next.Close()
			cancel()
		})
	}
}

func TestH3RejectsInvalidAddressAssignmentsAndICMPLoops(t *testing.T) {
	own := netip.MustParseAddr("10.251.95.2")
	peer := netip.MustParseAddr("10.251.95.1")
	b := h3AddressAssignment(own)
	if err := readH3Assignment(bytes.NewReader(b), own); err != nil {
		t.Fatal(err)
	}
	if err := readH3Assignment(bytes.NewReader(b), peer); err == nil {
		t.Fatal("wrong /32 accepted")
	}
	if err := readH3Assignment(bytes.NewReader(b[:len(b)-1]), own); err == nil {
		t.Fatal("truncated assignment accepted")
	}
	packet := testPacket()
	packet[9] = 1
	packet[20] = 3
	if h3IPv4TooBig(packet, peer, own, 20) != nil {
		t.Fatal("invalid ICMP feedback")
	}
	packet = append(packet, make([]byte, 1000)...)
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	if h3IPv4TooBig(packet, peer, own, 1000) != nil {
		t.Fatal("ICMP error loop")
	}
	packet[9] = 17
	packet[7] = 1
	if h3IPv4TooBig(packet, peer, own, 1000) != nil {
		t.Fatal("noninitial fragment ICMP error")
	}
}
