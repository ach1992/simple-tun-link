//go:build linux

package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
			case err := <-done:
				if !errors.Is(err, context.Canceled) || sessionReason(err) != "context_ended" {
					t.Fatalf("client cancellation reason lost: %v", err)
				}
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
			defer next.Close()
			// A caller deadline on an established H3 session must retain
			// deadline attribution through cancellation of all three workers.
			expired, stopDeadline := context.WithDeadline(ctx, time.Now().Add(-time.Second))
			defer stopDeadline()
			if err := next.Run(expired, clientPipe, peer, own); !errors.Is(err, context.DeadlineExceeded) || sessionReason(err) != "timeout" {
				t.Fatalf("client deadline reason lost: %v", err)
			}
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

// Fail an ordinary local packet write while the other worker is still
// reading. The listener's own stream/connection teardown must not replace
// the initiating datapath error or release ownership ahead of worker exit.
type h3SessionFailurePipe struct {
	channelPrivatePipe
	entered, exiting, release chan struct{}
	reads, writes             atomic.Int32
}

func (p *h3SessionFailurePipe) ReadPackets(ctx context.Context) ([][]byte, error) {
	if p.reads.Add(1) == 1 {
		close(p.entered)
		<-ctx.Done()
		close(p.exiting)
		<-p.release
		return nil, ctx.Err()
	}
	packet, err := p.ReadPacket(ctx)
	if err != nil {
		return nil, err
	}
	return [][]byte{packet}, nil
}

func (p *h3SessionFailurePipe) WritePacket(ctx context.Context, packet []byte) error {
	if p.writes.Add(1) == 1 {
		return errors.New("fixture local packet write failed")
	}
	return p.channelPrivatePipe.WritePacket(ctx, packet)
}

func TestH3SessionPreservesDatapathFailureThroughTeardownAndReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cert, roots := testTLS(t)
	identity, pin := testClientIdentity(t)
	own, peer := netip.MustParseAddr("10.251.95.1"), netip.MustParseAddr("10.251.95.2")
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	pipe := &h3SessionFailurePipe{channelPrivatePipe: channelPrivatePipe{toClient: make(chan []byte, 8), toServer: make(chan []byte, 8)}, entered: make(chan struct{}), exiting: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(pipe.release) }) }
	events := newSessionEvents("lnk_0123456789abcdef0123456789abcdef", "listen", "h3")
	ended := make(chan SessionEvent, 4)
	events.write = func(e SessionEvent) {
		if e.Event == "session_ended" {
			ended <- e
		}
	}
	cfg := H2ListenConfig{events: events, ListenAddress: socket.LocalAddr().String(), TLSServerName: "masque-test.invalid", ServerCert: cert, PeerSPKI: pin, LocalIPv4: own, PeerIPv4: peer}
	srv, err := NewH3Server(cfg, pipe)
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- srv.ServePacketConn(ctx, socket) }()
	defer func() {
		release()
		cancel()
		select {
		case err := <-serverDone:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("H3 server did not retire")
		}
	}()
	cc := H2Config{Address: cfg.ListenAddress, ServerName: cfg.TLSServerName, Roots: roots, ClientCert: &identity, ExpectedIPv4: peer, ConnectTimeout: time.Second}
	local := netip.MustParseAddr("127.0.0.1")
	c, err := DialH3(ctx, cc, local)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-pipe.entered:
	case <-ctx.Done():
		t.Fatal("outbound worker did not enter")
	}
	packet := testPacket()
	if err := c.stream.SendDatagram(append([]byte{0}, packet...)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pipe.exiting:
	case <-ctx.Done():
		t.Fatal("initiating write failure did not cancel other worker")
	}
	if next, err := DialH3(ctx, cc, local); next != nil || err == nil {
		if next != nil {
			next.Close()
		}
		t.Fatal("overlapping H3 packet owner admitted")
	} else {
		var rejected *rejectedConnect
		if !errors.As(err, &rejected) {
			t.Fatalf("expected classified busy rejection: %v", err)
		}
	}
	select {
	case event := <-ended:
		t.Fatalf("session ended before reader retired: %+v", event)
	default:
	}
	release()
	select {
	case event := <-ended:
		if event.Attempt != 1 || event.ReasonCode != "session_error" {
			t.Fatalf("initiating datapath error lost: %+v", event)
		}
	case <-ctx.Done():
		t.Fatal("termination event absent")
	}
	var next *H3Client
	for i := 0; i < 30; i++ {
		next, err = DialH3(ctx, cc, local)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.stream.SendDatagram(append([]byte{0}, packet...)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-pipe.toServer:
		if !bytes.Equal(got, packet) {
			t.Fatal("reconnected packet changed")
		}
	case <-ctx.Done():
		t.Fatal("reconnected owner cannot deliver packet")
	}
}
