//go:build linux

package masque

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const connectIPPath = "/.well-known/masque/ip/"

// h3Stream is the public quic-go HTTP/3 request-stream surface shared by
// client and listener. The library owns QUIC framing, congestion, TLS and
// stream demultiplexing; STL owns exact private-pair admission.
type h3Stream interface {
	io.Reader
	io.Writer
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	StreamID() quic.StreamID
	SetDeadline(time.Time) error
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
}

func stopH3Stream(s h3Stream) {
	s.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	s.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
}

func h3QUICConfig() *quic.Config {
	// No 0-RTT admission. Connection liveness does not imply private-IP
	// reachability. Let QUIC perform its own PMTU discovery.
	return &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 12 * time.Second,
		MaxIdleTimeout: masqueH2PeerIdleLimit, KeepAlivePeriod: masqueH2ProbeInterval}
}

type H3Client struct {
	conn      *quic.Conn
	socket    *net.UDPConn
	stream    *http3.RequestStream
	closeOnce sync.Once
}

func (c *H3Client) Close() error {
	c.closeOnce.Do(func() {
		stopH3Stream(c.stream)
		_ = c.conn.CloseWithError(0, "closed")
		if c.socket != nil {
			_ = c.socket.Close()
		}
	})
	return nil
}

// DialH3 uses an explicit UDP endpoint with the original TLS identity.
// No H2 fallback and no early-data CONNECT is attempted.
func DialH3(ctx context.Context, cfg H2Config, local netip.Addr) (_ *H3Client, resultErr error) {
	if err := validateH2Config(cfg); err != nil {
		return nil, err
	}
	if cfg.Username != "" || cfg.Password != "" || (cfg.Path != "" && cfg.Path != connectIPPath) {
		return nil, errors.New("MASQUE H3 requires the fixed CONNECT-IP request and paired authentication")
	}
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	handshake, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tc := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: cfg.ServerName,
		RootCAs: cfg.Roots, NextProtos: []string{http3.NextProtoH3}}
	if cfg.ClientCert != nil {
		tc.Certificates = []tls.Certificate{*cfg.ClientCert}
	}
	remote, err := net.ResolveUDPAddr("udp", cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("MASQUE H3 endpoint resolution failed: %w", err)
	}
	var socket *net.UDPConn
	var conn *quic.Conn
	if local.IsValid() {
		if local.IsUnspecified() || local.IsMulticast() {
			return nil, errors.New("MASQUE H3 local endpoint invalid")
		}
		network := "udp6"
		if local.Is4() {
			network = "udp4"
		}
		socket, err = net.ListenUDP(network, &net.UDPAddr{IP: net.IP(local.AsSlice())})
		if err != nil {
			return nil, fmt.Errorf("MASQUE H3 local socket failed: %w", err)
		}
		conn, err = quic.Dial(handshake, socket, remote, tc, h3QUICConfig())
	} else {
		conn, err = quic.DialAddr(handshake, cfg.Address, tc, h3QUICConfig())
	}
	defer func() {
		if resultErr != nil {
			if conn != nil {
				_ = conn.CloseWithError(0, "closed")
			}
			if socket != nil {
				_ = socket.Close()
			}
		}
	}()
	if err != nil {
		return nil, fmt.Errorf("MASQUE H3 QUIC/TLS handshake failed: %w", err)
	}
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	select {
	case <-handshake.Done():
		return nil, handshake.Err()
	case <-client.Context().Done():
		return nil, errors.New("MASQUE H3 connection closed before settings")
	case <-client.ReceivedSettings():
	}
	if settings := client.Settings(); settings == nil || !settings.EnableExtendedConnect || !settings.EnableDatagrams {
		return nil, errors.New("MASQUE H3 peer did not negotiate CONNECT and datagrams")
	}
	stream, err := client.OpenRequestStream(handshake)
	if err != nil {
		return nil, err
	}
	deadline, _ := handshake.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// Request context only governs the handshake. The established stream
	// is governed by its connection and the caller's packet-session context.
	_, port, _ := net.SplitHostPort(cfg.Address)
	url := "https://" + net.JoinHostPort(cfg.ServerName, port) + connectIPPath
	req, err := http.NewRequestWithContext(handshake, http.MethodConnect, url, nil)
	if err != nil {
		return nil, errors.New("MASQUE H3 invalid request authority")
	}
	req.Proto = "connect-ip"
	req.Header.Set("Capsule-Protocol", "?1")
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}
	if err := stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	res, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, &rejectedConnect{message: fmt.Sprintf("MASQUE H3 CONNECT rejected: HTTP %d", res.StatusCode)}
	}
	capsule := res.Header.Values("Capsule-Protocol")
	if len(capsule) != 1 || !capsuleProtocolTrue(capsule[0]) ||
		len(res.Header.Values("Content-Type")) != 0 || len(res.Header.Values("Content-Length")) != 0 {
		return nil, errors.New("MASQUE H3 invalid CONNECT response")
	}
	// STL peers issue one exact /32 assignment, not a general routed proxy.
	if err := readH3Assignment(stream, cfg.ExpectedIPv4); err != nil {
		return nil, err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &H3Client{conn: conn, socket: socket, stream: stream}, nil
}

func readH3Varint(r io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(r, b[:1]); err != nil {
		return 0, err
	}
	size := 1 << (b[0] >> 6)
	if _, err := io.ReadFull(r, b[1:size]); err != nil {
		return 0, err
	}
	v, _, err := readVarint(b[:size])
	return v, err
}

func readH3Capsule(r io.Reader) (uint64, []byte, error) {
	kind, err := readH3Varint(r)
	if err != nil {
		return 0, nil, err
	}
	size, err := readH3Varint(r)
	if err != nil {
		return 0, nil, err
	}
	if size > maxCapsule {
		return 0, nil, errors.New("MASQUE H3 capsule exceeds bound")
	}
	b := make([]byte, int(size))
	_, err = io.ReadFull(r, b)
	return kind, b, err
}

func readH3Assignment(r io.Reader, expected netip.Addr) error {
	kind, b, err := readH3Capsule(r)
	if err != nil {
		return fmt.Errorf("MASQUE H3 assignment unavailable: %w", err)
	}
	if kind != capsuleAddressAssign {
		return errors.New("MASQUE H3 expected private address assignment")
	}
	// Exactly one unsolicited /32; no other address or route can be adopted.
	requestID, n, err := readVarint(b)
	if err != nil || requestID != 0 || len(b[n:]) != 6 || b[n] != 4 || b[len(b)-1] != 32 {
		return errors.New("MASQUE H3 invalid private address assignment")
	}
	count := 0
	err = decodeAddressAssign(b, func(p netip.Prefix) error {
		count++
		if p != netip.PrefixFrom(expected, 32) {
			return errors.New("MASQUE H3 unexpected private address")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("MASQUE H3 address assignment ambiguous")
	}
	return nil
}

func h3AddressAssignment(peer netip.Addr) []byte {
	assignment := append([]byte{0, 4}, peer.AsSlice()...)
	assignment = append(assignment, 32)
	b, _ := appendVarint(nil, capsuleAddressAssign)
	b, _ = appendVarint(b, uint64(len(assignment)))
	return append(b, assignment...)
}

type h3ConnectionKey struct{}

type H3Server struct {
	cfg    H2ListenConfig
	pipe   PrivatePacketIO
	mu     sync.Mutex
	active bool
	origin *webOriginProxy
}

func NewH3Server(cfg H2ListenConfig, pipe PrivatePacketIO) (*H3Server, error) {
	if err := validateH2ListenConfig(cfg); err != nil {
		return nil, err
	}
	if pipe == nil {
		return nil, errors.New("MASQUE H3 private packet interface unavailable")
	}
	s := &H3Server{cfg: cfg, pipe: pipe}
	if cfg.WebOrigin != "" {
		if !cfg.PublicTLS {
			return nil, errors.New("operator web origin requires public TLS with independent tunnel bearer authentication")
		}
		origin, err := newWebOriginProxy(cfg.WebOrigin)
		if err != nil {
			return nil, err
		}
		s.origin = origin
	}
	return s, nil
}

// ServePacketConn borrows an already-bound UDP socket. Binding before
// starting the owned TUN avoids reporting readiness for an occupied port.
func (s *H3Server) ServePacketConn(ctx context.Context, socket net.PacketConn) error {
	if s.origin != nil {
		defer s.origin.transport.CloseIdleConnections()
	}
	tc := serverTLSConfig(s.cfg)
	tc.MinVersion = tls.VersionTLS13
	tc.NextProtos = []string{http3.NextProtoH3}
	tc.SessionTicketsDisabled = true
	server := &http3.Server{TLSConfig: tc, QUICConfig: h3QUICConfig(), EnableDatagrams: true,
		Handler: http.HandlerFunc(s.serveRequest), MaxHeaderBytes: 16384, ReadHeaderTimeout: 12 * time.Second,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, h3ConnectionKey{}, c)
		}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			_ = server.Close()
		case <-stop:
		}
	}()
	err := server.Serve(socket)
	close(stop)
	_ = server.Close()
	<-done
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *H3Server) serveRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		if !s.cfg.PublicTLS || !publicHTTPAuthorityMatches(s.cfg.TLSServerName, s.cfg.ListenAddress, r.Host) ||
			r.Method == http.MethodTrace || r.Header.Get("Upgrade") != "" ||
			containsTunnelBearer(r.Header, s.cfg.BearerToken) ||
			path.Clean(r.URL.Path) == strings.TrimSuffix(connectIPPath, "/") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if s.origin != nil {
			s.origin.handler.ServeHTTP(w, r)
			return
		}
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "STL MASQUE HTTP/3 endpoint\n")
		}
		return
	}
	_, port, _ := net.SplitHostPort(s.cfg.ListenAddress)
	capsule := r.Header.Values("Capsule-Protocol")
	auth := r.Header.Values("Authorization")
	if r.Proto != "connect-ip" || r.URL.Path != connectIPPath || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.Host != net.JoinHostPort(s.cfg.TLSServerName, port) ||
		len(capsule) != 1 || !capsuleProtocolTrue(capsule[0]) ||
		len(r.Header.Values("Content-Length")) != 0 || r.ContentLength > 0 ||
		len(r.Header.Values("Content-Type")) != 0 || len(r.TransferEncoding) != 0 ||
		(s.cfg.PublicTLS && (len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), append([]byte("Bearer "), s.cfg.BearerToken...)) != 1)) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	conn, connOK := r.Context().Value(h3ConnectionKey{}).(*quic.Conn)
	settings, ok := w.(http3.Settingser)
	streamer, canStream := w.(http3.HTTPStreamer)
	if !ok || !canStream || !connOK {
		http.Error(w, "Unavailable", http.StatusServiceUnavailable)
		return
	}
	timer := time.NewTimer(12 * time.Second)
	defer timer.Stop()
	select {
	case <-r.Context().Done():
		return
	case <-timer.C:
		http.Error(w, "Settings required", http.StatusBadRequest)
		return
	case <-settings.ReceivedSettings():
	}
	if settings.Settings() == nil || !settings.Settings().EnableDatagrams {
		http.Error(w, "Datagrams required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		http.Error(w, "Link busy", http.StatusConflict)
		return
	}
	s.active = true
	s.mu.Unlock()
	attempt := s.cfg.events.begin()
	established := false
	var sessionErr error
	defer func() {
		// runH3PacketSession selects its initiating result before stream/
		// connection teardown. The request context can now be cancelled.
		s.cfg.events.finish(attempt, established, sessionErr)
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
	}()
	// Hold ownership until all previous private packet workers stop.
	rc := http.NewResponseController(w)
	if sessionErr = rc.SetWriteDeadline(time.Now().Add(12 * time.Second)); sessionErr != nil {
		return
	}
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(http.StatusOK)
	if sessionErr = rc.Flush(); sessionErr != nil {
		return
	}
	stream := streamer.HTTPStream()
	defer stopH3Stream(stream)
	if _, sessionErr = stream.Write(h3AddressAssignment(s.cfg.PeerIPv4)); sessionErr != nil {
		return
	}
	if sessionErr = stream.SetDeadline(time.Time{}); sessionErr != nil {
		return
	}
	established = true
	s.cfg.events.emit(attempt, "session_established", "", 0)
	sessionErr = runH3PacketSession(r.Context(), stream, s.pipe, s.cfg.LocalIPv4, s.cfg.PeerIPv4, func() { _ = conn.CloseWithError(0, "closed") })
}

// Run is blocking and returns only when all datapath workers have retired.
func (c *H3Client) Run(ctx context.Context, pipe PrivatePacketIO, own, peer netip.Addr) error {
	return runH3PacketSession(ctx, c.stream, pipe, own, peer, func() { _ = c.Close() })
}

func runH3PacketSession(parent context.Context, stream h3Stream, pipe PrivatePacketIO, own, peer netip.Addr, closeConnection func()) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	var wg sync.WaitGroup
	// Publish the first worker failure or parent termination before any
	// stream/connection close can introduce secondary cancellation errors.
	run := func(fn func() error) { wg.Go(func() { cancel(fn()) }) }
	run(func() error {
		// Read the reliable control stream so FIN/RST, unexpected route or
		// address changes and oversized control messages retire the session.
		// Unknown extension capsules are skipped, not acted upon.
		for {
			kind, _, err := readH3Capsule(stream)
			if err != nil {
				return err
			}
			if kind == capsuleDatagram || kind == capsuleAddressAssign || kind == 2 || kind == 3 {
				return errors.New("MASQUE H3 unexpected control capsule")
			}
		}
	})
	run(func() error {
		for {
			raw, err := stream.ReceiveDatagram(ctx)
			if err != nil {
				return err
			}
			id, n, err := readVarint(raw)
			if err != nil || id != 0 {
				continue
			}
			packet := raw[n:]
			allow, err := validateInboundIPv4Packet(packet, peer, own)
			if err != nil {
				return err
			}
			if allow {
				if err := pipe.WritePacket(ctx, packet); err != nil {
					return err
				}
			}
		}
	})
	run(func() error {
		for {
			packets, err := readPrivateBurst(ctx, pipe, own, peer)
			if err != nil {
				return err
			}
			for _, packet := range packets {
				if err := ctx.Err(); err != nil {
					return err
				}
				wire := append(make([]byte, 1, len(packet)+1), packet...)
				err := stream.SendDatagram(wire)
				if err == nil {
					continue
				}
				var tooLarge *quic.DatagramTooLargeError
				if !errors.As(err, &tooLarge) {
					return err
				}
				prefix, _ := appendVarint(nil, uint64(stream.StreamID()/4))
				// The error describes the current QUIC DATAGRAM payload,
				// including the H3 quarter-stream and CONNECT-IP context IDs.
				// It is not an outer-path MTU observation.
				limit := int(tooLarge.MaxDatagramPayloadSize) - len(prefix) - 1
				if feedback := h3IPv4TooBig(packet, peer, own, limit); feedback != nil {
					if err := pipe.WritePacket(ctx, feedback); err != nil {
						return err
					}
				}
			}
		}
	})
	<-ctx.Done()
	result := context.Cause(ctx)
	stopH3Stream(stream)
	// quic-go SendDatagram can block on its bounded connection send queue;
	// closing just the request stream does not release that wait. This
	// connection is dedicated to the accepted private session.
	closeConnection()
	wg.Wait()
	return result
}

// RFC 1191: report the current encapsulatable IPv4 size to the *local*
// source. Never silently switch to reliable capsules, truncate the packet,
// decrement its TTL or advertise a made-up MTU. Don't answer ICMP errors
// or noninitial fragments with another ICMP error.
func h3IPv4TooBig(packet []byte, peer, own netip.Addr, limit int) []byte {
	if limit < 68 || limit >= len(packet) || len(packet) < 20 || packet[0]>>4 != 4 {
		return nil
	}
	header := int(packet[0]&15) * 4
	if header < 20 || header > len(packet) || binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
		return nil
	}
	if packet[9] == 1 && len(packet) > header {
		switch packet[header] {
		case 3, 4, 5, 11, 12:
			return nil
		}
	}
	quote := min(len(packet), header+8)
	out := make([]byte, 28+quote)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	out[8], out[9] = 64, 1
	copy(out[12:16], peer.AsSlice())
	copy(out[16:20], own.AsSlice())
	out[20], out[21] = 3, 4
	binary.BigEndian.PutUint16(out[26:28], uint16(limit))
	copy(out[28:], packet[:quote])
	binary.BigEndian.PutUint16(out[22:24], h3Checksum(out[20:]))
	binary.BigEndian.PutUint16(out[10:12], h3Checksum(out[:20]))
	return out
}
func h3Checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}
