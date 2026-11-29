package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	ipipbackend "github.com/ach1992/simple-tun-link/internal/backend/ipip"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

// Used only for manual GRE Native. GRE keys are nonsecret receive selectors,
// not credentials; enabling a key here makes manual pairing of an already
// configured keyed-GRE peer possible without copying a Setup Link.
func askManualGREKey(p createPrompts) (domain.GREOptions, error) {
	fmt.Fprintln(p.out, "Manual GRE uses the SAME receive key on BOTH servers if keyed.")
	fmt.Fprintln(p.out, "Copy that key from My tunnels -> Connection details on the first server.")
	for {
		value, err := p.ask("GRE receive key (Enter=none/unkeyed, or decimal key from OTHER server; q=back): ")
		if err != nil {
			return domain.GREOptions{}, err
		}
		if value == "" || strings.EqualFold(value, "off") {
			fmt.Fprintln(p.out, "GRE key: none (unkeyed). This is NOT encrypted.")
			return domain.GREOptions{}, nil
		}
		key, err := strconv.ParseUint(value, 10, 32)
		if err == nil {
			fmt.Fprintf(p.out, "GRE key: %d (not an encryption key). Configure the SAME number on both servers.\n", key)
			return domain.GREOptions{KeyEnabled: true, Key: uint32(key)}, nil
		}
		menuProse(p.out, "Enter an unsigned decimal GRE key (0 through 4294967295), or press Enter for none.")
	}
}

// Render manual explanations unchanged for ordinary terminals and redirected
// output. Only narrow real PTYs wrap their human prose at word boundaries;
// saved addresses, keys and other individual tokens are never rewritten.
func menuConnectionDetail(out io.Writer, format string, args ...any) {
	line := strings.TrimSuffix(fmt.Sprintf(format, args...), "\n")
	if cols := menuColumns(out); cols >= 24 && len(line) > cols && !menuCopyable(line) {
		menuProse(out, line)
		return
	}
	fmt.Fprintln(out, line)
}

// Read-only copy block derived from the canonical persisted Link (never
// external network observations). The values are a two-server plan, not
// evidence that the remote host is configured or reachable. No credential
// store is read and no private/PSK key is reconstructed.
func printManualConnectionDetails(out io.Writer, l domain.Link) {
	menuSection(out, "Two-server connection details / saved")
	menuField(out, "Type", fmt.Sprintf("%s / %s", l.Backend, l.Encapsulation))
	menuCopyLine(out, "Saved ID / advanced CLI", string(l.ID))
	menuField(out, "Local endpoint", l.Underlay.Local.String())
	menuField(out, "Remote endpoint", l.Underlay.Peer.String())
	menuField(out, "Local tunnel IP", l.Addresses.Local.String())
	menuField(out, "Remote tunnel IP", l.Addresses.Peer.String())
	menuField(out, "Local MTU", humanMTUPolicy(l.MTU))

	menuSection(out, "Manual setup on the other server")
	menuConnectionDetail(out, "  Other server's PEER connection IP: %s  (THIS server)\n", l.Underlay.Local)
	menuConnectionDetail(out, "  Other server's OWN tunnel IP:      %s\n", l.Addresses.Peer.Addr())
	menuConnectionDetail(out, "  Other server's PEER tunnel IP:     %s\n", l.Addresses.Local.Addr())
	menuConnectionDetail(out, "  Reverse the exact saved prefixes: local %s, peer %s.\n", l.Addresses.Peer, l.Addresses.Local)

	switch l.Backend {
	case domain.BackendGRE:
		if l.GRE.KeyEnabled {
			menuConnectionDetail(out, "  GRE receive key: %d (must match both sides; NOT encryption)\n", l.GRE.Key)
		} else {
			menuConnectionDetail(out, "  GRE receive key: none/unkeyed (press Enter at manual-key prompt)")
		}
		menuConnectionDetail(out, "  GRE TTL=%d TOS=%d PMTU enabled=%t checksum=%t sequence=%t\n",
			l.GRE.TTL, l.GRE.TOS, !l.GRE.DisablePMTUD, l.GRE.Checksum, l.GRE.Sequence)
		if l.Encapsulation == domain.EncapNative {
			menuConnectionDetail(out, "  OTHER server menu: Create tunnel -> 4 Manual -> 1 GRE Native.")
			menuConnectionDetail(out, "  Carrier: IP protocol 47 (GRE), NOT TCP/UDP port 47.")
		} else {
			menuConnectionDetail(out, "  UDP encapsulation: %s, configured receive UDP port: %d\n", l.Encapsulation, l.GRE.UDPPort)
			menuConnectionDetail(out, "  For FOU/GUE use My tunnels -> Share Setup Link (manual menu is Native only).")
		}
		menuConnectionDetail(out, "  GRE traffic is NOT encrypted or authenticated.")
	case domain.BackendL2TPv3:
		menuConnectionDetail(out, "  L2TPv3 Direct-IP uses IPv4 protocol 115; it is NOT TCP/UDP port 115.")
		menuConnectionDetail(out, "  Pair the OTHER server with My tunnels -> Share Setup Link / Import.")
		menuConnectionDetail(out, "  Both endpoints share Link ID for reciprocal tunnel/session IDs and private Ethernet neighbors.")
		menuConnectionDetail(out, "  L2TPv3 is plaintext and unauthenticated; verify actual peer traffic.")
	case domain.BackendIPIP:
		if l.Encapsulation == domain.EncapNative {
			menuConnectionDetail(out, "  OTHER server menu: Create tunnel -> 4 Manual -> 2 IPIP Native.")
			menuConnectionDetail(out, "  Carrier: IP protocol 4 (IPIP), NOT TCP/UDP port 4.")
		} else {
			port, _ := ipipbackend.UDPPort(l)
			menuConnectionDetail(out, "  UDP encapsulation: %s, receive UDP port: %d (exact peer match)\n", l.Encapsulation, port)
			menuProse(out, "  For IPIP FOU/GUE use My tunnels -> Share Setup Link; the peer receives the same UDP port.")
		}
		menuConnectionDetail(out, "  IPIP traffic is NOT encrypted or authenticated.")
	case domain.BackendWireGuard:
		menuProse(out, "  WireGuard: encrypted UDP; do NOT assume these addresses alone will pair the other server.")
		menuConnectionDetail(out, "  THIS server UDP listen port: %d | OTHER server UDP listen port: %d\n", l.WireGuard.ListenPort, l.WireGuard.PeerPort)
		menuCopyLine(out, "THIS server PUBLIC key", l.WireGuard.LocalPublicKey)
		menuCopyLine(out, "OTHER server PUBLIC key", l.WireGuard.PeerPublicKey)
		menuProse(out, "  The original protected receiver offer remains available via My tunnels -> Share -> SHOW.")
		menuProse(out, "  Deleted/lost receiver secrets cannot be regenerated from ordinary saved Link State.")
	case domain.BackendWireGuardWSS:
		// Public per-Link topology is safe to inspect on either peer. It
		// never substitutes for the original sensitive receiver offer.
		menuField(out, "WSS role", l.WSS.Role+" (this server)")
		menuField(out, "WSS TLS TCP port", strconv.Itoa(int(l.WSS.TCPPort)))
		menuField(out, "Public TLS", strconv.FormatBool(l.WSS.PublicTLS))
		if l.WSS.TLSServerName != "" {
			menuField(out, "TLS server name", safeMenuText(l.WSS.TLSServerName))
		}
		if l.WSS.Role == "dial" {
			menuField(out, "Local WSS forward UDP", strconv.Itoa(int(l.WSS.ForwardUDPPort))+" (loopback only)")
		}
		menuField(out, "WG UDP local / peer", fmt.Sprintf("%d / %d (private, guarded)", l.WireGuard.ListenPort, l.WireGuard.PeerPort))
		menuCopyLine(out, "THIS server WG PUBLIC key", l.WireGuard.LocalPublicKey)
		menuCopyLine(out, "OTHER server WG PUBLIC key", l.WireGuard.PeerPublicKey)
		menuProse(out, "  OTHER server role is the reverse (listen/dial). WireGuard stays private behind authenticated WSS/TLS.")
		menuProse(out, "  WSS cannot be paired from this public-only view. Use the ORIGINAL sender's protected receiver offer.")
		menuProse(out, "  If this server IMPORTED the Link, request the original offer from its creator; never regenerate active private keys.")
		menuProse(out, "  Run Check connection for peer ICMP; Connection details alone do not prove traffic.")
	case domain.BackendMASQUE:
		menuField(out, "MASQUE role", l.MASQUE.Role+" (this server)")
		menuField(out, "MASQUE transport", l.MASQUE.TransportName())
		menuField(out, "MASQUE HTTPS "+l.MASQUE.SocketProtocol()+" port", strconv.Itoa(int(l.MASQUE.Port())))
		menuField(out, "TLS server name", safeMenuText(l.MASQUE.TLSServerName))
		if l.MASQUE.ServerTrust == domain.MASQUEServerTrustSystem {
			menuField(out, "Server certificate trust", "System CA store")
		} else {
			menuField(out, "Server certificate trust", "Dedicated Link CA")
		}
		menuField(out, "Private L3 route", l.Addresses.Peer.String()+" over owned TUN")
		menuProse(out, "Peer role is reversed; private mTLS handoff is required for the original peer. No public-only configuration can recreate private identity.")
		menuProse(out, "Saved settings alone do not prove an authenticated CONNECT-IP session or successful private traffic.")
	case domain.BackendWireGuardQUIC:
		// Public per-Link topology is safe to inspect on either peer. It
		// never substitutes for the original sensitive receiver offer.
		menuField(out, "QUIC role", l.QUIC.Role+" (this server)")
		menuField(out, "QUIC obfuscation", publicQUICObfuscation(l.QUIC.Obfuscation))
		menuField(out, "Public HTTP/3", strconv.FormatBool(l.QUIC.PublicHTTP3))
		menuField(out, "QUIC TLS UDP port", strconv.Itoa(int(l.QUIC.UDPPort)))
		if l.QUIC.TLSServerName != "" {
			menuField(out, "TLS server name", safeMenuText(l.QUIC.TLSServerName))
		}
		if l.QUIC.Role == "dial" {
			menuField(out, "Local QUIC forward UDP", strconv.Itoa(int(l.QUIC.ForwardUDPPort))+" (loopback only)")
		}
		menuField(out, "WG UDP local / peer", fmt.Sprintf("%d / %d (private, guarded)", l.WireGuard.ListenPort, l.WireGuard.PeerPort))
		menuCopyLine(out, "THIS server WG PUBLIC key", l.WireGuard.LocalPublicKey)
		menuCopyLine(out, "OTHER server WG PUBLIC key", l.WireGuard.PeerPublicKey)
		menuProse(out, "  OTHER server role is the reverse (listen/dial). WireGuard stays private behind authenticated QUIC/TLS.")
		menuProse(out, "  QUIC cannot be paired from this public-only view. Use the ORIGINAL sender's protected receiver offer.")
		menuProse(out, "  If this server IMPORTED the Link, request the original offer from its creator; never regenerate active private keys.")
		menuProse(out, "  Run Check connection for peer ICMP; Connection details alone do not prove traffic.")
	case domain.BackendIPsec:
		menuConnectionDetail(out, "  IPsec/IKEv2 uses an independent protected PSK and native-exclusive strongSwan.")
		menuProse(out, "  Public details alone are insufficient: use My tunnels -> Share -> SHOW for the protected receiver offer.")
		menuProse(out, "  An already staged/private receiver PSK cannot be exported from ordinary Link state.")
	default:
		menuConnectionDetail(out, "  This backend is not supported for manual setup; use its canonical Setup Link.")
	}
	menuNotice(out, "WARNING", "Saved settings are NOT a remote connectivity test. Verify both peers.")

}

func humanMTUPolicy(m domain.MTUPolicy) string {
	switch m.Mode {
	case domain.MTUAuto:
		return "Auto (local route estimate, not measured peer PMTU)"
	case domain.MTUManual:
		return fmt.Sprintf("Manual %d bytes", m.Bytes)
	default:
		return "Unmanaged/default"
	}
}
