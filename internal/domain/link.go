package domain

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type LinkID string

type Backend string

type Encapsulation string

const (
	BackendGRE           Backend = "gre"
	BackendIPIP          Backend = "ipip"
	BackendL2TPv3        Backend = "l2tpv3"
	BackendWireGuard     Backend = "wireguard"
	BackendWireGuardWSS  Backend = "wireguard-wss"
	BackendWireGuardQUIC Backend = "wireguard-quic"
	BackendIPsec         Backend = "ipsec"
	BackendMASQUE        Backend = "masque"
	BackendSpoof         Backend = "spoof"

	EncapNative Encapsulation = "native"
	EncapFOU    Encapsulation = "fou"
	EncapGUE    Encapsulation = "gue"
	EncapUDP    Encapsulation = "udp"
	EncapESP    Encapsulation = "esp"
	EncapNATT   Encapsulation = "nat-t"
	EncapTLS    Encapsulation = "tls"
)

// SupportsLocalMTUEdit reports implemented retained and helper-owned transitions.
func (b Backend) SupportsLocalMTUEdit() bool {
	return b == BackendMASQUE || (b != BackendSpoof && b.UsesKernelTXQueue())
}

// SupportsLocalTXQueueEdit reports implemented endpoint-local queue editing.
func (b Backend) SupportsLocalTXQueueEdit() bool {
	return b == BackendMASQUE || b.UsesKernelTXQueue()
}

// UsesKernelTXQueue identifies interfaces whose local queue can be applied
// by the shared Engine transaction, rather than by a helper's creation path.
func (b Backend) UsesKernelTXQueue() bool {
	switch b {
	case BackendGRE, BackendIPIP, BackendL2TPv3, BackendWireGuard, BackendIPsec,
		BackendWireGuardWSS, BackendWireGuardQUIC, BackendSpoof:
		return true
	default:
		return false
	}
}

// SupportsLocalActivation reports implemented local lifecycle transitions.
// Managed helpers and other native adapters need their own qualified transition,
// not a blanket interface-down assumption.
func (b Backend) SupportsLocalActivation() bool {
	return b == BackendGRE || b == BackendIPIP || b == BackendL2TPv3 || b == BackendWireGuard || b == BackendWireGuardWSS || b == BackendWireGuardQUIC || b == BackendMASQUE || b == BackendIPsec || b == BackendSpoof
}

// SupportsNativeRemoveMTURestore identifies adapters with exact native
// reconstruction witnesses. Independent of support for administrative pause.
func (b Backend) SupportsNativeRemoveMTURestore() bool {
	switch b {
	case BackendGRE, BackendIPIP, BackendL2TPv3, BackendWireGuard:
		return true
	default:
		return false
	}
}

type Underlay struct {
	Local netip.Addr `json:"local"`
	Peer  netip.Addr `json:"peer"`
}

type LinkAddresses struct {
	Local netip.Prefix `json:"local"`
	Peer  netip.Prefix `json:"peer"`
}

// MTUPolicy is a comparable endpoint-local desired-state choice. Its zero
// value is a deliberately unmanaged legacy Link and must not change host MTU.
// Managed settings may only be applied by the canonical Engine transaction,
// never by read-only diagnostics or the pairing codec.
type MTUPolicy struct {
	Mode  MTUMode `json:"mode"`
	Bytes int     `json:"bytes,omitempty"`
}

type MTUMode string

const (
	MTUUnmanaged         MTUMode = ""          // legacy field omitted
	MTUUnmanagedExplicit MTUMode = "unmanaged" // v2 explicit opt-out
	MTUAuto              MTUMode = "auto"
	MTUManual            MTUMode = "manual"
)

func (m MTUPolicy) Validate() error {
	switch m.Mode {
	case MTUUnmanaged, MTUUnmanagedExplicit, MTUAuto:
		if m.Bytes != 0 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", "", "", "unmanaged/auto MTU must not carry manual bytes")
		}
	case MTUManual:
		if m.Bytes < 68 || m.Bytes > 65535 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", "", "", "manual MTU must be between 68 and 65535 IPv4 bytes")
		}
	default:
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", "", "", "unsupported MTU policy mode")
	}
	return nil
}

// TXQueuePolicy is endpoint-local. Its zero value performs no queue write.
// Managed distinguishes explicit zero packets from unmanaged operation.
type TXQueuePolicy struct {
	Managed bool   `json:"managed"`
	Packets uint32 `json:"packets"`
}

func (p TXQueuePolicy) Validate() error {
	if !p.Managed && p.Packets != 0 {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", "", "", "unmanaged TX queue must not carry a packet count")
	}
	return nil
}

// SameExceptTXQueue permits only a local policy change, never re-pairing.
func (l Link) SameExceptTXQueue(other Link) bool {
	l.TXQueue, other.TXQueue = TXQueuePolicy{}, TXQueuePolicy{}
	return l == other
}

// GREOptions is the GRE-specific desired configuration carried by a Link.
// The zero value is the simple unkeyed GRE default. KeyEnabled distinguishes
// an explicit GRE key value of zero from an unkeyed tunnel.
type GREOptions struct {
	KeyEnabled   bool   `json:"key_enabled,omitempty"`
	Key          uint32 `json:"key,omitempty"`
	TTL          uint8  `json:"ttl,omitempty"`
	TOS          uint8  `json:"tos,omitempty"`
	DisablePMTUD bool   `json:"disable_pmtud,omitempty"`
	Checksum     bool   `json:"checksum,omitempty"`
	Sequence     bool   `json:"sequence,omitempty"`
	UDPPort      uint16 `json:"udp_port,omitempty"`
}

// IPIP FOU/GUE UDP port. Zero preserves the Link-ID-derived default.
type IPIPOptions struct {
	UDPPort uint16 `json:"udp_port,omitempty"`
}

// WireGuardOptions contains ONLY public configuration. Private keys live in
// the protected per-Link KeyStore, never in desired state or generic JSON.
// Zero options remain decodable for legacy preview-only pairing links; the
// WireGuard activation path must require a complete configuration.
type WireGuardOptions struct {
	LocalPublicKey string `json:"local_public_key,omitempty"`
	PeerPublicKey  string `json:"peer_public_key,omitempty"`
	ListenPort     uint16 `json:"listen_port,omitempty"`
	PeerPort       uint16 `json:"peer_port,omitempty"`
	// Keepalive is a local endpoint policy. Separate values permit asymmetric
	// Quick Link pairing while keeping both peers' preferences explicit.
	LocalKeepalive uint16 `json:"local_keepalive,omitempty"`
	PeerKeepalive  uint16 `json:"peer_keepalive,omitempty"`
}

func (w WireGuardOptions) Validate() error {
	if !canonicalWireGuardPublicKey(w.LocalPublicKey) || !canonicalWireGuardPublicKey(w.PeerPublicKey) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", "", string(BackendWireGuard), "WireGuard requires canonical local and peer public keys")
	}
	if w.LocalPublicKey == w.PeerPublicKey {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", "", string(BackendWireGuard), "WireGuard local and peer public keys must differ")
	}
	return nil
}

func canonicalWireGuardPublicKey(value string) bool {
	if len(value) != 44 {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != value {
		return false
	}
	for _, b := range decoded {
		if b != 0 {
			return true
		}
	}
	return false
}

// WSSOptions describes only the public endpoint-local WSS carrier identity.
// Private TLS keys, trust roots and authorization tokens never enter Link State.
type WSSOptions struct {
	Role           string `json:"role"`
	TCPPort        uint16 `json:"tcp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port,omitempty"`
	TLSServerName  string `json:"tls_server_name,omitempty"`
	PublicTLS      bool   `json:"public_tls,omitempty"`
}

// QUICOptions is the public, endpoint-local Hysteria carrier topology.
// Credentials and executable identities belong to the protected generation,
// not to user-supplied Link configuration.
type QUICOptions struct {
	Role           string `json:"role"`
	UDPPort        uint16 `json:"udp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port,omitempty"`
	TLSServerName  string `json:"tls_server_name,omitempty"`
	Obfuscation    string `json:"obfuscation,omitempty"`
	PublicHTTP3    bool   `json:"public_http3,omitempty"`
}

// MASQUEOptions is endpoint-local public topology for a dedicated authenticated
// RFC 9484 CONNECT-IP Link. No certificates, signing keys, passwords, arbitrary
// executable paths or credentials belong in desired State.
const MASQUEServerTrustSystem = "system"
const (
	MASQUETransportH2 = "h2"
	MASQUETransportH3 = "h3"
)

type MASQUEOptions struct {
	Role           string          `json:"role"`
	TCPPort        uint16          `json:"tcp_port,omitempty"`
	UDPPort        uint16          `json:"udp_port,omitempty"`
	Transport      string          `json:"transport,omitempty"`
	TLSServerName  string          `json:"tls_server_name"`
	PublicTLS      bool            `json:"public_tls,omitempty"`
	ServerTrust    string          `json:"server_trust,omitempty"`
	MaterialSHA256 string          `json:"material_sha256"`
	MTUTuning      MASQUEMTUTuning `json:"mtu_tuning,omitzero"`
}

// An omitted transport is the existing H2 State/material contract. Explicit
// H2 and H3 are both pinned, never auto-negotiated across TCP and UDP.
func (m MASQUEOptions) TransportName() string {
	if m.Transport == "" {
		return MASQUETransportH2
	}
	return m.Transport
}
func (m MASQUEOptions) ValidTransportPort() bool {
	switch m.TransportName() {
	case MASQUETransportH2:
		return m.TCPPort != 0 && m.UDPPort == 0
	case MASQUETransportH3:
		return m.UDPPort != 0 && m.TCPPort == 0
	default:
		return false
	}
}
func (m MASQUEOptions) Port() uint16 {
	if m.TransportName() == MASQUETransportH3 {
		return m.UDPPort
	}
	return m.TCPPort
}
func (m MASQUEOptions) SocketProtocol() string {
	if m.TransportName() == MASQUETransportH3 {
		return "UDP"
	}
	return "TCP"
}

// SpoofOptions is public endpoint-local topology for the Direct TUN Spoof
// provider. No bootstrap secret or private X25519 identity belongs in State.
// The role describes setup provenance, NOT an asymmetric data direction.
type SpoofOptions struct {
	// Empty means legacy/default raw UDP. "auto" tests all STL raw wire
	// profiles independently on each endpoint; explicit names lock one
	// profile without changing the original authenticated Link.
	OuterProtocol string `json:"outer_protocol,omitempty"`
	TxProfile     string `json:"tx_profile,omitempty"` // endpoint-local outbound override only when OuterProtocol=auto
	Role          string `json:"role"`
	SourceFile    string `json:"source_file"`
	// Canonical comma-separated IP:port tuples. The order is operator priority,
	// and the primary endpoint remains in Underlay/ListenPort/PeerPort.
	LocalAlternates string    `json:"local_alternates,omitempty"`
	PeerAlternates  string    `json:"peer_alternates,omitempty"`
	PrivateMTU      MTUPolicy `json:"private_mtu,omitzero"`
	ManageIngress   bool      `json:"manage_ingress,omitempty"`
	DiscoveryPPS    int       `json:"discovery_pps,omitempty"`
	BackgroundPPS   int       `json:"background_pps,omitempty"`

	ListenPort       uint16     `json:"listen_port"`
	PeerPort         uint16     `json:"peer_port"`
	BindIPv4         netip.Addr `json:"bind_ipv4,omitzero"`          // locally assigned receiver, distinct from advertised Underlay.Local
	BindPort         uint16     `json:"bind_port,omitempty"`         // post-DNAT local destination; zero=advertised port
	BindAlternates   string     `json:"bind_alternates,omitempty"`   // additional local receivers, NOT advertised in Setup Code
	IngressInterface string     `json:"ingress_interface,omitempty"` // receive NIC, independent of outgoing Interface
	Interface        string     `json:"interface,omitempty"`         // outgoing NIC only
	LocalPublicKey   string     `json:"local_public_key"`
	PeerPublicKey    string     `json:"peer_public_key,omitempty"`
	MaterialSHA256   string     `json:"material_sha256"`
}

func canonicalSpoofPublicKey(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 ||
		base64.RawURLEncoding.EncodeToString(raw) != value {
		return false
	}
	for _, b := range raw {
		if b != 0 {
			return true
		}
	}
	return false
}

// SpoofReceiveBind is the actual local receiver, not its advertised NAT endpoint.
func (l Link) SpoofReceiveBind() netip.AddrPort {
	ip, port := l.Spoof.BindIPv4, l.Spoof.BindPort
	if !ip.IsValid() {
		ip = l.Underlay.Local
	}
	if port == 0 {
		port = l.Spoof.ListenPort
	}
	return netip.AddrPortFrom(ip, port)
}

// SpoofReceiveBindings includes the primary and all committed local receivers.
func (l Link) SpoofReceiveBindings() ([]netip.AddrPort, error) {
	primary := l.SpoofReceiveBind()
	alts, err := ParseSpoofAlternates(l.Spoof.BindAlternates, primary)
	if err != nil {
		return nil, err
	}
	return append([]netip.AddrPort{primary}, alts...), nil
}

// LocalUnderlayAddresses returns only addresses consumed locally by this backend.
// An advertised Spoof address is not itself a local receiver requirement.
func (l Link) LocalUnderlayAddresses() ([]netip.Addr, error) {
	if l.Backend != BackendSpoof {
		return []netip.Addr{l.Underlay.Local}, nil
	}
	endpoints, err := l.SpoofReceiveBindings()
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, ep := range endpoints {
		if !slices.Contains(addrs, ep.Addr()) {
			addrs = append(addrs, ep.Addr())
		}
	}
	return addrs, nil
}

// ParseSpoofAlternates validates a comparable, canonical endpoint list. It
// is deliberately scoped to operator-declared IPv4 destinations; it never
// enumerates addresses, expands CIDRs, or infers a route from forged sources.
func ParseSpoofAlternates(value string, primary netip.AddrPort) ([]netip.AddrPort, error) {
	if value == "" {
		return nil, nil
	}
	var result []netip.AddrPort
	seen := map[netip.AddrPort]bool{primary: true}
	for _, raw := range strings.Split(value, ",") {
		ep, err := netip.ParseAddrPort(raw)
		if err != nil || !ep.IsValid() || !ep.Addr().Is4() ||
			ep.Addr().IsUnspecified() || ep.Addr().IsMulticast() || !ep.Addr().IsGlobalUnicast() ||
			ep.Port() == 0 || ep.String() != raw || seen[ep] {
			return nil, stlerr.New(stlerr.CodeInvalid, "spoof_alternates", "", "spoof",
				"alternate endpoints must be unique canonical IPv4:port values, excluding the primary endpoint")
		}
		seen[ep] = true
		result = append(result, ep)
	}
	return result, nil
}

// CanonicalSpoofAlternates converts explicit operator endpoints into the
// compact comparable Link representation without adding artificial limits.
func CanonicalSpoofAlternates(endpoints []netip.AddrPort, primary netip.AddrPort) (string, error) {
	values := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		values = append(values, ep.String())
	}
	canonical := strings.Join(values, ",")
	_, err := ParseSpoofAlternates(canonical, primary)
	return canonical, err
}

// ValidateSpoofTopology permits future real Linux server use; it deliberately
// has NO laboratory-only, ASN, geographic or unassigned-source filter.
func (l Link) ValidateSpoofTopology() error {
	s := l.Spoof
	if s.Role != "creator" && s.Role != "recipient" {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof", "Spoof endpoint role must be creator or recipient")
	}
	profile := s.OuterProtocol
	switch profile {
	case "", "udp", "auto", "icmp", "tcp", "gre", "ipip", "proto58", "proto58-echo", "l2tpv3":
	default:
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), "spoof", "unsupported Spoof outer protocol")
	}
	if s.TxProfile != "" {
		if profile != "auto" {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
				"local outgoing profile override requires auto receive policy")
		}
		switch s.TxProfile {
		case "udp", "icmp", "tcp", "gre", "ipip", "proto58", "proto58-echo", "l2tpv3":
		default:
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof", "invalid local outgoing profile override")
		}
	}
	requiredEncap := EncapUDP
	if profile != "" && profile != "udp" && profile != "auto" {
		requiredEncap = EncapNative
	}
	if l.Encapsulation != requiredEncap || !l.Underlay.Local.Is4() || !l.Underlay.Peer.Is4() ||
		l.Underlay.Local.IsUnspecified() || l.Underlay.Peer.IsUnspecified() ||
		l.Underlay.Local.IsMulticast() || l.Underlay.Peer.IsMulticast() {
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), "spoof",
			"Spoof Direct TUN needs exact real reachable IPv4 endpoints")
	}
	if l.Addresses.Local.Bits() != 32 || l.Addresses.Peer.Bits() != 32 ||
		l.Addresses.Local.Addr().IsUnspecified() || l.Addresses.Peer.Addr().IsUnspecified() ||
		l.Addresses.Local.Addr().IsLoopback() || l.Addresses.Peer.Addr().IsLoopback() ||
		l.Addresses.Local.Addr().IsMulticast() || l.Addresses.Peer.Addr().IsMulticast() ||
		l.Addresses.Local.Contains(l.Underlay.Local) || l.Addresses.Local.Contains(l.Underlay.Peer) ||
		l.Addresses.Peer.Contains(l.Underlay.Local) || l.Addresses.Peer.Contains(l.Underlay.Peer) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
			"Spoof private /32 routes must be distinct and must not capture either real peer endpoint")
	}
	localEP := netip.AddrPortFrom(l.Underlay.Local, s.ListenPort)
	peerEP := netip.AddrPortFrom(l.Underlay.Peer, s.PeerPort)
	if _, err := ParseSpoofAlternates(s.LocalAlternates, localEP); err != nil {
		return err
	}
	if _, err := ParseSpoofAlternates(s.PeerAlternates, peerEP); err != nil {
		return err
	}
	if err := s.PrivateMTU.Validate(); err != nil {
		return err
	}
	if s.PrivateMTU.Mode == MTUManual && (s.PrivateMTU.Bytes < 576 || s.PrivateMTU.Bytes > 65431) {
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), "spoof",
			"Spoof private MTU must fit authenticated IPv4 outer packet (576..65431)")
	}
	if s.DiscoveryPPS < 0 || s.BackgroundPPS < 0 {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
			"Spoof scan packet rates must be nonnegative; zero uses the adaptive default")
	}
	if s.ListenPort == 0 || s.PeerPort == 0 ||
		!filepath.IsAbs(s.SourceFile) || filepath.Clean(s.SourceFile) != s.SourceFile {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
			"Spoof requires real receive ports and an absolute local source file path")
	}
	bind := l.SpoofReceiveBind().Addr()
	if !bind.Is4() || bind.IsUnspecified() || bind.IsMulticast() {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
			"Spoof local receive bind must be a usable locally assigned IPv4")
	}
	if _, err := l.SpoofReceiveBindings(); err != nil {
		return err
	}
	if s.ManageIngress && s.IngressInterface == "" {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
			"managed Spoof ingress requires explicit --ingress-device; outbound --device is independent")
	}
	for _, device := range []string{s.Interface, s.IngressInterface} {
		if device != "" && (len(device) >= 16 || strings.TrimSpace(device) != device ||
			strings.ContainsAny(device, "\x00\r\n\t /")) {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
				"Spoof local ingress/egress interface name is invalid")
		}
	}
	if !canonicalSpoofPublicKey(s.LocalPublicKey) ||
		(s.Role == "recipient" && !canonicalSpoofPublicKey(s.PeerPublicKey)) ||
		(s.Role == "creator" && s.PeerPublicKey != "" && !canonicalSpoofPublicKey(s.PeerPublicKey)) ||
		(s.PeerPublicKey != "" && s.PeerPublicKey == s.LocalPublicKey) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof",
			"Spoof public identity invalid, equal to peer, or not yet obtained by recipient")
	}
	if len(s.MaterialSHA256) != 64 {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof", "Spoof protected material digest required")
	}
	if _, err := hex.DecodeString(s.MaterialSHA256); err != nil ||
		strings.ToLower(s.MaterialSHA256) != s.MaterialSHA256 {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "spoof", "Spoof material digest must be canonical SHA256")
	}
	if l.MTU.Mode == MTUManual && l.MTU.Bytes < 576 {
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), "spoof",
			"Spoof private TUN requires an IPv4-capable MTU")
	}
	return nil
}

// Empty preserves the original plain-QUIC representation. Public versioned
// inputs may offer an explicit "plain" choice, but normalize it at admission.
const (
	QUICObfuscationPlain      = ""
	QUICObfuscationSalamander = "salamander"
)

func ValidQUICObfuscation(mode string) bool {
	return mode == QUICObfuscationPlain || mode == QUICObfuscationSalamander
}

// Link is desired backend-neutral state. Interface names and backend-owned
// resource identities deliberately do not participate in Link identity.
type Link struct {
	ID            LinkID        `json:"id"`
	DisplayName   string        `json:"display_name,omitempty"`
	Underlay      Underlay      `json:"underlay"`
	Addresses     LinkAddresses `json:"addresses"`
	Backend       Backend       `json:"backend"`
	Encapsulation Encapsulation `json:"encapsulation"`
	// GRE is meaningful only when Backend == BackendGRE. omitzero keeps the
	// backend-neutral JSON compact while preserving Link comparability.
	GRE              GREOptions       `json:"gre,omitzero"`
	IPIP             IPIPOptions      `json:"ipip,omitzero"`
	WireGuard        WireGuardOptions `json:"wireguard,omitzero"`
	WireGuardRouting WireGuardRouting `json:"wireguard_routing,omitzero"`
	MTU              MTUPolicy        `json:"mtu,omitzero"`
	TXQueue          TXQueuePolicy    `json:"tx_queue,omitzero"`
	WSS              WSSOptions       `json:"wss,omitzero"`
	QUIC             QUICOptions      `json:"quic,omitzero"`
	MASQUE           MASQUEOptions    `json:"masque,omitzero"`
	Spoof            SpoofOptions     `json:"spoof,omitzero"`
}

// ResourceClaim is a secret-free identity for a collision-sensitive host
// resource. Backends must never place credential material in Kind or Key.
type ResourceClaim struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

func NewLinkID() (LinkID, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", stlerr.Wrap(stlerr.CodeInternal, "new_link_id", "", "", "cannot generate Link ID", err)
	}
	return LinkID("lnk_" + hex.EncodeToString(raw[:])), nil
}

func (id LinkID) Validate() error {
	s := string(id)
	if len(s) != 36 || !strings.HasPrefix(s, "lnk_") {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", s, "", "Link ID must use lnk_ followed by 32 hexadecimal characters")
	}
	if _, err := hex.DecodeString(s[4:]); err != nil {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", s, "", "Link ID contains non-hexadecimal characters")
	}
	return nil
}

func (l Link) Validate() error {
	if err := l.ID.Validate(); err != nil {
		return err
	}
	if err := l.MTU.Validate(); err != nil {
		return err
	}
	if err := l.TXQueue.Validate(); err != nil {
		return err
	}
	if l.TXQueue.Managed && !l.Backend.SupportsLocalTXQueueEdit() {
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "TX queue policy is not qualified for this backend")
	}
	if !l.Underlay.Local.IsValid() || !l.Underlay.Peer.IsValid() {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "underlay local and peer addresses are required")
	}
	if l.Underlay.Local == l.Underlay.Peer {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "underlay local and peer addresses must differ")
	}
	if !l.Addresses.Local.IsValid() || !l.Addresses.Peer.IsValid() {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "local and peer Link Addresses are required")
	}
	if !l.Addresses.Local.Addr().Is4() || !l.Addresses.Peer.Addr().Is4() {
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "v0.1 Link Addresses must be IPv4")
	}
	if l.Addresses.Local.Addr() == l.Addresses.Peer.Addr() {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "local and peer Link Addresses must differ")
	}
	if l.Backend == "" {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), "", "backend is required")
	}
	if l.Encapsulation == "" {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "encapsulation is required")
	}
	if l.Backend != BackendGRE && l.GRE != (GREOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "GRE options are only valid for the GRE backend")
	}
	if l.Backend != BackendIPIP && l.IPIP != (IPIPOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "IPIP options require the IPIP backend")
	}
	if l.WireGuardRouting != (WireGuardRouting{}) && l.Backend != BackendWireGuard {
		return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "routed prefix policy is implemented for native WireGuard only")
	}
	if l.Backend != BackendWireGuard && l.Backend != BackendWireGuardWSS && l.Backend != BackendWireGuardQUIC && l.WireGuard != (WireGuardOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "WireGuard options are only valid for the WireGuard backend")
	}
	if l.Backend != BackendWireGuardWSS && l.WSS != (WSSOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "WSS options are only allowed with wireguard-wss")
	}
	if l.Backend != BackendWireGuardQUIC && l.QUIC != (QUICOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "QUIC options are only allowed with wireguard-quic")
	}
	if l.Backend != BackendSpoof && l.Spoof != (SpoofOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "Spoof options are only valid for the Spoof backend")
	}
	if l.Backend == BackendSpoof {
		if err := l.ValidateSpoofTopology(); err != nil {
			return err
		}
	}
	if l.Backend != BackendMASQUE && l.MASQUE != (MASQUEOptions{}) {
		return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "MASQUE options are only allowed with masque")
	}
	if l.Backend == BackendMASQUE {
		if err := l.validateMASQUEMTUTuning(); err != nil {
			return err
		}
		if l.Encapsulation != EncapTLS || (l.MASQUE.Role != "dial" && l.MASQUE.Role != "listen") ||
			!l.MASQUE.ValidTransportPort() || strings.TrimSpace(l.MASQUE.TLSServerName) != l.MASQUE.TLSServerName ||
			l.MASQUE.TLSServerName == "" || len(l.MASQUE.TLSServerName) > 253 ||
			strings.ContainsAny(l.MASQUE.TLSServerName, "\x00\r\n\t /") {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "invalid MASQUE TLS role, port or server name")
		}
		if l.MASQUE.ServerTrust != "" && l.MASQUE.ServerTrust != MASQUEServerTrustSystem {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "unsupported MASQUE server trust mode")
		}
		if len(l.MASQUE.MaterialSHA256) != 64 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "MASQUE original protected material identity is required")
		}
		if _, err := hex.DecodeString(l.MASQUE.MaterialSHA256); err != nil ||
			strings.ToLower(l.MASQUE.MaterialSHA256) != l.MASQUE.MaterialSHA256 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "MASQUE protected material SHA256 must use canonical lowercase hex")
		}
		if l.Underlay.Local.BitLen() != l.Underlay.Peer.BitLen() ||
			l.Underlay.Local.IsUnspecified() || l.Underlay.Peer.IsUnspecified() ||
			l.Underlay.Local.IsLoopback() || l.Underlay.Peer.IsLoopback() ||
			l.Underlay.Local.IsMulticast() || l.Underlay.Peer.IsMulticast() ||
			l.Underlay.Local.IsLinkLocalUnicast() || l.Underlay.Peer.IsLinkLocalUnicast() ||
			l.Underlay.Local.Zone() != "" || l.Underlay.Peer.Zone() != "" {
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "MASQUE physical endpoints must be IPv4 or IPv6 unicast peers in the same family")
		}
		if l.Addresses.Local.Bits() != 32 || l.Addresses.Peer.Bits() != 32 ||
			l.Addresses.Local.Addr().IsUnspecified() || l.Addresses.Peer.Addr().IsUnspecified() ||
			l.Addresses.Local.Addr().IsMulticast() || l.Addresses.Peer.Addr().IsMulticast() ||
			l.Addresses.Local.Addr().IsLoopback() || l.Addresses.Peer.Addr().IsLoopback() {
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "MASQUE requires distinct valid private IPv4 /32 Link endpoints")
		}
		if l.MTU.Mode == MTUManual && l.MTU.Bytes < 576 {
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "MASQUE TUN requires a usable IPv4 MTU")
		}
	}
	if l.Backend == BackendWireGuardQUIC {
		if !ValidQUICObfuscation(l.QUIC.Obfuscation) || (l.QUIC.PublicHTTP3 && l.QUIC.Obfuscation != QUICObfuscationPlain) {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "unsupported QUIC obfuscation mode")
		}
		if l.QUIC.UDPPort == 0 || (l.QUIC.Role != "dial" && l.QUIC.Role != "listen") ||
			(l.QUIC.Role == "dial" && (l.QUIC.ForwardUDPPort == 0 || l.QUIC.ForwardUDPPort == l.WireGuard.ListenPort)) ||
			(l.QUIC.Role == "listen" && (l.QUIC.ForwardUDPPort != 0 || l.QUIC.UDPPort == l.WireGuard.ListenPort)) ||
			l.WireGuard.ListenPort == 0 || l.WireGuard.PeerPort == 0 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "invalid QUIC dial/listen port and role configuration")
		}
	}
	if l.Backend == BackendWireGuardWSS {
		if l.WSS.TCPPort == 0 || (l.WSS.Role != "dial" && l.WSS.Role != "listen") ||
			(l.WSS.Role == "dial" && (l.WSS.ForwardUDPPort == 0 || l.WSS.ForwardUDPPort == l.WireGuard.ListenPort)) ||
			(l.WSS.Role == "listen" && l.WSS.ForwardUDPPort != 0) {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "invalid WSS dial/listen port and role configuration")
		}
	}
	if l.Backend == BackendWireGuard || l.Backend == BackendWireGuardWSS || l.Backend == BackendWireGuardQUIC {
		if l.Encapsulation != EncapUDP {
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "WireGuard requires UDP encapsulation")
		}
		if l.WireGuard != (WireGuardOptions{}) {
			if err := l.WireGuard.Validate(); err != nil {
				return err
			}
		}
	}
	if l.Backend == BackendIPIP {
		if l.Encapsulation == EncapNative && l.IPIP.UDPPort != 0 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "native IPIP has no UDP receive port")
		}
		if !l.Underlay.Local.Is4() || !l.Underlay.Peer.Is4() {
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "v0.1 IPIP requires IPv4 underlay endpoints")
		}
		switch l.Encapsulation {
		case EncapNative, EncapFOU, EncapGUE:
		default:
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "unsupported IPIP encapsulation")
		}
	}
	if l.Backend == BackendL2TPv3 {
		if l.Encapsulation != EncapNative || !l.Underlay.Local.Is4() || !l.Underlay.Peer.Is4() {
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "L2TPv3 Direct-IP requires native IP protocol 115 with IPv4 endpoints")
		}
		if l.Addresses.Local.Bits() != l.Addresses.Peer.Bits() ||
			l.Addresses.Local.Bits() < 1 || l.Addresses.Local.Bits() > 31 ||
			l.Addresses.Local.Masked() != l.Addresses.Peer.Masked() {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "L2TPv3 Ethernet pseudowire requires both IPv4 addresses on one non-/32 subnet")
		}
		// A /31 has two usable host addresses (RFC 3021). In wider
		// Ethernet subnets, the network and broadcast addresses cannot
		// be reliable unicast peers, even when iproute2 accepts them.
		for _, peerIP := range []netip.Prefix{l.Addresses.Local, l.Addresses.Peer} {
			if peerIP.Bits() >= 31 {
				continue
			}
			address := peerIP.Addr().As4()
			network := peerIP.Masked().Addr().As4()
			hostMask := ^uint32(0) >> uint(peerIP.Bits())
			addrN := uint32(address[0])<<24 | uint32(address[1])<<16 | uint32(address[2])<<8 | uint32(address[3])
			networkN := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
			if addrN == networkN || addrN == networkN|hostMask {
				return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "L2TPv3 private IPv4 endpoints must be usable unicast host addresses")
			}
		}
	}
	if l.Backend == BackendGRE {
		switch l.Encapsulation {
		case EncapNative, EncapFOU, EncapGUE:
		default:
			return stlerr.New(stlerr.CodeUnsupported, "validate_link", string(l.ID), string(l.Backend), "unsupported GRE encapsulation")
		}
		if !l.GRE.KeyEnabled && l.GRE.Key != 0 {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "GRE key value requires key_enabled")
		}
		if l.GRE.TTL != 0 && l.GRE.DisablePMTUD {
			return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "fixed GRE TTL requires PMTU discovery to remain enabled")
		}
		switch l.Encapsulation {
		case EncapNative:
			if l.GRE.UDPPort != 0 {
				return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "GRE Native does not use a UDP encapsulation port")
			}
		case EncapFOU, EncapGUE:
			if l.GRE.UDPPort == 0 {
				return stlerr.New(stlerr.CodeInvalid, "validate_link", string(l.ID), string(l.Backend), "GRE FOU/GUE requires a UDP encapsulation port")
			}
		}
	}
	return nil
}

func (r ResourceClaim) Validate() error {
	return validateResourceClaim(r)
}

func (r ResourceClaim) Canonical() string {
	return r.Kind + "\x00" + r.Key
}
