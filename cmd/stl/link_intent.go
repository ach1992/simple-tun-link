package main

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/ach1992/simple-tun-link/internal/app"
	ipipbackend "github.com/ach1992/simple-tun-link/internal/backend/ipip"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Versioned, selected-Link saved-only contract. Never marshal a domain.Link,
// LinkRecord, credential, raw claim, native dump or arbitrary display name.
type linkIntentResponse struct {
	KnownDependents   []domain.LinkID  `json:"known_dependent_links"`
	SchemaVersion     int              `json:"schema_version"`
	LinkID            domain.LinkID    `json:"link_id"`
	SavedState        string           `json:"saved_state"`
	RetainedIdentity  bool             `json:"retained_identity"`
	PendingOperations []string         `json:"pending_operations"`
	RemovalReceipts   []string         `json:"removal_receipts"`
	RecoveryReceipts  []string         `json:"recovery_receipts"`
	Link              *savedLinkIntent `json:"link,omitempty"`
}

type savedLinkIntent struct {
	linkSummary
	UnderlayLocal netip.Addr         `json:"local_underlay"`
	UnderlayPeer  netip.Addr         `json:"peer_underlay"`
	MTU           savedMTUIntent     `json:"mtu"`
	TXQueue       savedQueueIntent   `json:"tx_queue"`
	GRE           *savedGREIntent    `json:"gre,omitempty"`
	IPIP          *savedIPIPIntent   `json:"ipip,omitempty"`
	WireGuard     *savedWGIntent     `json:"wireguard,omitempty"`
	WSS           *savedWSSIntent    `json:"wss,omitempty"`
	QUIC          *savedQUICIntent   `json:"quic,omitempty"`
	MASQUE        *savedMASQUEIntent `json:"masque,omitempty"`
	Spoof         *savedSpoofIntent  `json:"spoof,omitempty"`
}

type savedMTUIntent struct {
	Mode  domain.MTUMode `json:"mode"`
	Bytes int            `json:"bytes"`
}

type savedQueueIntent struct {
	Managed bool   `json:"managed"`
	Packets uint32 `json:"packets"`
}

type savedIPIPIntent struct {
	ConfiguredUDPPort uint16 `json:"configured_udp_port"`
	PlannedUDPPort    uint16 `json:"planned_udp_port"`
}

func projectIPIP(l domain.Link) *savedIPIPIntent {
	port, _ := ipipbackend.UDPPort(l) // validated intent; not a live port observation
	return &savedIPIPIntent{l.IPIP.UDPPort, port}
}

type savedWGIntent struct {
	LocalPublicKey      string   `json:"local_public_key"`
	PeerPublicKey       string   `json:"peer_public_key"`
	ListenPort          uint16   `json:"listen_port"`
	PeerPort            uint16   `json:"peer_port"`
	LocalKeepalive      uint16   `json:"local_keepalive"`
	PeerKeepalive       uint16   `json:"peer_keepalive"`
	LocalRoutedPrefixes []string `json:"local_routed_prefixes"`
	PeerRoutedPrefixes  []string `json:"peer_routed_prefixes"`
	ExpectedAllowedIPs  []string `json:"expected_allowed_ips"`
}

func projectSavedLink(r state.LinkRecord) savedLinkIntent {
	l := r.Desired
	out := savedLinkIntent{
		linkSummary:   summarizeRecord(r),
		UnderlayLocal: l.Underlay.Local, UnderlayPeer: l.Underlay.Peer,
		MTU:     savedMTUIntent{l.MTU.Mode, l.MTU.Bytes},
		TXQueue: savedQueueIntent{l.TXQueue.Managed, l.TXQueue.Packets},
	}
	switch l.Backend {
	case domain.BackendGRE:
		out.GRE = projectGRE(l.GRE)
	case domain.BackendIPIP:
		out.IPIP = projectIPIP(l)
	case domain.BackendWireGuard, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC:
		out.WireGuard = &savedWGIntent{
			LocalPublicKey: l.WireGuard.LocalPublicKey, PeerPublicKey: l.WireGuard.PeerPublicKey,
			ListenPort: l.WireGuard.ListenPort, PeerPort: l.WireGuard.PeerPort,
			LocalKeepalive: l.WireGuard.LocalKeepalive, PeerKeepalive: l.WireGuard.PeerKeepalive,
			LocalRoutedPrefixes: l.WireGuardRouting.Local.Values(),
			PeerRoutedPrefixes:  l.WireGuardRouting.Peer.Values(),
			ExpectedAllowedIPs:  l.WireGuardPeerAllowedIPs().Values(),
		}
		if l.Backend == domain.BackendWireGuardWSS {
			out.WSS = projectWSS(l.WSS)
		}
		if l.Backend == domain.BackendWireGuardQUIC {
			out.QUIC = projectQUIC(l.QUIC)
		}
	case domain.BackendMASQUE:
		out.MASQUE = projectMASQUE(l.MASQUE)
		out.MASQUE.MaterialMTU = l.MASQUEMaterialMTU()
		out.MASQUE.PlannedRuntimeMTU = l.MASQUERuntimeMTU()
	case domain.BackendSpoof:
		out.Spoof = projectSpoof(l.Spoof)
	}
	return out
}

func selectedIntent(s state.Snapshot, id domain.LinkID) linkIntentResponse {
	out := linkIntentResponse{SchemaVersion: 1, LinkID: id, SavedState: "absent",
		RetainedIdentity: s.RetainedIdentity(id), KnownDependents: []domain.LinkID{}, PendingOperations: []string{}, RemovalReceipts: []string{}, RecoveryReceipts: []string{}}
	if r, ok := s.Find(id); ok {
		out.SavedState = "committed"
		l := projectSavedLink(r)
		out.Link = &l
		out.KnownDependents = append([]domain.LinkID{}, app.KnownLocalDependents(s, id)...)
	}
	pending := func(kind string, found bool) {
		if found {
			out.PendingOperations = append(out.PendingOperations, kind)
		}
	}
	receipt := func(kind string, found bool) {
		if found {
			out.RemovalReceipts = append(out.RemovalReceipts, kind)
		}
	}
	_, ok := s.FindReplacement(id)
	pending("replacement", ok)
	_, ok = s.FindPendingSender(id)
	pending("sender", ok)
	_, ok = s.FindPendingSpoof(id)
	pending("spoof_setup", ok)
	_, ok = s.FindPendingIPsec(id)
	pending("ipsec_pending", ok)
	_, ok = s.FindIPsecVICIOperation(id)
	pending("ipsec_vici", ok)
	_, ok = s.FindIPsecReapplyOperation(id)
	pending("ipsec_reapply", ok)
	_, ok = s.FindIPsecRemoveOperation(id)
	pending("ipsec_remove", ok)
	_, ok = s.FindIPsecXFRMOperation(id)
	pending("ipsec_xfrm", ok)
	_, ok = s.FindWSSCrashOperation(id)
	pending("wss_recovery", ok)
	_, ok = s.FindQUICCrashOperation(id)
	pending("quic_recovery", ok)
	_, ok = s.FindLocalHostOperation(id)
	pending("local_host_recovery", ok)
	_, ok = s.FindMASQUEOperation(id)
	pending("masque_recovery", ok)
	if r, found := s.FindRemovalReceipt(id); found {
		receipt(string(r.Backend), true)
	}
	_, ok = s.FindIPsecRemovalReceipt(id)
	receipt("ipsec", ok)
	_, ok = s.FindQUICAbandonmentReceipt(id)
	receipt("quic_abandonment", ok)
	_, ok = s.FindMASQUERemovalReceipt(id)
	receipt("masque", ok)
	_, ok = s.FindSpoofRemovalReceipt(id)
	receipt("spoof", ok)
	if _, found := s.FindMASQUERecoveryReceipt(id); found {
		out.RecoveryReceipts = append(out.RecoveryReceipts, "masque_recovery")
	}
	if out.Link == nil && len(out.PendingOperations) != 0 {
		out.SavedState = "pending"
	}
	return out
}

func linkIntentCommand(args []string, out, errOut io.Writer, options *runtimeOptions) int {
	if len(args) != 2 || args[1] != "--json" || domain.LinkID(args[0]).Validate() != nil {
		return readCommandError(out, errOut, true, stlerr.CodeInvalid, "link_intent", "usage: stl link intent <id> --json")
	}
	ctx, cancel := context.WithTimeout(context.Background(), readOperationTimeout)
	defer cancel()
	root := state.DefaultRoot
	if options != nil {
		root = options.stateRoot
	}
	if root == "" {
		return readCommandError(out, errOut, true, stlerr.CodeState, "link_intent", "local State root is unavailable")
	}
	s, err := state.NewFileStore(root).Load(ctx)
	if err != nil {
		return readCommandError(out, errOut, true, stlerr.CodeState, "link_intent", "cannot read local desired-state snapshot")
	}
	intent := selectedIntent(s, domain.LinkID(args[0]))
	// A partial stage or missing State file may leave only a protected
	// directory. Never infer ownership or a safe-to-reuse ID from this.
	if intent.SavedState == "absent" && !intent.RetainedIdentity {
		filename, pathErr := spoofhost.MaterialFile(root, intent.LinkID)
		if pathErr != nil {
			return readCommandError(out, errOut, true, stlerr.CodeState, "link_intent", "cannot inspect protected identity")
		}
		if _, err := os.Lstat(filepath.Dir(filename)); !os.IsNotExist(err) {
			intent.RetainedIdentity = true
			intent.SavedState = "pending"
			intent.PendingOperations = append(intent.PendingOperations, "spoof_reconciliation")
		}
	}
	if json.NewEncoder(out).Encode(intent) != nil {
		return 1
	}
	return 0
}

type savedGREIntent struct {
	KeyEnabled   bool   `json:"key_enabled"`
	Key          uint32 `json:"key"`
	TTL          uint8  `json:"ttl"`
	TOS          uint8  `json:"tos"`
	DisablePMTUD bool   `json:"disable_pmtud"`
	Checksum     bool   `json:"checksum"`
	Sequence     bool   `json:"sequence"`
	UDPPort      uint16 `json:"udp_port"`
}

func projectGRE(v domain.GREOptions) *savedGREIntent {
	return &savedGREIntent{
		KeyEnabled:   v.KeyEnabled,
		Key:          v.Key,
		TTL:          v.TTL,
		TOS:          v.TOS,
		DisablePMTUD: v.DisablePMTUD,
		Checksum:     v.Checksum,
		Sequence:     v.Sequence,
		UDPPort:      v.UDPPort,
	}
}

type savedWSSIntent struct {
	Role           string `json:"role"`
	TCPPort        uint16 `json:"tcp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port"`
	TLSServerName  string `json:"tls_server_name"`
	PublicTLS      bool   `json:"public_tls"`
}

func projectWSS(v domain.WSSOptions) *savedWSSIntent {
	return &savedWSSIntent{
		Role:           v.Role,
		TCPPort:        v.TCPPort,
		ForwardUDPPort: v.ForwardUDPPort,
		TLSServerName:  v.TLSServerName,
		PublicTLS:      v.PublicTLS,
	}
}

type savedQUICIntent struct {
	Role           string `json:"role"`
	UDPPort        uint16 `json:"udp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port"`
	TLSServerName  string `json:"tls_server_name"`
	Obfuscation    string `json:"obfuscation"`
	PublicHTTP3    bool   `json:"public_http3"`
}

func projectQUIC(v domain.QUICOptions) *savedQUICIntent {
	return &savedQUICIntent{
		Role:           v.Role,
		UDPPort:        v.UDPPort,
		ForwardUDPPort: v.ForwardUDPPort,
		TLSServerName:  v.TLSServerName,
		Obfuscation:    v.Obfuscation,
		PublicHTTP3:    v.PublicHTTP3,
	}
}

type savedMASQUEIntent struct {
	MaterialMTU       int    `json:"material_mtu"`
	PlannedRuntimeMTU int    `json:"planned_runtime_mtu"`
	Role              string `json:"role"`
	TCPPort           uint16 `json:"tcp_port"`
	UDPPort           uint16 `json:"udp_port"`
	Transport         string `json:"transport"`
	TLSServerName     string `json:"tls_server_name"`
	PublicTLS         bool   `json:"public_tls"`
	ServerTrust       string `json:"server_trust"`
}

func projectMASQUE(v domain.MASQUEOptions) *savedMASQUEIntent {
	return &savedMASQUEIntent{
		Role:          v.Role,
		TCPPort:       v.TCPPort,
		UDPPort:       v.UDPPort,
		Transport:     v.Transport,
		TLSServerName: v.TLSServerName,
		PublicTLS:     v.PublicTLS,
		ServerTrust:   v.ServerTrust,
	}
}

type savedSpoofIntent struct {
	OuterProtocol    string         `json:"outer_protocol"`
	TxProfile        string         `json:"tx_profile"`
	Role             string         `json:"role"`
	LocalAlternates  string         `json:"local_alternates"`
	PeerAlternates   string         `json:"peer_alternates"`
	PrivateMTU       savedMTUIntent `json:"private_mtu"`
	ManageIngress    bool           `json:"manage_ingress"`
	DiscoveryPPS     int            `json:"discovery_pps"`
	BackgroundPPS    int            `json:"background_pps"`
	ListenPort       uint16         `json:"listen_port"`
	PeerPort         uint16         `json:"peer_port"`
	BindIPv4         netip.Addr     `json:"bind_ipv4"`
	BindPort         uint16         `json:"bind_port"`
	BindAlternates   string         `json:"bind_alternates"`
	IngressInterface string         `json:"ingress_interface"`
	Interface        string         `json:"interface"`
	LocalPublicKey   string         `json:"local_public_key"`
	PeerPublicKey    string         `json:"peer_public_key"`
}

func projectSpoof(v domain.SpoofOptions) *savedSpoofIntent {
	return &savedSpoofIntent{
		OuterProtocol:    v.OuterProtocol,
		TxProfile:        v.TxProfile,
		Role:             v.Role,
		LocalAlternates:  v.LocalAlternates,
		PeerAlternates:   v.PeerAlternates,
		PrivateMTU:       savedMTUIntent{v.PrivateMTU.Mode, v.PrivateMTU.Bytes},
		ManageIngress:    v.ManageIngress,
		DiscoveryPPS:     v.DiscoveryPPS,
		BackgroundPPS:    v.BackgroundPPS,
		ListenPort:       v.ListenPort,
		PeerPort:         v.PeerPort,
		BindIPv4:         v.BindIPv4,
		BindPort:         v.BindPort,
		BindAlternates:   v.BindAlternates,
		IngressInterface: v.IngressInterface,
		Interface:        v.Interface,
		LocalPublicKey:   v.LocalPublicKey,
		PeerPublicKey:    v.PeerPublicKey,
	}
}
