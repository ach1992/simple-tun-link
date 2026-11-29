package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/masquehost"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// A public-TLS H2 listener accepts ordinary unauthenticated GET/HEAD and
// authenticates CONNECT-IP on the request. The default still requires mTLS.
func askMASQUEPublicTLS(p createPrompts) (bool, error) {
	menuSection(p.out, "MASQUE TLS authentication")
	menuOption(p.out, "1", "Private mTLS", "client certificate verified by TLS (default)")
	menuOption(p.out, "2", "Public TLS", "no TLS client certificate; CONNECT-IP requires a protected per-Link bearer; GET/HEAD serve a genuine endpoint")
	for {
		answer, err := p.ask("MASQUE TLS mode [1]: ")
		if err != nil {
			return false, err
		}
		switch answer {
		case "", "1":
			return false, nil
		case "2":
			return true, nil
		default:
			menuProse(p.out, "Choose MASQUE TLS mode 1 or 2, or press q to go back.")
		}
	}
}

func askMASQUEServerTrust(p createPrompts) (string, error) {
	menuSection(p.out, "TLS server certificate trust")
	menuOption(p.out, "1", "Dedicated Link CA", "STL generates the certificate and binds trust to this Link (default)")
	menuOption(p.out, "2", "System CA store", "use your existing trusted certificate and renewal manager on the listener")
	for {
		answer, err := p.ask("Server certificate trust [1]: ")
		if err != nil {
			return "", err
		}
		switch answer {
		case "", "1":
			return "", nil
		case "2":
			return domain.MASQUEServerTrustSystem, nil
		default:
			menuProse(p.out, "Choose 1 or 2, or press q to go back.")
		}
	}
}

func askMASQUELocalCertificate(p createPrompts, name string) (masqueLocalOptions, error) {
	menuProse(p.out, "Enter the listener's local full certificate chain and private key file paths. STL reads the files; your certificate manager continues to own and renew them.")
	for {
		cert, err := p.ask("Certificate chain file (absolute path; q=back): ")
		if err != nil {
			return masqueLocalOptions{}, err
		}
		key, err := p.ask("Private key file (absolute path; q=back): ")
		if err != nil {
			return masqueLocalOptions{}, err
		}
		if err := masque.VerifyManagedCertificateSource(cert, key, name); err != nil {
			menuNotice(p.out, "WARNING", err.Error())
			continue
		}
		return masqueLocalOptions{cert: cert, key: key}, nil
	}
}

func askMASQUEWebOrigin(p createPrompts) (string, error) {
	menuProse(p.out, "Optional: expose an existing web service you operate on this same host via the HTTP/3 listener. Tunnel credentials are not forwarded. Leave blank for the built-in status endpoint.")
	for {
		raw, err := p.ask("Local web origin (example http://127.0.0.1:8080; Enter=none): ")
		if err != nil || raw == "" {
			return raw, err
		}
		if err := masque.ValidateWebOrigin(raw); err != nil {
			menuNotice(p.out, "WARNING", err.Error())
			continue
		}
		return raw, nil
	}
}

func showMASQUEServerTrust(out io.Writer, trust, role string, local masqueLocalOptions) {
	if trust != domain.MASQUEServerTrustSystem {
		menuField(out, "Server certificate trust", "Dedicated Link CA")
		return
	}
	menuField(out, "Server certificate trust", "System CA store")
	if role == "listen" {
		menuField(out, "Certificate chain file", safeMenuText(local.cert))
		menuField(out, "Private key file", safeMenuText(local.key))
	} else {
		menuProse(out, "The listener operator supplies and renews the trusted certificate locally; its key never enters the peer handoff.")
	}
}

// A bad optional TLS identity is a recoverable field error rather than a
// failed Create after collecting all other configuration.
func askMASQUETLSName(p createPrompts, listener netip.Addr) (string, error) {
	for {
		name, err := p.ask("TLS certificate name (Enter=listener IP; exact DNS name optional): ")
		if err != nil {
			return "", err
		}
		if name == "" {
			return listener.String(), nil
		}
		if len(name) <= 253 && strings.TrimSpace(name) == name &&
			!strings.ContainsAny(name, "\x00\r\n\t /") {
			return name, nil
		}
		menuProse(p.out, "Use a single IP or DNS name (up to 253 bytes, no paths or whitespace); try again or press q.")
	}
}

// A standalone MASQUE TUN defaults to 1280. A higher MTU is an advanced,
// endpoint-paired setting: the helper owns the TUN and uses this value for
// packet buffers. The menu must not silently infer peer path MTU.
func askMASQUEInitialMTU(p createPrompts) (domain.MTUPolicy, error) {
	menuProse(p.out, "Default MASQUE TUN MTU is 1280 bytes. Nested carriers (for example, QUIC) may need a higher value; verify the physical path and set matching MTUs on both ends.")
	custom, err := p.yesNo("Set a custom initial MASQUE TUN MTU (advanced)? [y/N]: ")
	if err != nil {
		return domain.MTUPolicy{}, err
	}
	if !custom {
		return domain.MTUPolicy{}, nil
	}
	for {
		raw, err := p.ask("Initial MASQUE TUN MTU bytes (example 1400; q=back): ")
		if err != nil {
			return domain.MTUPolicy{}, err
		}
		bytes, parseErr := strconv.Atoi(raw)
		policy := domain.MTUPolicy{Mode: domain.MTUManual, Bytes: bytes}
		if parseErr != nil || policy.Validate() != nil {
			menuNotice(p.out, "WARNING", "Enter a valid IPv4 MTU byte count. The remote path MTU has not been measured.")
			continue
		}
		return policy, nil
	}
}

// MASQUE accepts either IPv4 or IPv6 physical underlays. The ordinary guided
// GRE/WG address chooser is IPv4-only; never silently coerce IPv6 to IPv4.
func askMASQUEUnderlay(p createPrompts, local bool, peer netip.Addr) (netip.Addr, error) {
	prompt := "OTHER server's physical IPv4/IPv6 address (q=back): "
	if local {
		prompt = "THIS server's assigned physical IPv4/IPv6 address (q=back): "
	}
	for {
		value, err := p.ask(prompt)
		if err != nil {
			return netip.Addr{}, err
		}
		ip, err := netip.ParseAddr(value)
		if err != nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Zone() != "" {
			menuNotice(p.out, "WARNING", "Enter a physical unicast IPv4 or IPv6 address, without a port, interface zone or prefix.")
			continue
		}
		if peer.IsValid() && (ip.BitLen() != peer.BitLen() || ip == peer) {
			menuNotice(p.out, "WARNING", "Both physical endpoints must be different addresses of the SAME IP family.")
			continue
		}
		if local && masquehost.VerifyLocalUnderlay(ip) != nil {
			menuNotice(p.out, "WARNING", "This physical address is not uniquely assigned to a local interface; inspect ip address show before proceeding.")
			continue
		}
		return ip, nil
	}
}

func askMASQUEPrivatePair(p createPrompts, snapshot state.Snapshot) (domain.LinkAddresses, error) {
	for {
		ownText, err := p.ask("Private IPv4 on THIS server (example 10.252.98.2; q=back): ")
		if err != nil {
			return domain.LinkAddresses{}, err
		}
		peerText, err := p.ask("Private IPv4 on OTHER server (example 10.252.98.1; q=back): ")
		if err != nil {
			return domain.LinkAddresses{}, err
		}
		own, ownErr := netip.ParseAddr(ownText)
		peer, peerErr := netip.ParseAddr(peerText)
		if ownErr != nil || peerErr != nil || !own.Is4() || !peer.Is4() || !own.IsPrivate() || !peer.IsPrivate() || own == peer {
			menuNotice(p.out, "WARNING", "Use two distinct private IPv4 addresses (RFC1918), without /32 suffix. All MASQUE private routes use /32.")
			continue
		}
		conflict := false
		for _, row := range snapshot.Links {
			for _, addr := range []netip.Addr{row.Desired.Addresses.Local.Addr(), row.Desired.Addresses.Peer.Addr()} {
				if addr == own || addr == peer {
					conflict = true
				}
			}
		}
		if conflict {
			menuNotice(p.out, "WARNING", "This private address is already used by a saved Link; choose two different addresses.")
			continue
		}
		return domain.LinkAddresses{Local: netip.PrefixFrom(own, 32), Peer: netip.PrefixFrom(peer, 32)}, nil
	}
}

// The menu collects public topology only. Identity issuance, protected
// handoff, owner checks, TUN, route and systemd are exclusively CLI/Engine.
func menuCreateMASQUE(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, opts *runtimeOptions) int {
	return menuCreateMASQUETransport(input, reader, out, errOut, opts, "")
}
func menuCreateMASQUETransport(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, opts *runtimeOptions, transport string) int {
	p := createPrompts{reader: reader, out: out, errOut: errOut}
	httpVersion, protocol := "HTTP/2", "TCP"
	if transport == domain.MASQUETransportH3 {
		httpVersion, protocol = "HTTP/3", "UDP"
	}
	menuScreen(out, "Create / MASQUE CONNECT-IP over authenticated "+httpVersion)
	menuNotice(out, "INFO", "Native STL managed private IPv4 L3 over "+httpVersion+" "+protocol+"; no external WireGuard or sidecar dependency.")
	menuProse(out, "The other server must be able to reach the chosen public "+protocol+" listener. A local Link is NOT proof of remote connectivity.")
	peer, err := askMASQUEUnderlay(p, false, netip.Addr{})
	if err != nil {
		return p.failed(err)
	}
	own, err := askMASQUEUnderlay(p, true, peer)
	if err != nil {
		return p.failed(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snapshot, err := state.NewFileStore(createStateRoot(opts)).Load(ctx)
	if err != nil {
		menuNotice(out, "WARNING", "Cannot inspect saved private address reservations.")
		return 1
	}
	addresses, err := askMASQUEPrivatePair(p, snapshot)
	if err != nil {
		return p.failed(err)
	}
	role, source, err := askCarrierRole(p, "MASQUE", own, peer)
	if err != nil {
		return p.failed(err)
	}
	port, err := askPortDefault(p, "Public MASQUE HTTPS "+protocol+" port [443]: ", 443)
	if err != nil {
		return p.failed(err)
	}
	listener := peer
	if role == "listen" {
		listener = own
	}
	tlsName, err := askMASQUETLSName(p, listener)
	if err != nil {
		return p.failed(err)
	}
	publicTLS, err := askMASQUEPublicTLS(p)
	if err != nil {
		return p.failed(err)
	}
	trust, err := askMASQUEServerTrust(p)
	if err != nil {
		return p.failed(err)
	}
	var local masqueLocalOptions
	if trust == domain.MASQUEServerTrustSystem && role == "listen" {
		local, err = askMASQUELocalCertificate(p, tlsName)
		if err != nil {
			return p.failed(err)
		}
	}
	if transport == domain.MASQUETransportH3 && publicTLS && role == "listen" {
		local.origin, err = askMASQUEWebOrigin(p)
		if err != nil {
			return p.failed(err)
		}
	}
	mtu, err := askMASQUEInitialMTU(p)
	if err != nil {
		return p.failed(err)
	}
	choose := domain.NewLinkID
	if opts != nil && opts.createLinkID != nil {
		choose = opts.createLinkID
	}
	id, err := choose()
	if err != nil || id.Validate() != nil {
		menuNotice(out, "WARNING", "Could not allocate a new Link ID.")
		return 1
	}
	req := masqueCreateRequestV1{SchemaVersion: 1, LinkID: id,
		Underlay:  desiredUnderlayV1{Local: own, Peer: peer},
		Addresses: desiredLinkAddressesV1{Local: addresses.Local, Peer: addresses.Peer},
		Role:      role, Transport: transport, TLSServerName: tlsName, PublicTLS: publicTLS, ServerTrust: trust, MTU: mtu}
	if transport == domain.MASQUETransportH3 {
		req.UDPPort = port
	} else {
		req.TCPPort = port
	}
	if _, _, err := req.makePair(id); err != nil {
		menuNotice(out, "WARNING", "MASQUE physical/private address or TLS name invalid; no credential or Link created.")
		return 2
	}
	if _, err := askPrivateHandoffPath(p, opts, id); err != nil {
		return p.failed(err)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return 1
	}
	menuScreen(out, "Review / confirm MASQUE CONNECT-IP")
	menuField(out, "Backend", "MASQUE / RFC 9484 CONNECT-IP over "+httpVersion)
	if publicTLS {
		menuField(out, "TLS authentication", "Public TLS; protected per-Link "+httpVersion+" CONNECT-IP bearer")
	} else {
		menuField(out, "TLS authentication", "Private mTLS (default)")
	}
	showMASQUEServerTrust(out, trust, role, local)
	if local.origin != "" {
		menuField(out, "Authorized local web origin", safeMenuText(local.origin))
	}
	showCarrierDirectionReview(out, own, peer, role, source, protocol, port)
	menuField(out, "TLS server name", safeMenuText(tlsName))
	menuField(out, "Private IPv4 /32", addresses.Local.Addr().String()+" <-> "+addresses.Peer.Addr().String())
	initialMTU := 1280
	if mtu.Mode == domain.MTUManual {
		initialMTU = mtu.Bytes
	}
	menuField(out, "Initial TUN MTU", strconv.Itoa(initialMTU)+" bytes (peer PMTU not measured)")
	menuNotice(out, "WARNING", "Creates protected Link-specific TLS/authentication credentials, a private receiver handoff, owned systemd service and private TUN/route. No default route is changed.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		return 2
	}
	answer, err := p.askAction("YES", "Create managed MASQUE Link and private peer handoff? Type YES (Enter=cancel): ")
	if errors.Is(err, io.EOF) || errors.Is(err, errCreateCancelled) {
		return 0
	}
	if err != nil {
		return 2
	}
	if !strings.EqualFold(answer, "yes") {
		menuNotice(out, "INFO", "Creation cancelled before any host change.")
		return 0
	}
	createRuntime, err := menuHandoffCreationOptions(opts, id, domain.BackendMASQUE)
	if err != nil {
		return menuGuidedCreateRuntimeFailure(out, domain.BackendMASQUE, err)
	}
	path, err := prepareProtectedMenuHandoff(opts, id)
	if err != nil {
		menuNotice(out, "WARNING", "Cannot reserve the protected peer handoff file.")
		return 1
	}
	menuScreen(out, "Applying / MASQUE managed Link")
	code := linkMASQUECommand(append([]string{"create-masque", "--stdin", "--output", path}, local.flags()...), bytes.NewReader(payload), out, errOut, createRuntime)
	if code != 0 {
		menuNotice(out, "WARNING", "Creation is not confirmed. Preserve the exact handoff, State and private files for inspection/reconciliation; do not regenerate an active identity.")
		return code
	}
	menuScreen(out, "MASQUE Link / local setup complete")
	menuNotice(out, "OK", "Owned local MASQUE helper and private TUN setup completed; authenticated peer stream and bidirectional private-IP traffic remain untested.")
	menuShowNewProtectedHandoff(input, out, opts, id)
	menuProse(out, "On the peer, privately transfer the original offer, preview it, then use stl link import-masque --stdin --confirm SHA256. Test both private IPs separately.")
	if trust == domain.MASQUEServerTrustSystem && role == "dial" {
		menuProse(out, "The receiver is the listener: provide its local certificate and key during Import.")
	}
	return 0
}
