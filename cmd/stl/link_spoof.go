package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"golang.org/x/sys/unix"
)

func spoofCLIError(err error, stderr io.Writer) int {
	fmt.Fprintf(stderr, "Spoof Link: %v\n", err)
	// These typed, non-secret failures are operator-relevant diagnostics;
	// a machine may fix ownership, unit identity or systemd enablement.
	var restoreFailure *linux.RestoreFailure
	if errors.As(err, &restoreFailure) {
		fmt.Fprintf(stderr, "RestorePersistence: reason=%s; diagnostic=%v\n",
			restoreFailure.Kind, restoreFailure.Cause)
	}
	return 1
}
func spoofCLIOptions(options *runtimeOptions) (*runtimeOptions, error) {
	if options != nil {
		return options, nil
	}
	return assembleRuntimeOptionsForBackend(state.DefaultRoot, domain.BackendSpoof)
}
func sourceReady(path string) error {
	_, err := spoof.ReadSources(path)
	if err != nil {
		return fmt.Errorf("create/recheck the local Source list first: %w", err)
	}
	return nil
}
func writeProtectedOffer(path, code string, stage func() error) (resultErr error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("Setup Code output must be an absolute normalized file path")
	}
	stat, err := os.Lstat(filepath.Dir(path))
	if err != nil || !stat.IsDir() || stat.Mode().Perm()&0022 != 0 {
		return errors.New("Setup Code parent directory unavailable or writable by others")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("refuse to overwrite confidential Setup Code")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".stl-offer-*")
	if err != nil {
		return fmt.Errorf("refuse to overwrite confidential Setup Code: %w", err)
	}
	pending := true
	defer func() {
		if pending {
			if e := os.Remove(f.Name()); e != nil && !os.IsNotExist(e) {
				resultErr = errors.Join(resultErr, e)
			}
		}
	}()
	if err = stage(); err != nil {
		f.Close()
		return err
	}
	if _, err = f.WriteString(code + "\n"); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	pending = false
	return syncSetupDir(filepath.Dir(path))
}
func syncSetupDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func readProtectedOffer(path string) (pairing.SpoofSetup, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return pairing.SpoofSetup{}, errors.New("Setup Code must be in a protected absolute file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return pairing.SpoofSetup{}, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 || stat.Size() > 4096 {
		return pairing.SpoofSetup{}, errors.New("Setup Code file missing, insecure or oversized")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return pairing.SpoofSetup{}, errors.New("cannot read protected Setup Code")
	}
	return pairing.DecodeSensitiveSpoofSetup(string(raw))
}

// parseSpoofAltInput accepts exact operator-declared destination IPv4:port
// tuples only. They are not guessed or discovered from forged source headers.
func parseSpoofAltInput(raw string, primary netip.AddrPort) ([]netip.AddrPort, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	result := make([]netip.AddrPort, 0, len(parts))
	for _, part := range parts {
		ep, err := netip.ParseAddrPort(part)
		if err != nil {
			return nil, fmt.Errorf("invalid Spoof alternate endpoint %q: %w", part, err)
		}
		result = append(result, ep)
	}
	if _, err := domain.CanonicalSpoofAlternates(result, primary); err != nil {
		return nil, err
	}
	return result, nil
}

func parseSpoofMTU(raw string) (domain.MTUPolicy, error) {
	if raw == "" || raw == "auto" {
		return domain.MTUPolicy{Mode: domain.MTUAuto}, nil
	}
	m, err := strconv.Atoi(raw)
	if err != nil || m < 576 || m > 65431 {
		return domain.MTUPolicy{}, errors.New("Spoof MTU must be auto or an IPv4-safe 576..65431 value")
	}
	return domain.MTUPolicy{Mode: domain.MTUManual, Bytes: m}, nil
}

// spoofLocalNetwork is configured independently at each endpoint. None of
// these receive bindings/host NIC choices is published in the Setup Code.
type spoofLocalNetwork struct {
	BindIPv4         string
	BindPort         uint16
	BindAlternates   string
	IngressInterface string
}

func spoofLinkFromSetup(offer pairing.SpoofSetup, material spoofhost.Material, sourceFile, device, txProfile string,
	discoveryPPS, backgroundPPS int, mtu domain.MTUPolicy, manageIngress bool, localNetwork ...spoofLocalNetwork) (domain.Link, error) {
	role := material.Role()
	if role != "creator" && role != "recipient" {
		return domain.Link{}, errors.New("invalid local Spoof identity role")
	}
	local, peer := offer.CreatorEndpoint(), offer.RecipientEndpoint()
	privateLocal, privatePeer := offer.CreatorPrivateIPv4(), offer.RecipientPrivateIPv4()
	remoteIdentity := ""
	if role == "recipient" {
		local, peer = peer, local
		privateLocal, privatePeer = privatePeer, privateLocal
		creatorPublic := offer.CreatorPublicKey()
		remoteIdentity = base64.RawURLEncoding.EncodeToString(creatorPublic[:])
	}
	self, err := material.PublicKey()
	if err != nil {
		return domain.Link{}, err
	}
	digest, err := material.Digest()
	if err != nil {
		return domain.Link{}, err
	}
	localAlts, peerAlts := offer.CreatorAlternates(), offer.RecipientAlternates()
	if role == "recipient" {
		localAlts, peerAlts = peerAlts, localAlts
	}
	localAltText, err := domain.CanonicalSpoofAlternates(localAlts, local)
	if err != nil {
		return domain.Link{}, err
	}
	peerAltText, err := domain.CanonicalSpoofAlternates(peerAlts, peer)
	if err != nil {
		return domain.Link{}, err
	}
	bindIP, bindPort, bindAlts, ingress := local.Addr(), local.Port(), "", ""
	if len(localNetwork) > 1 {
		return domain.Link{}, errors.New("one local Spoof binding configuration permitted")
	}
	if len(localNetwork) == 1 {
		conf := localNetwork[0]
		ingress = conf.IngressInterface
		if conf.BindIPv4 != "" {
			parsed, err := netip.ParseAddr(conf.BindIPv4)
			if err != nil || !parsed.Is4() || parsed.String() != conf.BindIPv4 {
				return domain.Link{}, errors.New("Spoof --bind-ipv4 must be one canonical locally assigned IPv4")
			}
			bindIP = parsed
		}
		if conf.BindPort != 0 {
			bindPort = conf.BindPort
		}
		bindAlts = conf.BindAlternates
		if _, err := domain.ParseSpoofAlternates(bindAlts, netip.AddrPortFrom(bindIP, bindPort)); err != nil {
			return domain.Link{}, fmt.Errorf("local receive bind alternates: %w", err)
		}
	}
	outer := offer.OuterProtocol()
	encapsulation := domain.EncapUDP
	if outer != "" && outer != "udp" && outer != "auto" {
		encapsulation = domain.EncapNative
	}
	link := domain.Link{ID: offer.LinkID(), Backend: domain.BackendSpoof, Encapsulation: encapsulation,
		Underlay:  domain.Underlay{Local: local.Addr(), Peer: peer.Addr()},
		Addresses: domain.LinkAddresses{Local: netip.PrefixFrom(privateLocal, 32), Peer: netip.PrefixFrom(privatePeer, 32)},
		Spoof: domain.SpoofOptions{OuterProtocol: outer, TxProfile: txProfile, Role: role, SourceFile: sourceFile,
			LocalAlternates: localAltText, PeerAlternates: peerAltText, DiscoveryPPS: discoveryPPS, BackgroundPPS: backgroundPPS, PrivateMTU: mtu, ManageIngress: manageIngress, ListenPort: local.Port(),
			PeerPort: peer.Port(), BindIPv4: bindIP, BindPort: bindPort, BindAlternates: bindAlts, IngressInterface: ingress, Interface: device,
			LocalPublicKey: base64.RawURLEncoding.EncodeToString(self[:]),
			PeerPublicKey:  remoteIdentity, MaterialSHA256: digest},
	}
	return link, link.Validate()
}
func spoofLocalOptions(bindIPv4 *string, bindPort *int, bindAlts, ingressDevice *string) (spoofLocalNetwork, error) {
	if *bindPort < 0 || *bindPort > 65535 {
		return spoofLocalNetwork{}, errors.New("--bind-port must be 1..65535 (or omit for advertised port)")
	}
	return spoofLocalNetwork{BindIPv4: *bindIPv4, BindPort: uint16(*bindPort),
		BindAlternates: *bindAlts, IngressInterface: *ingressDevice}, nil
}

func spoofResult(out io.Writer, jsonOutput bool, op string, result app.Result, offerPath string) int {
	if jsonOutput {
		v := struct {
			SchemaVersion  int           `json:"schema_version"`
			Operation      string        `json:"operation"`
			LinkID         domain.LinkID `json:"link_id"`
			Provisioned    bool          `json:"provisioned"`
			PeerConnected  bool          `json:"peer_connected"`
			RetainOriginal bool          `json:"retain_original"`
		}{1, op, result.LinkID, true, false, true}
		if json.NewEncoder(out).Encode(v) != nil {
			return 1
		}
	} else {
		fmt.Fprintf(out, "Spoof %s: Link %s provisioned; peer connectivity NOT yet proven.\n", op, result.LinkID)
		if offerPath != "" {
			fmt.Fprintf(out, "Confidential one-time handoff file: %s\n", offerPath)
		}
	}
	return 0
}
func runSpoofCommand(args []string, stdout, stderr io.Writer, options *runtimeOptions, report *setupReport) int {
	if len(args) == 0 {
		return 2
	}
	var budget time.Duration
	if args[0] == "create-spoof" || args[0] == "import-spoof" || args[0] == "resume-spoof" {
		var err error
		budget, err = configuredOperationTimeout(lifecycleTimeoutEnv, 2*time.Minute)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
	}
	switch args[0] {
	case "create-spoof":
		f := flag.NewFlagSet("create-spoof", flag.ContinueOnError)
		f.SetOutput(stderr)
		reserved := f.String("link-id", "", "optional previously allocated Link ID")
		creator := f.String("creator", "", "creator's real IPv4:PORT")
		recipient := f.String("recipient", "", "recipient's real IPv4:PORT")
		creatorIP := f.String("creator-private", "", "creator's tunnel IPv4")
		recipientIP := f.String("recipient-private", "", "recipient's tunnel IPv4")
		sources := f.String("sources", spoof.DefaultSourcesPath, "local Source file path")
		bindIPv4 := f.String("bind-ipv4", "", "local post-DNAT receive-bind IPv4 (default=local advertised IPv4)")
		bindPort := f.Int("bind-port", 0, "post-DNAT receive-bind port (default=local advertised port)")
		bindAlts := f.String("bind-alts", "", "additional locally assigned IPv4:PORT bind endpoints; NOT advertised")
		ingressDevice := f.String("ingress-device", "", "optional actual receiving interface, independent of --device (required with --manage-ingress)")
		device := f.String("device", "", "explicit local egress interface (optional)")
		outer := f.String("outer", "auto", "STL outer profile: auto, udp, icmp, tcp, gre, ipip, proto58, proto58-echo, l2tpv3")
		txProfile := f.String("tx-outer", "", "optional local outgoing profile when --outer auto; remote peer may choose independently")
		creatorAlts := f.String("creator-alts", "", "comma-separated additional creator real IPv4:PORT receive endpoints")
		recipientAlts := f.String("recipient-alts", "", "comma-separated additional recipient real IPv4:PORT receive endpoints")
		discoveryPPS := f.Int("discovery-pps", 0, "local disconnected discovery packets per second; zero=default")
		backgroundPPS := f.Int("background-pps", 0, "local connected background packets per second; zero=default")
		manageIngress := f.Bool("manage-ingress", false, "opt-in exact Link-owned ingress rules; requires --ingress-device")
		mtuRaw := f.String("mtu", "auto", "private TUN MTU: auto or 576..65431 IPv4 bytes")
		output := f.String("output", "", "private 0600 Setup Code filename")
		asJSON := f.Bool("json", false, "machine response")
		if f.Parse(args[1:]) != nil || len(f.Args()) != 0 || (report.machine && !*asJSON) {
			return 2
		}
		if *output == "" {
			return spoofCLIError(errors.New("private --output filename required"), stderr)
		}
		if err := sourceReady(*sources); err != nil {
			report.Phase = "source_unavailable"
			return spoofCLIError(err, stderr)
		}
		a, err := netip.ParseAddrPort(*creator)
		if err != nil {
			return spoofCLIError(errors.New("invalid --creator IPv4:PORT"), stderr)
		}
		b, err := netip.ParseAddrPort(*recipient)
		if err != nil {
			return spoofCLIError(errors.New("invalid --recipient IPv4:PORT"), stderr)
		}
		aIP, err := netip.ParseAddr(*creatorIP)
		if err != nil {
			return spoofCLIError(errors.New("invalid --creator-private IPv4"), stderr)
		}
		bIP, err := netip.ParseAddr(*recipientIP)
		if err != nil {
			return spoofCLIError(errors.New("invalid --recipient-private IPv4"), stderr)
		}
		id := domain.LinkID(*reserved)
		provided := false
		f.Visit(func(v *flag.Flag) {
			if v.Name == "link-id" {
				provided = true
			}
		})
		if !provided {
			id, err = domain.NewLinkID()
		} else {
			err = id.Validate()
		}
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		report.ID = id
		private, pub, err := spoof.GenerateIdentity()
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		offer, err := pairing.NewSpoofSetup(id, a, b, aIP, bIP, pub)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		offer, err = offer.WithOuterProtocol(*outer)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		ca, err := parseSpoofAltInput(*creatorAlts, a)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		ra, err := parseSpoofAltInput(*recipientAlts, b)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		offer, err = offer.WithAlternates(ca, ra)
		if err != nil {
			return spoofCLIError(err, stderr)
		}

		m, err := spoofhost.NewMaterial(id, "creator", private, offer.Secret())
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		code, err := offer.EncodeSensitive()
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		m = m.WithIssuance(code)
		mtu, err := parseSpoofMTU(*mtuRaw)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		network, err := spoofLocalOptions(bindIPv4, bindPort, bindAlts, ingressDevice)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		link, err := spoofLinkFromSetup(offer, m, *sources, *device, *txProfile, *discoveryPPS, *backgroundPPS, mtu, *manageIngress, network)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		if err := spoofhost.PreflightIngressPrerequisites(context.Background(), link); err != nil {
			return spoofCLIError(fmt.Errorf("Spoof managed firewall preflight before Setup Code publication: %w", err), stderr)
		}
		if *output == "" {
			return spoofCLIError(errors.New("confidential Setup Code file required"), stderr)
		}
		opts, err := spoofCLIOptions(options)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		engine, err := buildRuntimeEngine(*opts)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		ctx, cancel := signalOperationContext(budget)
		defer cancel()
		report.Retain = true
		report.Phase = "preflight_failed"
		ctx = app.WithSavedPrecondition(ctx, app.SavedPrecondition{LinkID: id, Absent: true})
		result, err := engine.EnsureWithSpoofProvision(ctx, link, func() error {
			filename, e := spoofhost.MaterialFile(opts.stateRoot, id)
			if e != nil {
				return e
			}
			if _, e = os.Lstat(filepath.Dir(filename)); !os.IsNotExist(e) {
				report.Phase = "conflicting"
				report.Retain = true
				return errors.New("protected Link directory already reserved or unavailable")
			}
			e = writeProtectedOffer(*output, code, func() error {
				report.Phase = "reconciliation_required"
				report.Retain = true
				if _, err := spoofhost.StageMaterial(opts.stateRoot, m); err != nil {
					return err
				}
				if err := spoofhost.StageConfig(opts.stateRoot, link); err != nil {
					return err
				}
				for _, dir := range []string{filepath.Dir(filename), filepath.Dir(filepath.Dir(filename)), opts.stateRoot} {
					if err := syncSetupDir(dir); err != nil {
						return err
					}
				}
				report.Phase = "publication_uncertain"
				return nil
			})
			if e == nil {
				report.Phase = "published"
			}
			return e
		})
		if err != nil {
			report.Evidence = stlerr.EvidenceOf(err)
			if report.Phase != "published" {
				return spoofCLIError(err, stderr)
			}
			return spoofCLIError(fmt.Errorf("Setup Code preserved at %s but Link provisioning not confirmed: %w", *output, err), stderr)
		}
		return spoofResult(stdout, *asJSON, "create", result, *output)

	case "import-spoof", "resume-spoof":
		report.Retain = true
		f := flag.NewFlagSet(args[0], flag.ContinueOnError)
		f.SetOutput(stderr)
		setup := f.String("setup", "", "private creator-issued Setup Code file")
		sources := f.String("sources", spoof.DefaultSourcesPath, "recipient-local source list")
		bindIPv4 := f.String("bind-ipv4", "", "local post-DNAT receive-bind IPv4 (default=local advertised IPv4)")
		bindPort := f.Int("bind-port", 0, "post-DNAT receive-bind port (default=local advertised port)")
		bindAlts := f.String("bind-alts", "", "additional locally assigned IPv4:PORT bind endpoints; NOT advertised")
		ingressDevice := f.String("ingress-device", "", "optional actual receiving interface, independent of --device (required with --manage-ingress)")
		device := f.String("device", "", "optional recipient-local egress interface")
		txProfile := f.String("tx-outer", "", "optional local outgoing profile when Code uses auto; use same flag for exact creator resume")
		manageIngress := f.Bool("manage-ingress", false, "opt-in exact Link-owned ingress rules; requires --ingress-device")
		mtuRaw := f.String("mtu", "auto", "endpoint-local private TUN MTU: auto or 576..65431; use original for resume")
		discoveryPPS := f.Int("discovery-pps", 0, "local disconnected discovery packets per second; use original for resume")
		backgroundPPS := f.Int("background-pps", 0, "local connected background packets per second; use original for resume")
		asJSON := f.Bool("json", false, "machine response")
		if f.Parse(args[1:]) != nil || len(f.Args()) != 0 || (report.machine && !*asJSON) {
			return 2
		}
		if err := sourceReady(*sources); err != nil {
			report.Phase = "source_unavailable"
			return spoofCLIError(err, stderr)
		}
		report.Phase = "invalid_setup"
		offer, err := readProtectedOffer(*setup)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		opts, err := spoofCLIOptions(options)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		report.ID = offer.LinkID()
		report.Phase = "reconciliation_required"
		// A confirmed re-import MUST reuse the original locally protected B key.
		filename, err := spoofhost.MaterialFile(opts.stateRoot, offer.LinkID())
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		if args[0] == "resume-spoof" {
			m, _, err := spoofhost.ReadMaterial(opts.stateRoot, offer.LinkID(), "")
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			if !matchesIssuance(m, offer) || m.Role() != "creator" || m.BootstrapKey() != offer.Secret() {
				return spoofCLIError(errors.New("Creator resume requires exact original protected identity"), stderr)
			}
			own, err := m.PublicKey()
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			if own != offer.CreatorPublicKey() {
				return spoofCLIError(errors.New("Creator Setup Code and original public key differ"), stderr)
			}
			mtu, err := parseSpoofMTU(*mtuRaw)
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			network, err := spoofLocalOptions(bindIPv4, bindPort, bindAlts, ingressDevice)
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			link, err := spoofLinkFromSetup(offer, m, *sources, *device, *txProfile, *discoveryPPS, *backgroundPPS, mtu, *manageIngress, network)
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			snapshot, err := state.NewFileStore(opts.stateRoot).Load(context.Background())
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			if saved, present := snapshot.Find(link.ID); present {
				if saved.Desired.Backend != domain.BackendSpoof {
					return spoofCLIError(errors.New("Link ID already owned by another backend"), stderr)
				}
				prior := saved.Desired
				prior.Spoof.PeerPublicKey = ""
				if prior != link {
					return spoofCLIError(errors.New("original protected Spoof topology differs from pending resume"), stderr)
				}
				link = saved.Desired
			}
			if err := spoofhost.PreflightIngressPrerequisites(context.Background(), link); err != nil {
				return spoofCLIError(fmt.Errorf("Spoof managed ingress prerequisite before provisioning: %w", err), stderr)
			}
			engine, err := buildRuntimeEngine(*opts)
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			ctx, cancel := signalOperationContext(budget)
			defer cancel()
			result, err := engine.EnsureWithSpoofProvision(ctx, link, func() error {
				if _, _, err := spoofhost.ReadMaterial(opts.stateRoot, link.ID, link.Spoof.MaterialSHA256); err != nil {
					return err
				}
				return spoofhost.StageConfig(opts.stateRoot, link)
			})
			if err != nil {
				report.Evidence = stlerr.EvidenceOf(err)
				report.Phase = "reconciliation_required"
				return spoofCLIError(err, stderr)
			}
			return spoofResult(stdout, *asJSON, "resume", result, "")
		}
		freshRecipient := false
		var m spoofhost.Material
		if _, err = os.Lstat(filename); os.IsNotExist(err) {
			freshRecipient = true
			private, _, e := spoof.GenerateIdentity()
			if e != nil {
				return spoofCLIError(e, stderr)
			}
			m, e = spoofhost.NewMaterial(offer.LinkID(), "recipient", private, offer.Secret())
			if e != nil {
				return spoofCLIError(e, stderr)
			}
		} else if err == nil {
			m, _, err = spoofhost.ReadMaterial(opts.stateRoot, offer.LinkID(), "")
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			if m.Role() != "recipient" || m.BootstrapKey() != offer.Secret() {
				return spoofCLIError(errors.New("existing Link has different protected recipient identity"), stderr)
			}
		} else {
			return spoofCLIError(err, stderr)
		}
		mtu, err := parseSpoofMTU(*mtuRaw)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		network, err := spoofLocalOptions(bindIPv4, bindPort, bindAlts, ingressDevice)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		link, err := spoofLinkFromSetup(offer, m, *sources, *device, *txProfile, *discoveryPPS, *backgroundPPS, mtu, *manageIngress, network)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		if err := spoofhost.PreflightIngressPrerequisites(context.Background(), link); err != nil {
			return spoofCLIError(fmt.Errorf("Spoof managed ingress prerequisite before provisioning: %w", err), stderr)
		}
		engine, err := buildRuntimeEngine(*opts)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		ctx, cancel := signalOperationContext(budget)
		defer cancel()
		if freshRecipient {
			ctx = app.WithSavedPrecondition(ctx, app.SavedPrecondition{LinkID: link.ID, Absent: true})
		}
		result, err := engine.EnsureWithSpoofProvision(ctx, link, func() error {
			if freshRecipient {
				if _, e := os.Lstat(filepath.Dir(filename)); !os.IsNotExist(e) {
					return errors.New("recipient protected directory already exists or unavailable")
				}
			}
			if !freshRecipient {
				if _, _, err := spoofhost.ReadMaterial(opts.stateRoot, link.ID, link.Spoof.MaterialSHA256); err != nil {
					return err
				}
			} else if _, err := spoofhost.StageMaterial(opts.stateRoot, m); err != nil {
				return err
			}
			return spoofhost.StageConfig(opts.stateRoot, link)
		})
		if err != nil {
			report.Evidence = stlerr.EvidenceOf(err)
			report.Phase = "reconciliation_required"
			return spoofCLIError(err, stderr)
		}
		return spoofResult(stdout, *asJSON, "import", result, "")

	case "spoof-status":
		asJSON := false
		if len(args) == 3 && args[2] == "--json" {
			asJSON = true
		} else if len(args) != 2 {
			return 2
		}
		id := domain.LinkID(args[1])
		if id.Validate() != nil {
			return spoofCLIError(errors.New("invalid Spoof Link ID"), stderr)
		}
		opts, err := spoofCLIOptions(options)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		snapshot, err := state.NewFileStore(opts.stateRoot).Load(context.Background())
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		record, present := snapshot.Find(id)
		if !present || record.Desired.Backend != domain.BackendSpoof {
			return spoofCLIError(errors.New("Spoof Link not committed in local State"), stderr)
		}
		var host *spoofhost.Host
		executable := opts.executable
		if executable == "" {
			executable, err = os.Executable()
			if err != nil {
				return spoofCLIError(err, stderr)
			}
			executable, err = canonicalSTLExecutable(executable)
			if err != nil {
				return spoofCLIError(err, stderr)
			}
		}
		host, err = spoofhost.New(opts.stateRoot, executable)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		observed, err := host.Inspect(context.Background(), record.Desired)
		if err != nil {
			return spoofCLIError(err, stderr)
		}
		status := spoofhost.TrustedRuntimeStatus(opts.stateRoot, id, observed)
		rpManaged := rpFilterStatusForLink(snapshot, id)
		rpLink := record.Desired
		if rpManaged != nil {
			// Explicit owner override takes precedence for managed policy
			// diagnostics; saved default ingress remains available in Link.
			rpLink.Spoof.IngressInterface = rpManaged.Interface
		}
		rp := effectiveSpoofRPFilterStatus(rpLink)
		if asJSON {
			r := struct {
				SchemaVersion      int                       `json:"schema_version"`
				LocallyProvisioned bool                      `json:"locally_provisioned"`
				ManagedHelperReady bool                      `json:"managed_helper_ready"`
				Runtime            spoofhost.RuntimeStatus   `json:"runtime"`
				RPFilter           spoofhost.RPFilterStatus  `json:"rp_filter"`
				RPFilterManaged    *state.SpoofRPFilterClaim `json:"rp_filter_managed,omitempty"`
			}{1, true, observed.RuntimeReady, status, rp, rpManaged}
			if json.NewEncoder(stdout).Encode(r) != nil {
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "Link %s, helper ready=%t, authenticated transport=%s, bilateral=%t, private IPv4 ICMP=%s, private tx/rx=%d/%d, candidates=%d, last error=%s\n",
				id, observed.RuntimeReady, status.State, status.BilateralConfirmed, status.PrivateL3Status, status.SentPrivatePackets, status.ReceivedPrivatePackets, status.SourceCandidates, status.LastError)
			if status.PrivateICMPError != "" {
				fmt.Fprintf(stdout, "Private ICMP check: %s (TCP/UDP may still be usable; verify independently)\n", status.PrivateICMPError)
			}
			if rpManaged != nil {
				fmt.Fprintf(stdout, "STL rp_filter policy: managed %s on %s; explicit owner cleanup on Remove/reboot.\n", rpManaged.Mode, rpManaged.Interface)
			}
			if rp.ReadError != "" {
				fmt.Fprintf(stdout, "rp_filter inspection: %s\n", rp.ReadError)
			} else if rp.Mode == "UNVERIFIED" {
				fmt.Fprintf(stdout, "Incoming rp_filter: UNVERIFIED; %s\n", rp.Note)
			} else {
				fmt.Fprintf(stdout, "Incoming rp_filter: %s (all=%d interface=%d effective=%d); %s\n", rp.Mode, rp.All, rp.Interface, rp.Effective, rp.Note)
				if rp.Mode == "STRICT" || rp.Mode == "LOOSE" {
					fmt.Fprintf(stdout, "If this Linux policy blocks the Link, preview: stl link rp-filter plan %s --mode loose (or --mode off)\n", id)
				}
			}
		}
		return 0
	default:
		return 2
	}
}

func spoofHelperCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "--config" || os.Geteuid() != 0 {
		return 2
	}
	filename := args[1]
	id := domain.LinkID(filepath.Base(filepath.Dir(filename)))
	expected, err := spoofhost.ConfigPath(state.DefaultRoot, id)
	if err != nil || filename != expected {
		return spoofCLIError(errors.New("Spoof helper config is not a committed Link-scoped path"), stderr)
	}
	opts, err := assembleRuntimeBackendOptions(state.DefaultRoot, domain.BackendSpoof)
	if err != nil {
		return spoofCLIError(err, stderr)
	}
	engine, err := buildRuntimeEngine(*opts)
	if err != nil {
		return spoofCLIError(err, stderr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = spoofhost.RunAgent(ctx, state.DefaultRoot, id, func(session *spoof.Session) error {
		_, err := engine.BindAuthenticatedSpoofPeer(ctx, session)
		return err
	})
	if err != nil {
		return spoofCLIError(err, stderr)
	}
	fmt.Fprintln(stdout, "Spoof helper stopped")
	return 0
}
