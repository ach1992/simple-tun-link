// Package masque adapts the authenticated CONNECT-IP datapath to the one STL
// Engine's transactional Backend contract. It is not a second Link Engine.
// The host adapter owns exact-name service/kernel inventory and credentials.
package masque

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

type HostObservation struct {
	UnitExists      bool
	UnitOwned       bool
	UnitActive      bool
	InterfaceExists bool
	InterfaceOwned  bool
	InterfaceIndex  int
	// Invocation and process start identify the observed service generation,
	// not a historical credential or a proof of remote connectivity.
	UnitGeneration string
	InvocationID   string
	ProcessID      int
	StartMonotonic uint64
	UnitState      string
	LocalAddress   netip.Prefix
	PeerRoute      bool
	// RuntimeReady denotes an active original per-Link helper, exact
	// protected credential identity and the expected owned TUN/route.
	RuntimeReady   bool
	TXQueueKnown   bool
	TXQueuePackets uint32
	MTUBytes       int
}

// Host is deliberately an injected, nonpublic lifecycle adapter. Production
// may start/stop only exact Link-owned services; the raw kernel/service names,
// existence and matching aliases do not authorize adoption of foreign state.
type Host interface {
	Inspect(context.Context, domain.Link) (HostObservation, error)
	Preflight(context.Context, domain.Link, bool) error
	Start(context.Context, domain.Link, HostObservation) (HostObservation, core.Rollback, error)
	Stop(context.Context, domain.Link, HostObservation) (core.Rollback, error)
}

type Backend struct{ host Host }

func New(host Host) (*Backend, error) {
	if host == nil {
		return nil, errors.New("MASQUE host adapter is required")
	}
	return &Backend{host: host}, nil
}

func (*Backend) Kind() domain.Backend { return domain.BackendMASQUE }

type observation struct {
	link domain.Link
	host HostObservation
}

func (o observation) ObservedResources() []domain.ResourceClaim {
	if !o.host.InterfaceExists && !o.host.UnitExists {
		return nil
	}
	var r []domain.ResourceClaim
	if o.host.InterfaceExists {
		name, _ := masque.AgentInterfaceName(o.link.ID)
		r = append(r, domain.ResourceClaim{Kind: domain.ResourceInterface, Key: name})
		if o.host.LocalAddress.IsValid() {
			r = append(r, domain.ResourceClaim{Kind: domain.ResourceLinkAddress, Key: o.host.LocalAddress.Addr().String()})
		}
	}
	if o.host.UnitExists {
		r = append(r, domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "masque/unit/" + string(o.link.ID)})
	}
	return r
}

// Queue observation does not confer ownership or redefine runtime readiness.
func (h HostObservation) MatchesTXQueue(policy domain.TXQueuePolicy) bool {
	return !policy.Managed || (h.TXQueueKnown && h.TXQueuePackets == policy.Packets)
}

// MatchesMTU verifies the helper-owned creation policy. Legacy material
// retains its existing verification path. An opt-out makes no live write.
func (h HostObservation) MatchesMTU(l domain.Link) bool {
	return l.MASQUE.MTUTuning == (domain.MASQUEMTUTuning{}) ||
		l.MTU.Mode == domain.MTUUnmanagedExplicit || h.MTUBytes == l.MASQUERuntimeMTU()
}

// SameRuntime compares exact ownership/lifecycle witnesses. Observed local
// tuning values are volatile, not an additional authority to stop a unit.
func (h HostObservation) SameRuntime(other HostObservation) bool {
	h.TXQueueKnown, other.TXQueueKnown = false, false
	h.TXQueuePackets, other.TXQueuePackets = 0, 0
	h.MTUBytes, other.MTUBytes = 0, 0
	return h == other
}

func (h HostObservation) absent() bool {
	return !h.UnitExists && !h.UnitActive && !h.InterfaceExists
}

func (h HostObservation) localActivation() core.LocalActivation {
	if h.RuntimeReady && h.UnitOwned && h.InterfaceOwned && h.InterfaceIndex > 0 {
		return core.LocalActivation{State: "up", IfIndex: h.InterfaceIndex}
	}
	if h.absent() {
		return core.LocalActivation{State: "absent"}
	}
	return core.LocalActivation{State: "unknown"}
}

func (o observation) LocalActivation() core.LocalActivation {
	return o.host.localActivation()
}

// LocalActivationForClaims projects an already obtained Host observation
// without another host query or an inference from a name alone.
func LocalActivationForClaims(link domain.Link, claims []domain.ResourceClaim, observed HostObservation) core.LocalActivation {
	expected, err := expectedClaims(link)
	if err != nil || !exactCommittedClaims(core.Request{Link: link, Prior: &link, OwnedResources: claims}, expected) {
		return core.LocalActivation{State: "unknown"}
	}
	return observed.localActivation()
}

func (b *Backend) ObserveLocalActivation(ctx context.Context, link domain.Link, claims []domain.ResourceClaim) (core.LocalActivation, error) {
	o, err := b.Inspect(ctx, link)
	if err != nil {
		return core.LocalActivation{State: "unknown"}, err
	}
	return LocalActivationForClaims(link, claims, o.(observation).host), nil
}

type plan struct {
	before    HostObservation
	after     HostObservation
	link      domain.Link
	resources []domain.ResourceClaim
	start     bool
	stop      bool
}

func (p plan) Empty() bool                       { return !p.start && !p.stop }
func (p plan) Resources() []domain.ResourceClaim { return slices.Clone(p.resources) }

func expectedClaims(link domain.Link) ([]domain.ResourceClaim, error) {
	name, err := masque.AgentInterfaceName(link.ID)
	if err != nil {
		return nil, err
	}
	r := []domain.ResourceClaim{
		{Kind: domain.ResourceInterface, Key: name},
		{Kind: domain.ResourceLinkAddress, Key: link.Addresses.Local.Addr().String()},
		{Kind: domain.ResourceLinkSubnet, Key: link.Addresses.Local.Masked().String()},
		{Kind: domain.ResourceRoute, Key: "masque/peer/" + link.Addresses.Peer.String()},
		{Kind: domain.ResourceBackendID, Key: "masque/unit/" + string(link.ID)},
		{Kind: domain.ResourceBackendID, Key: "masque/material/" + string(link.ID) + "/" + link.MASQUE.MaterialSHA256},
	}
	if link.MASQUE.Role == "listen" {
		kind := domain.ResourceTCPListenPort
		if link.MASQUE.TransportName() == domain.MASQUETransportH3 {
			kind = domain.ResourceUDPListenPort
		}
		r = append(r, domain.ResourceClaim{Kind: kind, Key: strconv.Itoa(int(link.MASQUE.Port()))})
	}
	for _, c := range r {
		if err := c.Validate(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// ValidateTopology is the canonical side-effect-free admission for public
// creator/offer inputs, before credentials or files are issued. The Engine
// rechecks the same topology at actual resource planning.
func ValidateTopology(link domain.Link) error { return validateLink(link) }

func validateLink(link domain.Link) error {
	if link.Backend != domain.BackendMASQUE || link.Validate() != nil {
		return errors.New("invalid managed MASQUE Link")
	}
	for _, prefix := range []netip.Prefix{link.Addresses.Local, link.Addresses.Peer} {
		if err := composition.ValidateComposedPrivateIPv4Route(prefix); err != nil {
			return fmt.Errorf("MASQUE private route is invalid: %w", err)
		}
	}
	for _, ip := range []netip.Addr{link.Underlay.Local, link.Underlay.Peer} {
		if ip.Is4() && (link.Addresses.Local.Contains(ip) || link.Addresses.Peer.Contains(ip)) {
			return errors.New("MASQUE private route captures its physical TLS peer")
		}
	}
	return nil
}

// DiagnosticState reads only this Link's systemd, TUN, route and protected
// identity. It never probes peer traffic or implies an authenticated stream.
func (b *Backend) DiagnosticState(ctx context.Context, link domain.Link) (HostObservation, error) {
	if err := validateLink(link); err != nil {
		return HostObservation{}, err
	}
	return b.host.Inspect(ctx, link)
}

func (b *Backend) Inspect(ctx context.Context, link domain.Link) (core.Observation, error) {
	if err := validateLink(link); err != nil {
		return nil, err
	}
	observed, err := b.host.Inspect(ctx, link)
	if err != nil {
		return nil, err
	}
	return observation{link: link, host: observed}, nil
}

func observedLink(req core.Request) domain.Link {
	if (req.EditTXQueue || req.EditMTU) && req.Prior != nil {
		return *req.Prior
	}
	return req.Link
}

func needsRestart(req core.Request, h HostObservation) bool {
	if !req.RestartLocal {
		return false
	}
	if req.EditMTU && req.Prior != nil {
		return req.Prior.MASQUERuntimeMTU() != req.Link.MASQUERuntimeMTU() ||
			((req.Link.MTU.Mode == domain.MTUAuto || req.Link.MTU.Mode == domain.MTUManual) && h.MTUBytes != req.Link.MASQUERuntimeMTU())
	}
	return !req.EditTXQueue || req.Prior == nil || req.Prior.TXQueue != req.Link.TXQueue || !h.MatchesTXQueue(req.Link.TXQueue)
}

func (b *Backend) Plan(ctx context.Context, req core.Request, observed core.Observation) (core.Plan, error) {
	_ = ctx
	o, ok := observed.(observation)
	if !ok || o.link != observedLink(req) {
		return nil, errors.New("MASQUE observed Link identity changed")
	}
	if err := validateLink(req.Link); err != nil {
		return nil, err
	}
	claims, err := expectedClaims(req.Link)
	if err != nil {
		return nil, err
	}
	p := &plan{link: req.Link, resources: claims, before: o.host, after: o.host}
	switch req.Operation {
	case core.OperationEnsure:
		p.start = !o.host.RuntimeReady || needsRestart(req, o.host)
		p.stop = needsRestart(req, o.host) && o.host.RuntimeReady
	case core.OperationPause:
		p.stop = !o.host.absent()
	case core.OperationRemove:
		p.stop = o.host.UnitExists || o.host.InterfaceExists
	default:
		return nil, errors.New("unsupported MASQUE Link operation")
	}
	return p, nil
}

func exactCommittedClaims(req core.Request, expected []domain.ResourceClaim) bool {
	if req.Prior == nil || (*req.Prior != req.Link &&
		!(req.EditTXQueue && req.Prior.SameExceptTXQueue(req.Link)) &&
		!(req.EditMTU && req.Prior.AllowsLocalMTUEditTo(req.Link))) {
		return false
	}
	copyExpected := slices.Clone(expected)
	slices.SortFunc(copyExpected, func(a, b domain.ResourceClaim) int {
		return strings.Compare(a.Canonical(), b.Canonical())
	})
	return slices.Equal(req.OwnedResources, copyExpected)
}

func (b *Backend) Validate(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) error {
	o, ok := observed.(observation)
	p, pok := candidate.(*plan)
	if !ok || !pok || o.link != observedLink(req) || p.link != req.Link {
		return errors.New("MASQUE stale host plan")
	}
	expected, err := expectedClaims(req.Link)
	if err != nil || !slices.Equal(p.resources, expected) {
		return errors.New("MASQUE resource claims differ from intended Link")
	}
	h := o.host
	if !p.before.SameRuntime(h) {
		return errors.New("MASQUE host generation changed since planning")
	}
	local := req.Operation == core.OperationPause || req.ResumePaused || req.RestartLocal
	if req.EditTXQueue && (req.Prior == nil || !req.Prior.SameExceptTXQueue(req.Link) ||
		(req.Operation != core.OperationPause && !(req.Operation == core.OperationEnsure && req.RestartLocal))) {
		return errors.New("MASQUE TX queue edit does not bind exact prior intent")
	}
	if req.EditMTU && (req.EditTXQueue || req.Prior == nil || !req.Prior.AllowsLocalMTUEditTo(req.Link) ||
		(req.Operation != core.OperationPause && !(req.Operation == core.OperationEnsure && req.RestartLocal))) {
		return errors.New("MASQUE MTU edit does not bind exact prior intent")
	}
	if (req.EditTXQueue || req.EditMTU) && req.Operation == core.OperationPause && !h.absent() {
		return errors.New("paused MASQUE tuning edit requires verified vacancy")
	}
	if local {
		if !exactCommittedClaims(req, expected) {
			return errors.New("MASQUE local activation requires exact committed owner claims")
		}
		if !h.RuntimeReady && !h.absent() {
			return errors.New("MASQUE partial runtime requires exact-owner reconciliation")
		}
	}
	if h.UnitExists && !h.UnitOwned {
		return errors.New("MASQUE service exists without original Link ownership")
	}
	if h.InterfaceExists && !h.InterfaceOwned {
		return errors.New("MASQUE interface is not an original Link-owned TUN")
	}
	if h.UnitActive && !h.UnitExists {
		return errors.New("MASQUE active service inventory inconsistent")
	}
	if h.RuntimeReady && (!h.UnitActive || !h.InterfaceExists || !h.PeerRoute || h.LocalAddress != req.Link.Addresses.Local) {
		return errors.New("MASQUE runtime readiness lacks the entire owned interface/route")
	}
	if h.InterfaceExists && (!h.UnitActive || !h.UnitOwned) {
		return errors.New("MASQUE orphan or unrelated TUN requires exact-owner recovery")
	}
	switch req.Operation {
	case core.OperationPause:
		if p.stop != !h.absent() || p.start {
			return errors.New("MASQUE Pause plan stale")
		}
		if p.stop {
			return b.host.Preflight(ctx, req.Link, true)
		}
		return nil
	case core.OperationEnsure:
		if req.Prior != nil && !exactCommittedClaims(req, expected) {
			return errors.New("MASQUE committed owner claims changed")
		}
		if req.Prior == nil && (h.UnitExists || h.InterfaceExists) {
			return errors.New("MASQUE existing service/interface cannot be adopted as a new Link")
		}
		if h.UnitActive && !h.RuntimeReady {
			return errors.New("MASQUE partial active runtime requires reconciliation")
		}
		if p.start != (!h.RuntimeReady || needsRestart(req, h)) || p.stop != (needsRestart(req, h) && h.RuntimeReady) {
			return errors.New("MASQUE start plan stale")
		}
		return b.host.Preflight(ctx, req.Link, false)
	case core.OperationRemove:
		if !exactCommittedClaims(req, expected) {
			return errors.New("MASQUE Remove needs exact committed Link resource ownership")
		}
		if p.stop != (h.UnitExists || h.InterfaceExists) {
			return errors.New("MASQUE stop plan stale")
		}
		if h.UnitExists {
			return b.host.Preflight(ctx, req.Link, true)
		}
		return nil
	default:
		return errors.New("unsupported MASQUE operation")
	}
}

func (b *Backend) Apply(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) (core.Rollback, error) {
	o, ok := observed.(observation)
	p, pok := candidate.(*plan)
	if !ok || !pok || o.link != observedLink(req) || p.link != req.Link {
		return nil, errors.New("MASQUE stale Apply")
	}
	if p.Empty() {
		return nil, errors.New("MASQUE Apply invoked with empty plan")
	}
	if !p.before.SameRuntime(o.host) {
		return nil, errors.New("MASQUE stale Apply generation")
	}
	if p.stop && p.start && req.Operation == core.OperationEnsure && req.RestartLocal {
		restore, err := b.host.Stop(ctx, observedLink(req), o.host)
		if err != nil {
			return restore, err
		}
		if restore == nil {
			return nil, core.ErrIndeterminateHostEffect
		}
		absent, err := b.host.Inspect(ctx, req.Link)
		if err != nil || !absent.absent() {
			return nil, errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		started, stopNew, err := b.host.Start(ctx, req.Link, absent)
		p.after = started
		if errors.Is(err, core.ErrIndeterminateHostEffect) {
			return nil, err // Do not restore over an unknown new generation.
		}
		if err == nil && stopNew == nil {
			return nil, core.ErrIndeterminateHostEffect
		}
		return func(c context.Context) error {
			if stopNew != nil {
				if e := stopNew(c); e != nil {
					return e
				}
			}
			return restore(c)
		}, err
	}
	if req.Operation == core.OperationEnsure && p.start {
		started, undo, err := b.host.Start(ctx, req.Link, o.host)
		p.after = started
		return undo, err
	}
	if (req.Operation == core.OperationRemove || req.Operation == core.OperationPause) && p.stop {
		undo, err := b.host.Stop(ctx, req.Link, o.host)
		p.after = HostObservation{}
		return undo, err
	}
	return nil, errors.New("invalid MASQUE lifecycle Apply")
}

// VerifyAppliedObservation binds the Engine's independent post-Apply
// observation to the actual owner definition returned by the host. A
// manager-driven invocation restart within that definition is legitimate;
// a matching-looking replacement definition is not the applied effect.
func (p *plan) VerifyAppliedObservation(verified core.Observation) error {
	o, ok := verified.(observation)
	if !ok || o.link != p.link {
		return errors.New("MASQUE effect observation identity differs")
	}
	if p.after.RuntimeReady {
		if !o.host.RuntimeReady || o.host.UnitGeneration != p.after.UnitGeneration ||
			(p.after.UnitGeneration == "" && !o.host.SameRuntime(p.after)) {
			return errors.Join(errors.New("MASQUE verified unit owner differs from applied generation"), core.ErrIndeterminateHostEffect)
		}
	} else if !o.host.absent() {
		return errors.Join(errors.New("MASQUE verified stop effect differs from applied vacancy"), core.ErrIndeterminateHostEffect)
	}
	return nil
}

func (b *Backend) Verify(ctx context.Context, req core.Request) (core.Observation, error) {
	o, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return nil, err
	}
	h := o.(observation).host
	switch req.Operation {
	case core.OperationEnsure:
		if !h.MatchesMTU(req.Link) {
			return nil, errors.New("MASQUE requested MTU not verified; inspect or explicitly restart the selected Link")
		}
		if !h.MatchesTXQueue(req.Link.TXQueue) {
			return nil, errors.New("MASQUE requested TX queue value not verified; inspect or explicitly restart the selected Link")
		}
		if !h.RuntimeReady || !h.UnitOwned || !h.UnitActive || !h.InterfaceOwned ||
			!h.InterfaceExists || !h.PeerRoute || h.LocalAddress != req.Link.Addresses.Local {
			return nil, errors.New("MASQUE owned service/TUN/route not fully ready")
		}
	case core.OperationRemove, core.OperationPause:
		if !h.absent() {
			return nil, errors.New("MASQUE stopped service/TUN still observed")
		}
	default:
		return nil, errors.New("invalid MASQUE verification operation")
	}
	return o, ctx.Err()
}

var _ core.Backend = (*Backend)(nil)
var _ core.LocalActivationObserver = (*Backend)(nil)

// MASQUEHostAbsent is a read-only proof for explicit owner-initiated crash
// recovery. A similarly named but foreign/ambiguous object is NOT absence.
// Never call Host.Stop here or change any systemd/network resource.
func (b *Backend) MASQUEHostAbsent(ctx context.Context, link domain.Link) (bool, error) {
	if b == nil || b.host == nil || validateLink(link) != nil {
		return false, errors.New("MASQUE recovery host identity invalid")
	}
	obs, err := b.host.Inspect(ctx, link)
	if err != nil {
		return false, err
	}
	return !obs.UnitExists && !obs.InterfaceExists && !obs.UnitActive, nil
}
