// Package spoof integrates the authenticated Direct TUN carrier with the
// canonical STL Engine. Runtime reachability is not an Ensure prerequisite.
package spoof

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

type HostObservation struct {
	HelperExecutableGeneration string // current, stale, or unknown; never peer connectivity
	HelperInvocationID         string // current systemd invocation, not durable ownership

	UnitExists, UnitOwned, UnitActive                        bool
	InterfaceExists, InterfaceOwned, AddressReady, PeerRoute bool
	RuntimeReady                                             bool // local managed helper + TUN only; never remote connectivity
	FirewallExists                                           bool // exact original Link-owned INPUT rule(s) are installed
	FirewallReady                                            bool // all requested Link-owned rules present and exact, not actual external reachability
	InterfaceIndex                                           int  // exact inspected local private TUN index
	HelperPID                                                int  // exact verified systemd MainPID
}
type Host interface {
	Inspect(context.Context, domain.Link) (HostObservation, error)
	Preflight(context.Context, domain.Link, bool) error
	StartObserved(context.Context, domain.Link, HostObservation) (HostObservation, core.Rollback, error)
	StopObserved(context.Context, domain.Link, HostObservation) (core.Rollback, error)
}
type Backend struct{ host Host }

func New(host Host) (*Backend, error) {
	if host == nil {
		return nil, errors.New("Spoof host required")
	}
	return &Backend{host: host}, nil
}
func (*Backend) Kind() domain.Backend { return domain.BackendSpoof }

type observation struct {
	link domain.Link
	host HostObservation
}

func (o observation) ObservedResources() []domain.ResourceClaim {
	var result []domain.ResourceClaim
	if o.host.UnitExists {
		result = append(result, domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "spoof/unit/" + string(o.link.ID)})
	}
	if o.link.Spoof.ManageIngress && o.host.FirewallExists {
		result = append(result, domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "spoof/ingress/" + string(o.link.ID)})
	}
	if o.host.InterfaceExists {
		name, _ := carrier.TunnelName(o.link.ID)
		result = append(result, domain.ResourceClaim{Kind: domain.ResourceInterface, Key: name})
		if o.host.AddressReady {
			result = append(result, domain.ResourceClaim{Kind: domain.ResourceLinkAddress, Key: o.link.Addresses.Local.Addr().String()})
		}
	}
	return result
}

type plan struct {
	link          domain.Link
	resources     []domain.ResourceClaim
	start, stop   bool
	before, after HostObservation
}

func (p *plan) Empty() bool                       { return !p.start && !p.stop }
func (p *plan) Resources() []domain.ResourceClaim { return slices.Clone(p.resources) }
func expectedClaims(link domain.Link) ([]domain.ResourceClaim, error) {
	name, err := carrier.TunnelName(link.ID)
	if err != nil {
		return nil, err
	}
	claims := []domain.ResourceClaim{
		{Kind: domain.ResourceInterface, Key: name},
		{Kind: domain.ResourceLinkAddress, Key: link.Addresses.Local.Addr().String()},
		{Kind: domain.ResourceLinkSubnet, Key: link.Addresses.Local.Masked().String()},
		{Kind: domain.ResourceRoute, Key: "spoof/peer/" + link.Addresses.Peer.String()},
		{Kind: domain.ResourceBackendID, Key: "spoof/unit/" + string(link.ID)},
		{Kind: domain.ResourceBackendID, Key: "spoof/material/" + string(link.ID) + "/" + link.Spoof.MaterialSHA256},
	}
	if link.Spoof.ManageIngress {
		claims = append(claims, domain.ResourceClaim{Kind: domain.ResourceBackendID,
			Key: "spoof/ingress/" + string(link.ID)})
	}
	// The Engine must reserve the actual host-local listen namespaces,
	// NOT the paired externally advertised NAT destination ports.
	// Otherwise two Links with different post-DNAT ports could falsely
	// collide or a real same-bind collision could be missed.
	profile := link.Spoof.OuterProtocol
	allEndpoints, err := link.SpoofReceiveBindings()
	if err != nil {
		return nil, err
	}
	for _, ep := range allEndpoints {
		port := strconv.Itoa(int(ep.Port()))
		if profile == "" || profile == "udp" || profile == "auto" {
			claims = append(claims, domain.ResourceClaim{Kind: domain.ResourceUDPListenPort, Key: port})
		}
		if profile == "icmp" || profile == "auto" {
			claims = append(claims, domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "spoof/icmp-receive-id/" + port})
		}
		if profile != "" && profile != "udp" && profile != "icmp" {
			claims = append(claims, domain.ResourceClaim{Kind: domain.ResourceBackendID, Key: "spoof/raw-receive-id/" + port})
		}
	}
	for _, claim := range claims {
		if err := claim.Validate(); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(claims, func(a, b domain.ResourceClaim) int {
		if a.Canonical() < b.Canonical() {
			return -1
		}
		if a.Canonical() > b.Canonical() {
			return 1
		}
		return 0
	})
	claims = slices.CompactFunc(claims, func(a, b domain.ResourceClaim) bool { return a.Canonical() == b.Canonical() })
	return claims, nil
}
func ValidateTopology(link domain.Link) error {
	if link.Backend != domain.BackendSpoof {
		return errors.New("not a Spoof Link")
	}
	return link.Validate()
}

// DiagnosticState is a read-only exact-owner observation. Peer liveness is
// separately attested by a PID-bound, fresh helper status report.
func (b *Backend) DiagnosticState(ctx context.Context, link domain.Link) (HostObservation, error) {
	if err := ValidateTopology(link); err != nil {
		return HostObservation{}, err
	}
	return b.host.Inspect(ctx, link)
}

// ObserveLocalActivation supplies the exact helper/TUN witness for read-only
// attribution. Observational support is independent of lifecycle mutation.
func (b *Backend) ObserveLocalActivation(ctx context.Context, link domain.Link, claims []domain.ResourceClaim) (core.LocalActivation, error) {
	h, err := b.DiagnosticState(ctx, link)
	if err != nil {
		return core.LocalActivation{State: "unknown"}, err
	}
	return b.ObserveLocalActivationFrom(ctx, link, claims, h)
}

// ObserveLocalActivationFrom uses the diagnostic observation already acquired
// by Status. The host independently proves that exact generation or vacancy.
func (b *Backend) ObserveLocalActivationFrom(ctx context.Context, link domain.Link, claims []domain.ResourceClaim, h HostObservation) (core.LocalActivation, error) {
	unknown := core.LocalActivation{State: "unknown"}
	expected, err := expectedClaims(link)
	if err != nil || !exactOwned(core.Request{Link: link, Prior: &link, OwnedResources: claims}, expected) {
		return unknown, errors.New("Spoof committed identity unverified")
	}
	host, ok := b.host.(interface {
		VerifyLocalAttachment(context.Context, domain.Link, HostObservation) (core.LocalActivation, error)
	})
	if !ok {
		return unknown, errors.New("Spoof exact attachment observer unavailable")
	}
	seen, err := host.VerifyLocalAttachment(ctx, link, h)
	if err != nil || ctx.Err() != nil {
		return unknown, errors.Join(err, ctx.Err())
	}
	// Never correlate the initial diagnostic with a replacement runtime.
	if seen.State == "up" && h.RuntimeReady && h.UnitExists && h.UnitOwned && h.UnitActive &&
		h.InterfaceExists && h.InterfaceOwned && h.AddressReady && h.PeerRoute &&
		seen.IfIndex > 0 && seen.IfIndex == h.InterfaceIndex ||
		seen.State == "absent" && seen.IfIndex == 0 && !h.UnitExists && !h.UnitActive && !h.InterfaceExists {
		return seen, nil
	}
	return unknown, nil
}
func (o observation) LocalActivation() core.LocalActivation {
	if o.host.RuntimeReady && o.host.UnitOwned && o.host.UnitActive && o.host.InterfaceOwned && o.host.PeerRoute && o.host.InterfaceIndex > 0 {
		return core.LocalActivation{State: "up", IfIndex: o.host.InterfaceIndex}
	}
	if !o.host.UnitExists && !o.host.InterfaceExists {
		return core.LocalActivation{State: "absent"}
	}
	return core.LocalActivation{State: "unknown"}
}

// ObserveLocalQueue is scoped to the committed exact claims and the live
// helper holding the original exclusive descriptor, not just its name/alias.
func (b *Backend) ObserveLocalQueue(ctx context.Context, link domain.Link, claims []domain.ResourceClaim) (core.LocalActivation, error) {
	expected, err := expectedClaims(link)
	if err != nil || !exactOwned(core.Request{Link: link, Prior: &link, OwnedResources: claims}, expected) {
		return core.LocalActivation{}, errors.New("Spoof queue ownership claims unverified")
	}
	host, ok := b.host.(interface {
		ObserveQueueTarget(context.Context, domain.Link) (core.LocalActivation, error)
	})
	if !ok {
		return core.LocalActivation{}, errors.New("Spoof exact queue observer unavailable")
	}
	return host.ObserveQueueTarget(ctx, link)
}

func (b *Backend) Inspect(ctx context.Context, link domain.Link) (core.Observation, error) {
	if err := ValidateTopology(link); err != nil {
		return nil, err
	}
	h, err := b.host.Inspect(ctx, link)
	if err != nil {
		return nil, err
	}
	return observation{link: link, host: h}, nil
}
func (b *Backend) Plan(_ context.Context, req core.Request, observed core.Observation) (core.Plan, error) {
	o, ok := observed.(observation)
	if !ok || o.link != req.Link {
		return nil, errors.New("Spoof observed Link changed")
	}
	claims, err := expectedClaims(req.Link)
	if err != nil {
		return nil, err
	}
	p := &plan{link: req.Link, resources: claims, before: o.host, after: o.host}
	switch req.Operation {
	case core.OperationEnsure:
		p.start = req.RestartLocal || !o.host.RuntimeReady || req.Link.Spoof.ManageIngress && !o.host.FirewallReady
		p.stop = req.RestartLocal && o.host.UnitActive
	case core.OperationRemove, core.OperationPause:
		p.stop = o.host.UnitExists || o.host.InterfaceExists || req.Link.Spoof.ManageIngress && o.host.FirewallExists
	default:
		return nil, errors.New("unsupported Spoof operation")
	}
	return p, nil
}
func sameTopologyExceptBinding(a, b domain.Link) bool {
	if a.Backend != domain.BackendSpoof || b.Backend != domain.BackendSpoof {
		return false
	}
	// The Engine's authenticated enrollment may update ONLY peer public key.
	a.Spoof.PeerPublicKey = ""
	b.Spoof.PeerPublicKey = ""
	return a == b
}
func exactOwned(req core.Request, expected []domain.ResourceClaim) bool {
	return req.Prior != nil && sameTopologyExceptBinding(*req.Prior, req.Link) && slices.Equal(req.OwnedResources, expected)
}
func (b *Backend) Validate(ctx context.Context, req core.Request, observed core.Observation, proposed core.Plan) error {
	o, ok := observed.(observation)
	p, pok := proposed.(*plan)
	if !ok || !pok || o.link != req.Link || p.link != req.Link {
		return errors.New("Spoof stale plan")
	}
	expected, err := expectedClaims(req.Link)
	if err != nil || !slices.Equal(expected, p.resources) {
		return errors.New("Spoof resource claims differ")
	}
	h := o.host
	if (req.RestartLocal || req.Operation == core.OperationPause || req.Operation == core.OperationRemove || !p.Empty()) && p.before != h {
		return errors.New("Spoof runtime generation changed since planning")
	}
	if (req.RestartLocal || req.ResumePaused || req.Operation == core.OperationPause) && !exactOwned(req, expected) {
		return errors.New("Spoof local activation requires exact committed owner claims")
	}
	if h.UnitExists && !h.UnitOwned || h.InterfaceExists && !h.InterfaceOwned {
		return errors.New("Spoof original unit/TUN ownership unverified")
	}
	if h.InterfaceExists && !h.UnitActive {
		return errors.New("Spoof orphan interface needs owner-scoped recovery")
	}
	if h.RuntimeReady && (!h.UnitActive || !h.InterfaceExists || !h.AddressReady || !h.PeerRoute) {
		return errors.New("Spoof local runtime readiness inconsistent")
	}
	switch req.Operation {
	case core.OperationEnsure:
		if req.Prior != nil && !exactOwned(req, expected) {
			return errors.New("Spoof previous committed topology/claims changed")
		}
		if req.Prior == nil && (h.UnitExists || h.InterfaceExists || req.Link.Spoof.ManageIngress && h.FirewallExists) {
			return errors.New("Spoof cannot adopt pre-existing service/TUN as new Link")
		}
		if h.UnitActive && !h.RuntimeReady && !req.RestartLocal {
			return errors.New("Spoof active helper is not locally ready; investigate before repair")
		}
		if p.start != (req.RestartLocal || !h.RuntimeReady || req.Link.Spoof.ManageIngress && !h.FirewallReady) ||
			p.stop != (req.RestartLocal && h.UnitActive) {
			return errors.New("Spoof Ensure plan stale")
		}
		return b.host.Preflight(ctx, req.Link, false)
	case core.OperationRemove, core.OperationPause:
		if !exactOwned(req, expected) {
			return errors.New("Spoof Remove requires exact committed ownership")
		}
		if p.stop != (h.UnitExists || h.InterfaceExists || req.Link.Spoof.ManageIngress && h.FirewallExists) {
			return errors.New("Spoof Remove plan stale")
		}
		// A firewall-only cleanup needs no helper material or executable.
		if !h.UnitExists {
			return nil
		}
		return b.host.Preflight(ctx, req.Link, true)
	default:
		return errors.New("Spoof operation invalid")
	}
}
func (b *Backend) Apply(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) (core.Rollback, error) {
	p, ok := candidate.(*plan)
	o, ook := observed.(observation)
	if !ok || !ook || p.link != req.Link || o.link != req.Link || p.before != o.host || p.Empty() {
		return nil, errors.New("Spoof invalid apply")
	}
	if req.Operation == core.OperationEnsure && req.RestartLocal && p.stop && p.start {
		restore, err := b.host.StopObserved(ctx, req.Link, o.host)
		if err != nil {
			return restore, err
		}
		if restore == nil {
			return nil, core.ErrIndeterminateHostEffect
		}
		absent, err := b.host.Inspect(ctx, req.Link)
		if err != nil || !absent.stopped() {
			return nil, errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		vacancy, err := b.ObserveLocalActivationFrom(ctx, req.Link, req.OwnedResources, absent)
		if err != nil || vacancy.State != "absent" {
			return nil, errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		started, stopNew, err := b.host.StartObserved(ctx, req.Link, absent)
		p.after = started
		if errors.Is(err, core.ErrIndeterminateHostEffect) || err == nil && stopNew == nil {
			return nil, errors.Join(core.ErrIndeterminateHostEffect, err)
		}
		return func(c context.Context) error {
			if stopNew != nil {
				if err := stopNew(c); err != nil {
					return err
				}
			}
			return restore(c)
		}, err
	}
	switch req.Operation {
	case core.OperationEnsure:
		if p.start {
			started, undo, err := b.host.StartObserved(ctx, req.Link, o.host)
			p.after = started
			return undo, err
		}
	case core.OperationRemove, core.OperationPause:
		if p.stop {
			undo, err := b.host.StopObserved(ctx, req.Link, o.host)
			p.after = HostObservation{}
			return undo, err
		}
	}
	return nil, fmt.Errorf("Spoof unexpected apply %s", req.Operation)
}

func (h HostObservation) stopped() bool {
	return !h.UnitExists && !h.UnitActive && !h.InterfaceExists && !h.FirewallExists
}

// A replacement cannot be attributed to an already applied lifecycle
// operation, even if the deterministic unit/interface name matches.
func (p *plan) VerifyAppliedObservation(verified core.Observation) error {
	o, ok := verified.(observation)
	if !ok || o.link != p.link {
		return errors.Join(errors.New("Spoof applied observation identity changed"), core.ErrIndeterminateHostEffect)
	}
	if p.Empty() {
		return nil
	}
	if p.start {
		if !o.host.RuntimeReady || p.after.HelperPID != o.host.HelperPID ||
			p.after.HelperInvocationID != o.host.HelperInvocationID || p.after.InterfaceIndex != o.host.InterfaceIndex {
			return errors.Join(errors.New("Spoof applied helper/TUN generation changed"), core.ErrIndeterminateHostEffect)
		}
	} else if !o.host.stopped() {
		return errors.Join(errors.New("Spoof stop vacancy changed"), core.ErrIndeterminateHostEffect)
	}
	return nil
}

func (b *Backend) Verify(ctx context.Context, req core.Request) (core.Observation, error) {
	current, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return nil, err
	}
	h := current.(observation).host
	switch req.Operation {
	case core.OperationEnsure:
		if !h.RuntimeReady || !h.UnitOwned || !h.UnitActive || !h.InterfaceOwned || !h.AddressReady || !h.PeerRoute ||
			req.Link.Spoof.ManageIngress && !h.FirewallReady {
			return nil, errors.New("Spoof managed helper/TUN/route not locally ready (no remote path required)")
		}
	case core.OperationRemove, core.OperationPause:
		if !h.stopped() {
			return nil, errors.New("Spoof host resources still present")
		}
	default:
		return nil, errors.New("Spoof Verify invalid operation")
	}
	if req.Operation == core.OperationPause || req.ResumePaused || req.RestartLocal {
		seen, err := b.ObserveLocalActivationFrom(ctx, req.Link, req.OwnedResources, h)
		want := "up"
		if req.Operation == core.OperationPause {
			want = "absent"
		}
		if err != nil || seen.State != want {
			return nil, errors.Join(errors.New("Spoof selected local activation unverified"), err)
		}
	}
	return current, ctx.Err()
}

var _ core.Backend = (*Backend)(nil)
