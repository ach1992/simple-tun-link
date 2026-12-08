package l2tpv3

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func (b *Backend) command(ctx context.Context, args ...string) error {
	_, err := linux.RunLocalEffect(ctx, b.runner, "l2tp_kernel", b.ip, args...)
	if err != nil {
		return fmt.Errorf("L2TPv3 kernel operation %q failed: %w", args[1:], err)
	}
	return nil
}

type progress struct {
	tunnelAttempted, tunnelCreated     bool
	sessionAttempted, sessionCreated   bool
	ifindex                            int
	initialMAC                         string
	macAttempted, macWritten           bool
	aliasAttempted, aliasWritten       bool
	addressAttempted, addressWritten   bool
	upAttempted, upWritten             bool
	neighborAttempted, neighborWritten bool
}

func (b *Backend) addTunnel(ctx context.Context, l domain.Link, id identity) error {
	return b.command(ctx, "l2tp", "add", "tunnel",
		"tunnel_id", strconv.FormatUint(uint64(id.tunnel), 10),
		"peer_tunnel_id", strconv.FormatUint(uint64(id.peerTunnel), 10),
		"encap", "ip", "local", l.Underlay.Local.String(), "remote", l.Underlay.Peer.String())
}
func (b *Backend) addSession(ctx context.Context, id identity) error {
	return b.command(ctx, "l2tp", "add", "session",
		"name", id.name, "tunnel_id", strconv.FormatUint(uint64(id.tunnel), 10),
		"session_id", strconv.FormatUint(uint64(id.session), 10),
		"peer_session_id", strconv.FormatUint(uint64(id.peerSession), 10))
}
func (b *Backend) deleteSession(ctx context.Context, id identity) error {
	return b.command(ctx, "l2tp", "del", "session",
		"tunnel_id", strconv.FormatUint(uint64(id.tunnel), 10),
		"session_id", strconv.FormatUint(uint64(id.session), 10))
}
func (b *Backend) deleteTunnel(ctx context.Context, id identity) error {
	return b.command(ctx, "l2tp", "del", "tunnel", "tunnel_id", strconv.FormatUint(uint64(id.tunnel), 10))
}
func (b *Backend) setPermanentNeighbor(ctx context.Context, l domain.Link, id identity, index int) error {
	if err := b.addNeighbor(ctx, index, l.Addresses.Peer.Addr(), id.peerMAC); err != nil {
		return fmt.Errorf("exclusive ifindex-bound L2TPv3 peer neighbor create: %w", err)
	}
	return nil
}

// Re-read both the L2TP generic-netlink objects AND the Ethernet device after
// creation. An untrusted interface name or a matching tunnel ID alone cannot
// authorize any subsequent mutation of a replaced device.
func (b *Backend) createdState(ctx context.Context, l domain.Link, p progress) (observation, error) {
	raw, err := b.Inspect(ctx, l)
	if err != nil {
		return observation{}, err
	}
	return validateCreatedState(l, p, raw.(observation))
}

var errUnexpectedCreatedAddress = errors.New("unexpected address during L2TPv3 creation")

func validateCreatedState(l domain.Link, p progress, o observation) (observation, error) {
	if !o.tunnelMatches(l) || !noForeignL2TPSessions(o) || !o.uniqueOwner() ||
		p.sessionCreated && !o.sessionMatches() || !p.sessionCreated && (o.session != nil || o.iface != nil) {
		return observation{}, fmt.Errorf("created L2TPv3 tunnel/session identity changed; preserving host state")
	}
	if p.sessionCreated {
		if o.foreignAddress {
			return observation{}, fmt.Errorf("created L2TPv3 interface contains a foreign IPv6/unknown address: %w", errUnexpectedCreatedAddress)
		}
		if o.iface == nil || o.iface.IfIndex <= 0 || p.ifindex != 0 && o.iface.IfIndex != p.ifindex {
			return observation{}, fmt.Errorf("created L2TPv3 Ethernet interface identity changed")
		}
		wantMAC := p.initialMAC
		if p.macWritten {
			wantMAC = o.id.mac
		}
		if wantMAC != "" && !strings.EqualFold(o.iface.Address, wantMAC) {
			return observation{}, fmt.Errorf("created L2TPv3 MAC changed unexpectedly")
		}
		if p.aliasWritten {
			tag, err := linux.OwnerTag(l.ID)
			if err != nil || o.iface.IfAlias != tag {
				return observation{}, fmt.Errorf("created L2TPv3 interface owner tag changed")
			}
		} else if o.iface.IfAlias != "" {
			return observation{}, fmt.Errorf("created L2TPv3 interface unexpectedly gained an owner tag")
		}
		if p.addressWritten && (len(o.addresses) != 1 || o.addresses[0] != l.Addresses.Local) {
			return observation{}, fmt.Errorf("created L2TPv3 Link Address changed: %w", errUnexpectedCreatedAddress)
		}
		if !p.addressWritten && len(o.addresses) != 0 {
			return observation{}, errUnexpectedCreatedAddress
		}
		if p.upWritten != slicesUp(o.iface.Flags) {
			return observation{}, fmt.Errorf("created L2TPv3 administrative state changed")
		}
		if p.neighborWritten && !onlyManagedNeighbor(o, l) || !p.neighborAttempted && len(o.neighbors) != 0 {
			return observation{}, fmt.Errorf("L2TPv3 permanent neighbor changed during creation")
		}
	}
	return o, nil
}
func slicesUp(flags []string) bool {
	for _, f := range flags {
		if f == "UP" {
			return true
		}
	}
	return false
}
func correctNeighbor(o observation, l domain.Link) bool {
	for _, n := range o.neighbors {
		if n.Dst == l.Addresses.Peer.Addr().String() {
			return strings.EqualFold(n.LLAddr, o.id.peerMAC) && neighborPermanent(n)
		}
	}
	return false
}

// A session deletion destroys every neighbor attached to its Ethernet
// interface. A second neighbor could belong to another program or operator:
// refuse destructive Remove/rollback instead of silently deleting it.
func onlyManagedNeighbor(o observation, l domain.Link) bool {
	return len(o.neighbors) == 1 && correctNeighbor(o, l)
}

// Preserve the initiating failure separately from any later rollback failure.
// Classify typed errors without projecting arbitrary kernel or command text.
func creationFailureReason(err error) string {
	var errno syscall.Errno
	var command *linux.CommandError
	switch {
	case errors.Is(err, errUnexpectedCreatedAddress):
		return "unexpected_local_address"
	case state.LocalEffectAcknowledged(err):
		return "durable_completion_unverified"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &errno):
		return "errno_" + strconv.FormatUint(uint64(errno), 10)
	case errors.As(err, &command):
		if command.TimedOut {
			return "command_timeout"
		}
		if command.Canceled {
			return "command_canceled"
		}
		if command.ExitCode >= 0 {
			return "command_exit_" + strconv.Itoa(command.ExitCode)
		}
		return "command_failed"
	default:
		return "effect_or_observation_unverified"
	}
}

func (b *Backend) createKernel(ctx context.Context, l domain.Link, id identity, existingTunnel, up, neighborWanted bool) (p progress, err error) {
	stage := "l2tp_tunnel_create"
	defer func() {
		if err != nil {
			err = stlerr.WithInitiatingFailure(err, stage, creationFailureReason(err))
		}
	}()
	if !existingTunnel {
		p.tunnelAttempted = true
		if err = b.addTunnel(ctx, l, id); err != nil {
			p.tunnelCreated = state.LocalEffectAcknowledged(err)
			return p, err
		}
		p.tunnelCreated = true
	}
	stage = "l2tp_tunnel_verify"
	if _, err = b.createdState(ctx, l, p); err != nil {
		return p, err
	}
	stage = "l2tp_session_create"
	p.sessionAttempted = true
	sessionErr := b.addSession(ctx, id)
	if sessionErr != nil && !state.LocalEffectAcknowledged(sessionErr) {
		return p, sessionErr
	}
	p.sessionCreated = true
	captureCtx := ctx
	if sessionErr != nil {
		var cancel context.CancelFunc
		captureCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
	}
	stage = "l2tp_session_identity"
	raw, e := b.inspectKernelIdentity(captureCtx, l)
	if e != nil {
		return p, errors.Join(sessionErr, e)
	}
	o := raw.(observation)
	if !o.tunnelMatches(l) || !o.sessionMatches() || !o.uniqueOwner() ||
		!noForeignL2TPSessions(o) || o.iface == nil || o.iface.IfIndex <= 0 ||
		o.iface.IfAlias != "" || slicesUp(o.iface.Flags) || o.iface.Address == "" {
		return p, errors.Join(sessionErr, fmt.Errorf("acknowledged L2TPv3 session generation not verified"))
	}
	p.ifindex, p.initialMAC = o.iface.IfIndex, o.iface.Address
	if sessionErr != nil {
		stage = "l2tp_session_create"
		return p, sessionErr
	}
	// Read addresses/neighbors only after capturing the exact acknowledged
	// tunnel/session/device generation. Failures here remain compensable.
	stage = "l2tp_session_verify"
	raw, e = b.inspectKernelDetails(ctx, o)
	if e != nil {
		return p, e
	}
	if _, e = validateCreatedState(l, p, raw.(observation)); e != nil {
		return p, e
	}
	stage = "l2tp_mac_write"
	p.macAttempted = true
	if err = b.setMAC(ctx, p.ifindex, id.mac); err != nil {
		if state.LocalEffectAcknowledged(err) {
			p.macWritten = true
		}
		return p, fmt.Errorf("L2TPv3 MAC set not verified: %w", err)
	}
	p.macWritten = true
	stage = "l2tp_mac_verify"
	if _, err = b.createdState(ctx, l, p); err != nil {
		return p, err
	}
	stage = "l2tp_owner_tag_write"
	tag, err := linux.OwnerTag(l.ID)
	if err != nil {
		return p, err
	}
	p.aliasAttempted = true
	if err = b.setAlias(ctx, p.ifindex, tag); err != nil {
		if state.LocalEffectAcknowledged(err) {
			p.aliasWritten = true
		}
		return p, err
	}
	p.aliasWritten = true
	stage = "l2tp_owner_tag_verify"
	if _, err = b.createdState(ctx, l, p); err != nil {
		return p, err
	}
	stage = "l2tp_address_write"
	p.addressAttempted = true
	if err = b.addAddress(ctx, p.ifindex, l.Addresses.Local); err != nil {
		if state.LocalEffectAcknowledged(err) {
			p.addressWritten = true
		}
		return p, err
	}
	p.addressWritten = true
	stage = "l2tp_address_verify"
	if _, err = b.createdState(ctx, l, p); err != nil {
		return p, err
	}
	// Linux permits an exclusive permanent peer neighbor on an
	// administratively down interface. Install it before any activation.
	// Reconstruction of an originally down Link never writes IFF_UP.
	if up || neighborWanted {
		stage = "l2tp_neighbor_write"
		p.neighborAttempted = true
		if err = b.setPermanentNeighbor(ctx, l, id, p.ifindex); err != nil {
			if state.LocalEffectAcknowledged(err) {
				p.neighborWritten = true
			}
			return p, err
		}
		p.neighborWritten = true
		stage = "l2tp_neighbor_verify"
		if _, err = b.createdState(ctx, l, p); err != nil {
			return p, err
		}
	}
	if up {
		stage = "l2tp_activate"
		p.upAttempted = true
		if err = b.setUp(ctx, p.ifindex); err != nil {
			if state.LocalEffectAcknowledged(err) {
				p.upWritten = true
			}
			return p, err
		}
		p.upWritten = true
	}
	stage = "l2tp_final_verify"
	o, err = b.createdState(ctx, l, p)
	if err != nil {
		return p, err
	}
	if !o.exactRuntime(l) || slicesUp(o.iface.Flags) != up ||
		onlyManagedNeighbor(o, l) != (up || neighborWanted) {
		return p, fmt.Errorf("created L2TPv3 pseudowire is not in complete owned requested state")
	}
	return p, nil
}

// Indeterminate effects must never be reported as a completed rollback.
// In particular, an iproute2 process can apply its netlink mutation before
// an error or timeout reaches Go.
func uncertainKernelEffect(reason string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%s: %w", reason, errors.Join(cause, core.ErrIndeterminateHostEffect))
	}
	return fmt.Errorf("%s: %w", reason, core.ErrIndeterminateHostEffect)
}

// An unrelated tunnel may own the same globally indexed session identity.
// Exact vacancy cannot be asserted from the absence of only OUR interface.
func kernelIdentityVacant(o observation) bool {
	if o.present() || !o.uniqueOwner() {
		return false
	}
	for _, s := range o.sessions {
		if s.SessionID == o.id.session || s.TunnelID == o.id.tunnel {
			return false
		}
	}
	return true
}

func (b *Backend) undoCreated(ctx context.Context, l domain.Link, p progress) error {
	if !p.tunnelAttempted && !p.sessionAttempted {
		return nil
	}
	raw, err := b.Inspect(ctx, l)
	if err != nil {
		return uncertainKernelEffect("cannot re-observe L2TPv3 creation result", err)
	}
	o := raw.(observation)
	if !o.uniqueOwner() || !noForeignL2TPSessions(o) ||
		p.ifindex > 0 && o.iface == nil && o.indexOccupied(p.ifindex) {
		return uncertainKernelEffect("L2TPv3 creation generation or sibling ownership changed", nil)
	}

	// The add-tunnel command may have created a kernel tunnel and then
	// returned an error. There is NO owner alias before add-session:
	// preserve any observed object, even if its numeric ID is familiar.
	if p.tunnelAttempted && !p.tunnelCreated {
		if !kernelIdentityVacant(o) {
			return uncertainKernelEffect("uncommitted L2TPv3 tunnel may exist after failed add; inspect ip l2tp before manual reconciliation", nil)
		}
		return nil // Bounded fresh observation proves the attempted effect absent.
	}
	if !o.tunnelMatches(l) {
		if p.tunnelCreated && kernelIdentityVacant(o) {
			return nil
		}
		return uncertainKernelEffect("L2TPv3 tunnel identity changed during rollback; preserving kernel state", nil)
	}
	if p.sessionAttempted && !p.sessionCreated && (o.session != nil || o.iface != nil) {
		// If add-session errored AFTER the kernel created it, no successful
		// ifindex/owner-tag receipt exists. Never delete/adopt this object.
		return uncertainKernelEffect("L2TPv3 session may exist after failed add without a confirmed owner tag", nil)
	}
	if p.sessionCreated && (o.session != nil || o.iface != nil) {
		if p.ifindex == 0 || !o.sessionMatches() || o.iface == nil ||
			o.iface.IfIndex != p.ifindex || o.foreignAddress {
			return uncertainKernelEffect("cannot undo L2TPv3 session: interface/index or address ownership changed", nil)
		}
		if p.addressAttempted && !p.addressWritten && len(o.addresses) != 0 ||
			p.addressWritten && (len(o.addresses) != 1 || o.addresses[0] != l.Addresses.Local) ||
			!p.addressAttempted && len(o.addresses) != 0 {
			return uncertainKernelEffect("L2TPv3 address effect or foreign address cannot be safely attributed", nil)
		}
		// An ambiguous final neighbor ACK on an already marked, fully
		// configured NEW session can leave only its exact derived peer.
		// Do not delete a foreign entry, and do not extend this reasoning
		// to unmarked tunnel/session/address effects.
		if p.neighborAttempted && !p.neighborWritten && len(o.neighbors) != 0 &&
			(!p.aliasWritten || !p.macWritten || !p.addressWritten || !onlyManagedNeighbor(o, l)) ||
			p.neighborWritten && !onlyManagedNeighbor(o, l) ||
			!p.neighborAttempted && len(o.neighbors) != 0 {
			return uncertainKernelEffect("L2TPv3 neighbor effect or foreign neighbor cannot be safely attributed", nil)
		}
		wantAlias := ""
		if p.aliasWritten {
			wantAlias, err = linux.OwnerTag(l.ID)
			if err != nil {
				return err
			}
		}
		if o.iface.IfAlias != wantAlias {
			return uncertainKernelEffect("L2TPv3 alias/owner changed during rollback", nil)
		}
		wantMAC := p.initialMAC
		if p.macWritten {
			wantMAC = o.id.mac
		}
		if wantMAC == "" || !strings.EqualFold(o.iface.Address, wantMAC) {
			return uncertainKernelEffect("L2TPv3 device MAC changed or is unverified during rollback", nil)
		}

		up := slicesUp(o.iface.Flags)
		if !p.upAttempted && up || p.upWritten && !up ||
			p.upAttempted && !p.upWritten && up && (!p.aliasWritten || !p.macWritten ||
				!p.addressWritten || !p.neighborWritten || !o.exactRuntime(l)) {
			return uncertainKernelEffect("L2TPv3 partially applied activation or unexpected state is unverified", nil)
		}
		// ACK alone is not deletion evidence. Re-read the exact session,
		// interface, tunnel and original index on either outcome.
		deleteErr := b.deleteSession(ctx, o.id)
		fresh, observeErr := b.Inspect(ctx, l)
		if observeErr != nil {
			return uncertainKernelEffect("cannot verify delete-session outcome", errors.Join(deleteErr, observeErr))
		}
		now := fresh.(observation)
		if p.tunnelCreated && kernelIdentityVacant(now) && !now.indexOccupied(p.ifindex) {
			return nil
		}
		if !now.tunnelMatches(l) || now.session != nil || now.iface != nil ||
			!now.uniqueOwner() || now.indexOccupied(p.ifindex) || !noForeignL2TPSessions(now) {
			return uncertainKernelEffect("delete-session outcome was not confirmed absent", deleteErr)
		}
	}

	if p.tunnelCreated {
		fresh, err := b.Inspect(ctx, l)
		if err != nil {
			return uncertainKernelEffect("cannot inspect L2TPv3 tunnel before deletion", err)
		}
		now := fresh.(observation)
		if kernelIdentityVacant(now) && (p.ifindex == 0 || !now.indexOccupied(p.ifindex)) {
			return nil
		}
		if !now.tunnelMatches(l) || now.session != nil || now.iface != nil ||
			!now.uniqueOwner() || p.ifindex > 0 && now.indexOccupied(p.ifindex) {
			return uncertainKernelEffect("cannot undo L2TPv3 tunnel: unexpected kernel resource", nil)
		}
		for _, other := range now.sessions {
			if other.TunnelID == now.id.tunnel || other.SessionID == now.id.session {
				return uncertainKernelEffect("L2TPv3 tunnel/session ID has a foreign occupant; preserve", nil)
			}
		}
		deleteErr := b.deleteTunnel(ctx, now.id)
		check, inspectErr := b.Inspect(ctx, l)
		if inspectErr != nil {
			return uncertainKernelEffect("cannot establish vacancy after delete-tunnel", errors.Join(deleteErr, inspectErr))
		}
		verified := check.(observation)
		if !kernelIdentityVacant(verified) || p.ifindex > 0 && verified.indexOccupied(p.ifindex) {
			return uncertainKernelEffect("delete-tunnel outcome was not confirmed absent", deleteErr)
		}
	}
	return nil
}

func (b *Backend) Apply(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) (core.Rollback, error) {
	o, ok := observed.(observation)
	if !ok {
		return nil, fmt.Errorf("unexpected L2TPv3 observation")
	}
	p, ok := candidate.(plan)
	if !ok {
		return nil, fmt.Errorf("unexpected L2TPv3 plan")
	}
	switch req.Operation {
	case core.OperationEnsure:
		return b.applyEnsure(ctx, req, o, p)
	case core.OperationPause:
		return b.changeLocalActivation(ctx, req, p.activationBefore, false, false)
	case core.OperationRemove:
		return b.applyRemove(ctx, req, o, p)
	default:
		return nil, fmt.Errorf("unsupported L2TPv3 operation")
	}
}
func (b *Backend) applyEnsure(ctx context.Context, req core.Request, o observation, p plan) (core.Rollback, error) {
	var progress progress
	var fwUndo func(context.Context) error
	var activationUndo core.Rollback
	undo := func(undoCtx context.Context) error {
		var errs []error
		if activationUndo != nil {
			errs = append(errs, activationUndo(undoCtx))
		}
		if fwUndo != nil {
			errs = append(errs, fwUndo(undoCtx))
		}
		if progress.tunnelAttempted || progress.sessionAttempted {
			errs = append(errs, b.undoCreated(undoCtx, req.Link, progress))
		}
		return errors.Join(errs...)
	}
	if p.create {
		if o.present() {
			return undo, fmt.Errorf("L2TPv3 cannot recreate occupied or altered state")
		}
		fresh, err := b.Inspect(ctx, req.Link)
		if err != nil {
			return undo, err
		}
		if !kernelIdentityVacant(fresh.(observation)) {
			return undo, fmt.Errorf("L2TPv3 kernel resource vacancy changed before create")
		}
		if err := b.requireVacantPrivateResources(ctx, req.Link, p.id); err != nil {
			return undo, err
		}
		progress, err = b.createKernel(ctx, req.Link, p.id, false, true, true)
		if err != nil {
			return undo, err
		}
	}
	if p.firewallChange {
		cb, _, err := b.firewall.EnsureInboundLocked(ctx, req.Link.ID, p.firewallRule)
		fwUndo = cb
		if err != nil {
			return undo, err
		}
	}
	if p.activationChange {
		var err error
		activationUndo, err = b.changeLocalActivation(ctx, req, p.activationBefore, true, req.RestartLocal)
		if err != nil {
			return undo, err
		}
	}
	return undo, nil
}

// A fresh session ID ownership check is essential because a foreign session
// may be inserted into a tunnel after Engine's earlier Validate/Plan snapshot.
func noForeignL2TPSessions(o observation) bool {
	for _, candidate := range o.sessions {
		if candidate.TunnelID == o.id.tunnel {
			if !o.sessionMatches() || candidate.SessionID != o.id.session {
				return false
			}
		} else if candidate.SessionID == o.id.session {
			return false
		}
	}
	return true
}

// A committed Remove can fail after either iproute2 delete has already
// effected the kernel. Restore only a positively identified prior Link or
// an independently verified empty slot; do not adopt someone else's object.
func (b *Backend) restoreAfterRemove(ctx context.Context, link domain.Link, original observation) error {
	raw, err := b.Inspect(ctx, link)
	if err != nil {
		return uncertainKernelEffect("cannot inspect L2TPv3 after attempted Remove", err)
	}
	o := raw.(observation)
	if !original.exactRuntime(link) || !o.uniqueOwner() || !noForeignL2TPSessions(o) {
		return uncertainKernelEffect("foreign or unverified session appeared while reconciling failed L2TPv3 Remove", nil)
	}
	want := original.LocalActivation()
	wantNeighbor := onlyManagedNeighbor(original, link)
	if o.exactRuntime(link) {
		// A failed deletion ACK may have left the original untouched.
		// Never adopt a different ifindex as the original surviving object.
		if o.LocalActivation() == want && onlyManagedNeighbor(o, link) == wantNeighbor {
			return nil
		}
		return uncertainKernelEffect("L2TPv3 original generation or state changed during Remove", nil)
	}
	if o.indexOccupied(want.IfIndex) {
		return uncertainKernelEffect("original L2TPv3 interface index is occupied", nil)
	}
	retainedTunnel := o.tunnelMatches(link) && o.session == nil && o.iface == nil
	if !retainedTunnel && !kernelIdentityVacant(o) {
		return uncertainKernelEffect("L2TPv3 Remove left ambiguous or foreign kernel state; preserve", nil)
	}
	if err := b.requireVacantPrivateResources(ctx, link, original.id); err != nil {
		return uncertainKernelEffect("L2TPv3 Remove reconstruction vacancy unverified", err)
	}
	progress, err := b.createKernel(ctx, link, original.id, retainedTunnel, want.State == "up", wantNeighbor)
	if err != nil {
		cleanupErr := b.undoCreated(ctx, link, progress)
		return uncertainKernelEffect("L2TPv3 recreation after Remove was not verified", errors.Join(err, cleanupErr))
	}
	restored, err := b.Inspect(ctx, link)
	if err != nil {
		return uncertainKernelEffect("L2TPv3 Remove compensation has no exact owner verification", err)
	}
	after := restored.(observation)
	if !after.exactRuntime(link) || after.LocalActivation().State != want.State ||
		after.iface.IfIndex != progress.ifindex || onlyManagedNeighbor(after, link) != wantNeighbor {
		return uncertainKernelEffect("L2TPv3 Remove compensation has no exact owner verification", nil)
	}
	return nil
}

func (b *Backend) applyRemove(ctx context.Context, req core.Request, original observation, p plan) (core.Rollback, error) {
	var firewallUndo func(context.Context) error
	sessionDeleteAttempted := false
	tunnelDeleteAttempted := false
	undo := func(undoCtx context.Context) error {
		var errs []error
		if sessionDeleteAttempted || tunnelDeleteAttempted {
			errs = append(errs, b.restoreAfterRemove(undoCtx, req.Link, original))
		}
		if firewallUndo != nil {
			errs = append(errs, firewallUndo(undoCtx))
		}
		return errors.Join(errs...)
	}
	if p.firewallChange {
		cb, _, err := b.firewall.RemoveInboundLocked(ctx, req.Link.ID, p.firewallRule)
		firewallUndo = cb
		if err != nil {
			return undo, err
		}
	}
	if p.remove {
		raw, err := b.Inspect(ctx, req.Link)
		if err != nil {
			return undo, err
		}
		current := raw.(observation)
		// Validate ran earlier under the Engine lock; the kernel, unlike
		// STL's State, can also be changed by unrelated host actors.
		// Recheck complete address+neighbor and session ownership NOW.
		if !current.exactRuntime(req.Link) || !original.exactRuntime(req.Link) ||
			current.LocalActivation() != original.LocalActivation() ||
			onlyManagedNeighbor(current, req.Link) != onlyManagedNeighbor(original, req.Link) {
			return undo, fmt.Errorf("L2TPv3 delete requires exact current session, address, neighbor and interface ownership")
		}
		sessionDeleteAttempted = true
		if err = b.deleteSession(ctx, p.id); err != nil {
			// It may already be gone: rollback must inspect and restore.
			return undo, err
		}
		raw, err = b.Inspect(ctx, req.Link)
		if err != nil {
			return undo, err
		}
		current = raw.(observation)
		if !current.tunnelMatches(req.Link) || current.session != nil || current.iface != nil ||
			!current.uniqueOwner() || current.indexOccupied(original.iface.IfIndex) || !noForeignL2TPSessions(current) {
			return undo, uncertainKernelEffect("L2TPv3 session deletion did not release only the owned resources", nil)
		}
		tunnelDeleteAttempted = true
		if err = b.deleteTunnel(ctx, p.id); err != nil {
			return undo, err
		}
	}
	return undo, nil
}
