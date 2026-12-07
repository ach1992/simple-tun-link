package wireguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func (b *Backend) Apply(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) (core.Rollback, error) {
	obs, ok := observed.(observation)
	if !ok {
		return nil, fmt.Errorf("unexpected WireGuard observation")
	}
	p, ok := candidate.(plan)
	if !ok {
		return nil, fmt.Errorf("unexpected WireGuard plan")
	}
	if b.quicHost != nil && req.Operation == core.OperationRemove {
		return b.removeQUIC(ctx, req, obs, p)
	}
	if b.managedHost() != nil {
		return b.applyWSS(ctx, req, obs, p)
	}
	switch req.Operation {
	case core.OperationEnsure:
		return b.applyEnsure(ctx, req, obs, p)
	case core.OperationPause:
		return b.changeLocalActivation(ctx, req, p.activationBefore, false, false)
	case core.OperationRemove:
		return b.applyRemove(ctx, req, obs, p)
	default:
		return nil, fmt.Errorf("unsupported WireGuard operation")
	}
}

type creationProgress struct {
	OriginalAlias                     string
	IfIndex                           int
	Created, Marked                   bool
	CreateAttempted                   bool
	ConfigAttempted, ConfigConfirmed  bool
	AddressAttempted, AddressAssigned bool
	UpAttempted, UpConfirmed          bool
}

func (b *Backend) applyEnsure(ctx context.Context, req core.Request, obs observation, p plan) (core.Rollback, error) {
	progress := creationProgress{}
	var firewallUndo func(context.Context) error
	var activationUndo core.Rollback
	rollback := func(undoCtx context.Context) error {
		var errs []error
		if activationUndo != nil {
			errs = append(errs, activationUndo(undoCtx))
		}
		if firewallUndo != nil {
			errs = append(errs, firewallUndo(undoCtx))
		}
		if progress.CreateAttempted || progress.Created {
			errs = append(errs, b.rollbackCreatedInterface(undoCtx, req.Link, p.name, progress))
		}
		return errors.Join(errs...)
	}
	if p.interfaceChange {
		if obs.Target.Exists {
			return rollback, fmt.Errorf("WireGuard configuration drift requires manual reconciliation")
		}
		var err error
		progress, err = b.createOwnedInterface(ctx, req.Link, p.name, true)
		if err != nil {
			return rollback, err
		}
	}
	if p.firewallChange {
		undo, _, err := b.firewall.EnsureInboundLocked(ctx, req.Link.ID, p.firewallRule)
		firewallUndo = undo
		if err != nil {
			return rollback, err
		}
	}
	if p.activationChange {
		var err error
		activationUndo, err = b.changeLocalActivation(ctx, req, p.activationBefore, true, req.RestartLocal)
		if err != nil {
			return rollback, err
		}
	}
	return rollback, nil
}

func (b *Backend) applyRemove(ctx context.Context, req core.Request, original observation, p plan) (core.Rollback, error) {
	// Must precede *both* the firewall deletion and the interface deletion.
	// A compromised/missing key makes rollback after an uncommitted Remove
	// impossible; a preflight failure must leave the entire host unchanged.
	if p.interfaceChange {
		if err := b.requireRecreationCredential(req.Link); err != nil {
			return nil, err
		}
		// Before the first destructive effect, independently recheck the
		// exact selected object and any unreconstructable settings.
		current, err := b.Inspect(ctx, req.Link)
		if err != nil {
			return nil, err
		}
		fresh := current.(observation)
		if _, err = b.checkLocalActivation(ctx, req.Link, req.OwnedResources, fresh); err != nil {
			return nil, err
		}
		if fresh.Target.IfIndex != original.Target.IfIndex || fresh.Target.Up != original.Target.Up {
			return nil, fmt.Errorf("native WireGuard Remove observation changed")
		}
		if err = b.requireNativeRemovalConfig(ctx, req.Link, fresh); err != nil {
			return nil, err
		}
	}
	var firewallUndo func(context.Context) error
	deleteAttempted := false
	rollback := func(undoCtx context.Context) error {
		var errs []error
		if deleteAttempted {
			errs = append(errs, b.restoreNativeAfterRemove(undoCtx, req, p, original.Target))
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
			return rollback, err
		}
	}
	if p.interfaceChange {
		current, err := b.Inspect(ctx, req.Link)
		if err != nil {
			return rollback, err
		}
		fresh := current.(observation)
		state := fresh.Target
		if _, err = b.checkLocalActivation(ctx, req.Link, req.OwnedResources, fresh); err != nil {
			return rollback, err
		}
		if !state.matchesOwnedConfig(req.Link, p.name) || state.IfIndex <= 0 ||
			state.IfIndex != original.Target.IfIndex || state.Up != original.Target.Up {
			return rollback, fmt.Errorf("WireGuard interface identity changed before removal")
		}
		if err := b.requireNativeRemovalConfig(ctx, req.Link, fresh); err != nil {
			return rollback, err
		}
		deleteAttempted = true
		if err := b.deleteLink(ctx, state.IfIndex); err != nil {
			return rollback, fmt.Errorf("cannot remove owned WireGuard interface: %w", err)
		}
	}
	// Private credential is deliberately retained after interface deletion:
	// KeyStore retirement must be separately reconciled against durable state.
	return rollback, nil
}

// A failed deletion ACK does not establish either survival or absence.
func (b *Backend) restoreNativeAfterRemove(ctx context.Context, req core.Request, p plan, original observedLink) error {
	raw, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return err
	}
	obs := raw.(observation)
	a, err := b.checkLocalActivation(ctx, req.Link, req.OwnedResources, obs)
	if err != nil {
		return err
	}
	want := "down"
	if original.Up {
		want = "up"
	}
	if a.State != "absent" {
		if a.State == want && a.IfIndex == original.IfIndex {
			return nil
		}
		return fmt.Errorf("original WireGuard generation or administrative state changed during Remove; preserve host")
	}
	if err := b.verifyNativeRollbackVacancy(ctx, req.Link, p.name, original.IfIndex); err != nil {
		return err
	}
	// Recreate only a vacant provider identity. The committed resource
	// claims and protected key remain intact until successful State commit.
	// A down interface retains the configured port without binding it.
	// Do not require actual socket vacancy for down-state compensation.
	if original.Up {
		err = b.requireActivationPortVacant(ctx, req.Link)
	} else {
		err = b.rejectWireGuardSocketAndKeyCollision(ctx, req.Link)
	}
	if err != nil {
		return err
	}
	provider, err := composition.WireGuardProviderClaims(req.Link.ID, req.Link.Addresses.Local, req.Link.WireGuard)
	if err != nil {
		return err
	}
	var common []domain.ResourceClaim
	for _, claim := range provider {
		switch claim.Kind {
		case domain.ResourceInterface, domain.ResourceLinkAddress, domain.ResourceLinkSubnet:
			common = append(common, claim)
		}
	}
	conflicts, err := b.collisions.Inspect(ctx, common)
	if err != nil {
		return err
	}
	if len(conflicts) != 0 {
		return fmt.Errorf("native WireGuard restoration provider resources occupied")
	}
	progress, err := b.createOwnedInterface(ctx, req.Link, p.name, original.Up)
	if err != nil {
		if progress.CreateAttempted {
			err = errors.Join(err, b.rollbackCreatedInterface(ctx, req.Link, p.name, progress))
		}
		return err
	}
	after, err := b.ObserveLocalActivation(ctx, req.Link, req.OwnedResources)
	if err != nil || after.State != want || after.IfIndex != progress.IfIndex {
		return fmt.Errorf("native WireGuard Remove compensation unverified")
	}
	return nil
}

func (b *Backend) createOwnedInterface(ctx context.Context, link domain.Link, name string, up bool) (creationProgress, error) {
	progress := creationProgress{}
	var index int
	if b.managedHost() != nil {
		nonce := core.WSSOrigin(ctx)
		if b.quicHost != nil {
			nonce = core.QUICOrigin(ctx)
		}
		original, err := managedOwnerTag(ctx, link)
		if err != nil {
			return progress, fmt.Errorf("WSS original kernel object provenance unavailable")
		}
		staging, err := linux.WSSStagingName(link.ID, nonce)
		if b.quicHost != nil {
			staging, err = linux.QUICWGStagingName(link.ID, nonce)
		}
		if err != nil {
			return progress, err
		}
		// Linux ignores IFLA_IFALIAS on RTM_NEWLINK. The first kernel
		// effect instead uses a nonce-derived unguessable staging name.
		// Set alias by ifindex, then rename, closing every bare-name gap.
		create := b.wssCreateStaged
		if create == nil {
			create = linux.CreateWSSWireGuardStaged
			if b.quicHost != nil {
				create = linux.CreateQUICWireGuardStaged
			}
		}
		if err := create(ctx, staging); err != nil {
			// An RTM_NEWLINK ACK error/cancellation does not prove the
			// exclusive kernel object was NOT created. Guard must stay
			// installed until original-object recovery proves vacancy.
			return progress, fmt.Errorf("%w: staged kernel WG create ACK uncertain: %v",
				core.ErrIndeterminateHostEffect, err)
		}
		progress.Created = true
		index, err = b.lookupIndex(staging)
		if err != nil || index <= 0 {
			return progress, fmt.Errorf("WSS original staged ifindex unobserved; retain crash journal")
		}
		progress.IfIndex = index
		observed, err := b.Inspect(ctx, link)
		if err != nil {
			return progress, err
		}
		identified := false
		for _, candidate := range observed.(observation).Links {
			if candidate.Name == staging && candidate.IfIndex == index && candidate.Alias == "" &&
				!candidate.Up && candidate.Owner == "" {
				identified = true
			}
		}
		if !identified {
			return progress, fmt.Errorf("WSS original kernel staging identity changed")
		}
		if err := b.setAlias(ctx, index, original); err != nil {
			return progress, fmt.Errorf("WSS creation staging tag uncertain: %w", err)
		}
		progress.Marked = true
		progress.OriginalAlias = original
		// If the rename is interrupted, the nonce-derived staging name
		// and journal-tagged alias still identify the original ifindex.
		if err := linux.RenameLinkByIndex(ctx, index, name); err != nil {
			return progress, fmt.Errorf("WSS tagged kernel rename uncertain: %w", err)
		}
	} else {
		progress.CreateAttempted = true
		_, createErr := linux.RunLocalEffect(ctx, b.runner, "interface_create", b.ipBinary, "link", "add", name, "type", "wireguard")
		if createErr != nil && !state.LocalEffectAcknowledged(createErr) {
			return progress, fmt.Errorf("cannot create WireGuard interface: %w", createErr)
		}
		progress.Created = true
		captureCtx := ctx
		if createErr != nil {
			var cancel context.CancelFunc
			captureCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
		}
		var err error
		index, err = b.lookupIndex(name)
		if err != nil || index <= 0 {
			return progress, errors.Join(createErr, fmt.Errorf("cannot resolve created WireGuard ifindex"))
		}
		progress.IfIndex = index
		if err := b.verifyCreation(captureCtx, link, name, progress); err != nil {
			return progress, errors.Join(createErr, err)
		}
		if createErr != nil {
			return progress, createErr
		}
		alias, err := linux.OwnerTag(link.ID)
		if err != nil {
			return progress, err
		}
		if err := b.setAlias(ctx, index, alias); err != nil {
			if state.LocalEffectAcknowledged(err) {
				progress.Marked = true
			}
			return progress, fmt.Errorf("cannot mark WireGuard ownership: %w", err)
		}
		progress.Marked = true
	}
	if err := b.verifyCreation(ctx, link, name, progress); err != nil {
		return progress, err
	}

	file, err := b.keys.OpenForWireGuard(link.ID, link.WireGuard.LocalPublicKey)
	if err != nil {
		return progress, fmt.Errorf("WireGuard credential not safely available: %w", err)
	}
	defer file.Close()
	// Exactly one inherited, already-validated 0600 credential descriptor.
	// The child's /proc/self/fd/3 has no filesystem pathname race or secret
	// bytes in argv, stdout, shell history or generic runtime state.
	args := []string{"set", name, "listen-port", strconv.Itoa(int(link.WireGuard.ListenPort)),
		"private-key", "/proc/self/fd/3", "peer", link.WireGuard.PeerPublicKey,
	}
	if ep := endpoint(link); ep != "" {
		args = append(args, "endpoint", ep)
	}
	args = append(args,
		"allowed-ips", link.WireGuardPeerAllowedIPs().WireGuardArgument(),
		"persistent-keepalive", strconv.Itoa(int(link.WireGuard.LocalKeepalive)))
	progress.ConfigAttempted = true
	if _, err := linux.RunLocalEffectWithFiles(ctx, b.runner, "wireguard_config", b.wgBinary, []*os.File{file}, args...); err != nil {
		if state.LocalEffectAcknowledged(err) {
			progress.ConfigConfirmed = true
			return progress, fmt.Errorf("WireGuard configuration receipt: %w", err)
		}
		return progress, fmt.Errorf("cannot configure WireGuard public peer settings")
	}
	progress.ConfigConfirmed = true
	if err := b.verifyCreation(ctx, link, name, progress); err != nil {
		return progress, err
	}

	progress.AddressAttempted = true
	if err := b.addAddress(ctx, index, link.Addresses.Local); err != nil {
		if state.LocalEffectAcknowledged(err) {
			progress.AddressAssigned = true
		}
		return progress, fmt.Errorf("cannot assign WireGuard Link Address: %w", err)
	}
	progress.AddressAssigned = true
	if err := b.verifyCreation(ctx, link, name, progress); err != nil {
		return progress, err
	}
	if up {
		progress.UpAttempted = true
		if err := b.setUp(ctx, index); err != nil {
			if state.LocalEffectAcknowledged(err) {
				progress.UpConfirmed = true
			}
			return progress, fmt.Errorf("cannot activate WireGuard interface: %w", err)
		}
		progress.UpConfirmed = true
		if err := b.verifyCreation(ctx, link, name, progress); err != nil {
			return progress, err
		}
	}
	return progress, nil
}

func (b *Backend) verifyCreation(ctx context.Context, link domain.Link, name string, progress creationProgress) error {
	current, err := b.Inspect(ctx, link)
	if err != nil {
		return err
	}
	state := current.(observation).Target
	if !createdStateMatches(state, link, name, progress) {
		return fmt.Errorf("created WireGuard interface identity/configuration changed; preserving state")
	}
	return nil
}

func createdStateMatches(state observedLink, link domain.Link, name string, p creationProgress) bool {
	if !state.Exists || state.Name != name || state.IfIndex != p.IfIndex {
		return false
	}
	alias := ""
	owner := domain.LinkID("")
	if p.Marked {
		alias = p.OriginalAlias
		if alias == "" {
			alias, _ = linux.OwnerTag(link.ID)
		}
		owner = link.ID
	}
	if state.Alias != alias || state.Owner != owner {
		return false
	}
	if !p.ConfigAttempted {
		if !state.emptyConfig() {
			return false
		}
	} else if p.ConfigConfirmed {
		if !state.configuredFor(link) {
			return false
		}
		// Before the interface is activated, verify the configured peer
		// endpoint as well. Later authenticated roaming is not drift.
		if !p.UpAttempted && endpoint(link) != "" && state.Endpoint != endpoint(link) {
			return false
		}
	} else {
		// wg set may have applied only a prefix before reporting failure.
		// Never destroy state whose complete owned delta cannot be proven.
		return false
	}
	if !p.AddressAttempted || !p.AddressAssigned {
		if len(state.IPv4Addresses) != 0 {
			return false
		}
	} else if len(state.IPv4Addresses) != 1 || state.IPv4Addresses[0] != link.Addresses.Local {
		return false
	}
	switch {
	case !p.UpAttempted:
		return !state.Up
	case p.UpConfirmed:
		return state.Up
	default:
		return !state.Up
	}
}

func (b *Backend) rollbackCreatedInterface(ctx context.Context, link domain.Link, name string, p creationProgress) error {
	if p.IfIndex <= 0 {
		// Managed carriers retain their journal-bound original proof. For
		// ordinary WG an unacknowledged creation may be vacant, but a name
		// alone cannot authorize deleting an occupied interface.
		if b.managedHost() == nil {
			return b.verifyNativeRollbackVacancy(ctx, link, name, 0)
		}
		return fmt.Errorf("created WireGuard ifindex unknown; reconcile interface before retry")
	}
	current, err := b.Inspect(ctx, link)
	if err != nil {
		return err
	}
	obs := current.(observation)
	if !obs.Target.Exists {
		for _, other := range obs.Links {
			if other.IfIndex == p.IfIndex {
				return fmt.Errorf("WireGuard ifindex was reused; preserving foreign interface")
			}
		}
		if b.managedHost() != nil {
			// This is not a verified deletion. The original WG may have
			// moved to another namespace and become administratively DOWN,
			// so neither a local wg inventory nor an ss socket scan can
			// authorize WSS nft guard removal.
			return fmt.Errorf("original WSS kernel interface not visible; cannot attest targeted deletion")
		}
		return b.verifyNativeRollbackVacancy(ctx, link, name, p.IfIndex)
	}
	// A native creation can fail its final IFF_UP acknowledgement after
	// the kernel has enabled the interface. Only this late step has a
	// previously verified, fully configured down generation. Use the
	// fresh admin observation for the local rollback comparison; do not
	// turn uncertainty about earlier creation stages into ownership.
	// Managed WSS/QUIC originals keep their strict journal-bound checks.
	lateNativeActivation := b.Kind() == domain.BackendWireGuard &&
		link.Backend == domain.BackendWireGuard && p.Created && p.Marked &&
		p.OriginalAlias == "" && p.ConfigAttempted && p.ConfigConfirmed &&
		p.AddressAttempted && p.AddressAssigned && p.UpAttempted && !p.UpConfirmed
	if lateNativeActivation {
		p.UpConfirmed = obs.Target.Up // value copy for comparison only, not an ACK
	}
	if !createdStateMatches(obs.Target, link, name, p) {
		return fmt.Errorf("WireGuard state changed before rollback; preserving interface")
	}
	if lateNativeActivation {
		// An externally changed mark or PSK is not part of the verified
		// creation delta. Reuse the bounded, secret-safe removal check.
		if err := b.requireNativeRemovalConfig(ctx, link, obs); err != nil {
			return fmt.Errorf("native WireGuard creation rollback configuration unverified: %w", err)
		}
		// Recheck after the additional attestation before indexed deletion.
		fresh, err := b.Inspect(ctx, link)
		if err != nil {
			return err
		}
		target := fresh.(observation).Target
		if target.FwMark != 0 || !createdStateMatches(target, link, name, p) {
			return fmt.Errorf("native WireGuard generation changed before rollback; preserving interface")
		}
	}
	deleteErr := b.deleteLink(ctx, p.IfIndex)
	if b.managedHost() != nil {
		return deleteErr
	}
	if err := b.verifyNativeRollbackVacancy(ctx, link, name, p.IfIndex); err != nil {
		return errors.Join(deleteErr, err)
	}
	return nil
}

func (b *Backend) verifyNativeRollbackVacancy(ctx context.Context, link domain.Link, name string, index int) error {
	if err := linux.VerifyLocalInterfaceVacancy(ctx, b.runner, b.ipBinary, name, link.ID, index); err != nil {
		return fmt.Errorf("created WireGuard generation unverified; preserving interface: %w", errors.Join(err, core.ErrIndeterminateHostEffect))
	}
	return nil
}
