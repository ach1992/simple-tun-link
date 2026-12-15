package ipsec

import (
	"context"
	"fmt"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// applyJournalledRemove is the only effectful per-Link IPsec teardown path.
// A VICI timeout is not a rollback signal: return without compensating and
// preserve the durable journal, so a later explicitly requested reconciliation
// can read back the exact objects under the same exclusive daemon boundary.
func (b *OperationalBackend) applyJournalledRemove(ctx context.Context, p operationalPlan) (core.Rollback, error) {
	if b.removeJournal == nil || b.advanceRemove == nil {
		return nil, fmt.Errorf("IPsec durable Remove journal unavailable")
	}
	profile := p.Profile
	checkpoint, err := b.removeJournal(ctx, profile)
	if err != nil {
		return nil, fmt.Errorf("cannot inspect durable IPsec Remove transaction")
	}
	advance := func(to string) error {
		if err := b.advanceRemove(ctx, profile, checkpoint.Phase, to); err != nil {
			return fmt.Errorf("IPsec Remove transaction phase not durably verified")
		}
		checkpoint.Phase = to
		return nil
	}
	for {
		if err := b.authorize(ctx); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("interrupted IPsec Remove requires journal reconciliation")
		}
		// No destructive phase may rely on a name-only device. If an interface
		// still exists it must be exactly the committed original ifindex.
		device, err := b.inspectDevice(ctx, profile)
		if err != nil {
			return nil, err
		}
		if device.Exists && (checkpoint.kernelExtinct() || checkpoint.LegacyBootArmed || checkpoint.bootUnverified() ||
			checkpoint.IfIndex <= 0 || device.Index != checkpoint.IfIndex ||
			!device.matchesOwnedConfig(profile)) {
			return nil, fmt.Errorf("IPsec interface is not the journal's original owned device")
		}
		if !device.Exists && (checkpoint.kernelExtinct() || checkpoint.LegacyBootArmed || checkpoint.earlyMissing() || checkpoint.bootUnverified()) {
			// Never act on a potentially new daemon/device generation. A
			// recovered boot or early loss is finalized only through the
			// complete scoped no-effect observation.
			return b.runJournalledVacantRemove(ctx, p, b.Writer.Inspect)
		}
		switch checkpoint.Phase {
		case state.IPsecRemovePrepared:
			if err := advance(state.IPsecRemoveIssuingTerminate); err != nil {
				return nil, err
			}
		case state.IPsecRemoveIssuingTerminate:
			sa, err := b.hasIPsecSA(ctx, profile)
			if err != nil {
				return nil, fmt.Errorf("cannot inspect scoped IPsec SA before termination")
			}
			if sa {
				observation, err := b.Writer.Inspect(ctx, profile)
				if err != nil || !observation.ConnectionNamePresent {
					return nil, fmt.Errorf("active IPsec SA lacks proven owned connection")
				}
				if err = b.Writer.Terminate(ctx, profile); err != nil {
					return nil, fmt.Errorf("IPsec SA termination uncertain; explicit reconciliation required")
				}
				// An acknowledged VICI termination may precede the kernel's
				// final XFRM readback. Do not reissue a VICI mutation.
				if err := waitForIPsecSAAbsence(ctx, func(ctx context.Context) (bool, error) {
					return b.hasIPsecSA(ctx, profile)
				}); err != nil {
					return nil, err
				}
			}
			if err := advance(state.IPsecRemoveTerminated); err != nil {
				return nil, err
			}
		case state.IPsecRemoveTerminated:
			if err := advance(state.IPsecRemoveIssuingConnection); err != nil {
				return nil, err
			}
		case state.IPsecRemoveIssuingConnection:
			objects, err := b.Writer.Inspect(ctx, profile)
			if err != nil {
				return nil, fmt.Errorf("unverifiable scoped connection before unload")
			}
			if objects.ConnectionNamePresent {
				if !objects.SecretNamePresent {
					return nil, fmt.Errorf("unowned partial IPsec credential state")
				}
				if err = b.Writer.UnloadConnection(ctx, profile); err != nil {
					return nil, fmt.Errorf("IPsec connection unload uncertain; explicit reconciliation required")
				}
			}
			objects, err = b.Writer.Inspect(ctx, profile)
			if err != nil || objects.ConnectionNamePresent {
				return nil, fmt.Errorf("scoped IPsec connection absence not observed")
			}
			if err := advance(state.IPsecRemoveConnectionAbsent); err != nil {
				return nil, err
			}
		case state.IPsecRemoveConnectionAbsent:
			if err := advance(state.IPsecRemoveIssuingShared); err != nil {
				return nil, err
			}
		case state.IPsecRemoveIssuingShared:
			objects, err := b.Writer.Inspect(ctx, profile)
			if err != nil || objects.ConnectionNamePresent {
				return nil, fmt.Errorf("connection reappeared during scoped credential unload")
			}
			if objects.SecretNamePresent {
				if err = b.Writer.UnloadShared(ctx, profile); err != nil {
					return nil, fmt.Errorf("IPsec shared credential unload uncertain; explicit reconciliation required")
				}
			}
			objects, err = b.Writer.Inspect(ctx, profile)
			if err != nil || objects.ConnectionNamePresent || objects.SecretNamePresent {
				return nil, fmt.Errorf("scoped IPsec credential absence not observed")
			}
			if err := advance(state.IPsecRemoveSharedAbsent); err != nil {
				return nil, err
			}
		case state.IPsecRemoveSharedAbsent:
			// A failed IKE termination may leave a policy or SA even after a VICI
			// object disappears. Never delete the XFRM interface until both are gone.
			if err := b.requireIPsecKernelEffectsVacant(ctx, profile); err != nil {
				return nil, err
			}
			if err := advance(state.IPsecRemoveIssuingDevice); err != nil {
				return nil, err
			}
		case state.IPsecRemoveIssuingDevice:
			if err := b.requireIPsecKernelEffectsVacant(ctx, profile); err != nil {
				return nil, err
			}
			if device.Exists {
				if err = b.Delete(ctx, device.Index); err != nil {
					return nil, fmt.Errorf("scoped IPsec interface deletion uncertain; explicit reconciliation required")
				}
			}
			if err = b.XFRM.RequireVacant(ctx, profile); err != nil {
				return nil, fmt.Errorf("owned IPsec kernel cleanup not verifiably complete")
			}
			if err := advance(state.IPsecRemoveDeviceAbsent); err != nil {
				return nil, err
			}
		case state.IPsecRemoveDeviceAbsent:
			objects, err := b.Writer.Inspect(ctx, profile)
			if err != nil || objects.ConnectionNamePresent || objects.SecretNamePresent {
				return nil, fmt.Errorf("removed IPsec daemon objects reappeared")
			}
			if err = b.XFRM.RequireVacant(ctx, profile); err != nil {
				return nil, fmt.Errorf("removed IPsec kernel resources not vacant")
			}
			// Successful state commit deletes the journal and the committed Link in
			// one fsynced state transaction. Never automatically reload a removed
			// connection/PSK during rollback of a partially issued Remove.
			return func(context.Context) error {
				return fmt.Errorf("IPsec Remove is journaled; use explicit scoped reconciliation instead of rollback")
			}, nil
		default:
			return nil, fmt.Errorf("unknown IPsec Remove journal phase")
		}
	}
}

func (b *OperationalBackend) requireIPsecKernelEffectsVacant(ctx context.Context, p Profile) error {
	ip := b.XFRM.IPBinary
	if ip == "" {
		ip = b.IPBinary
	}
	for _, kind := range []string{"policy", "state"} {
		raw, err := b.XFRM.read(ctx, ip, true, "-json", "xfrm", kind)
		if err != nil {
			return fmt.Errorf("IPsec kernel state uninspectable")
		}
		collision, inspectErr := xfrmInventoryUsesIDContext(ctx, raw, p.InterfaceID, kind)
		clear(raw)
		if inspectErr != nil || collision {
			return fmt.Errorf("scoped IPsec policy/SA not proven absent")
		}
	}
	return nil
}

// applyJournalledVacantRemove advances the existing durable Remove journal
// when every scoped host resource is already absent and the original PSK
// is proven absent or the private daemon is proven absent. It NEVER calls Terminate, UnloadConnection, UnloadShared, Delete,
// or any route/peer operation. Every transition refreshes protected PSK,
// exclusive daemon, VICI and XFRM vacancy under Engine resource locks.
// Interrupted journal writes remain replayable through explicit reconciliation.
func (b *OperationalBackend) applyJournalledVacantRemove(ctx context.Context, p operationalPlan) (core.Rollback, error) {
	return b.runJournalledVacantRemove(ctx, p, b.Writer.Inspect)
}

// The injected read-only scoped observer is used only by same-package tests
// to simulate a private VICI socket without changing production writer
// authority, exported constructors, or any privileged execution boundary.
func (b *OperationalBackend) runJournalledVacantRemove(ctx context.Context, p operationalPlan,
	inspectScoped func(context.Context, Profile) (Snapshot, error)) (core.Rollback, error) {
	if inspectScoped == nil {
		return nil, fmt.Errorf("private VICI observer unavailable")
	}
	if !p.Remove || b.removeJournal == nil || b.advanceRemove == nil {
		return nil, fmt.Errorf("no-effect IPsec Remove missing exact journal authority")
	}
	current, err := b.removeJournal(ctx, p.Profile)
	if err != nil {
		return nil, fmt.Errorf("cannot verify committed IPsec Remove journal")
	}
	if !p.CredentialAbsent && !p.DaemonAbsent && !current.earlyMissing() &&
		!current.kernelExtinct() && !current.LegacyBootArmed && !current.bootUnverified() {
		return nil, fmt.Errorf("no-effect IPsec Remove lacks a verified recovery scope")
	}
	phase := current.Phase
	for n := 0; n < len(state.IPsecRemovePhases); n++ {
		if p.CredentialAbsent {
			if err := b.Keys.VerifyAbsent(p.Profile.Link.ID); err != nil {
				return nil, fmt.Errorf("protected IPsec PSK absence changed during finalization")
			}
		} else {
			key, err := b.Keys.Load(p.Profile.Link.ID)
			if err != nil {
				return nil, fmt.Errorf("protected IPsec PSK identity unavailable during no-effect finalization")
			}
			key.Zeroize()
		}
		if p.DaemonAbsent {
			if err := b.inspectVacantDaemon(ctx, p.Profile); err != nil {
				return nil, ipsecRemoveRuntimeError(p.Profile.Link, err)
			}
		} else {
			if err := b.authorize(ctx); err != nil {
				return nil, err
			}
			device, err := b.inspectDevice(ctx, p.Profile)
			if err != nil || device.Exists {
				return nil, fmt.Errorf("IPsec device vacancy changed during no-effect finalization")
			}
			objects, err := inspectScoped(ctx, p.Profile)
			if err != nil || objects.ConnectionNamePresent || objects.SecretNamePresent {
				return nil, fmt.Errorf("IPsec daemon ownership/vacancy changed during no-effect finalization")
			}
			if err := b.XFRM.RequireVacant(ctx, p.Profile); err != nil {
				return nil, fmt.Errorf("IPsec policy/SA vacancy unverified during no-effect finalization")
			}
		}
		// A genuine old-kernel extinction may settle an early journal,
		// but only after the full current vacancy above. An unexplained
		// disappearance on the same boot never grants that authority.
		if current.earlyMissing() && !current.kernelExtinct() {
			if current.KernelBootID == "" && p.RemoveRecovery && b.armLegacyRemove != nil &&
				hostidentity.ValidBootID(current.CurrentKernelBootID) {
				if err := b.armLegacyRemove(ctx, p.Profile, current); err != nil {
					return nil, fmt.Errorf("legacy IPsec Remove recovery boot arm not durably verified")
				}
				current.LegacyBootArmed = true
				current.KernelBootID = current.CurrentKernelBootID
			}
			return nil, ipsecRemoveGenerationRequired(p.Profile, current)
		}
		if phase == state.IPsecRemoveDeviceAbsent {
			// There were no host mutations; no rollback key can be needed.
			return func(context.Context) error { return nil }, nil
		}
		next := ""
		for index, from := range state.IPsecRemovePhases {
			if from == phase && index+1 < len(state.IPsecRemovePhases) {
				next = state.IPsecRemovePhases[index+1]
				break
			}
		}
		if next == "" {
			return nil, fmt.Errorf("unknown IPsec Remove journal phase")
		}
		if err := b.advanceRemove(ctx, p.Profile, phase, next); err != nil {
			return nil, fmt.Errorf("IPsec no-effect Remove phase publication unconfirmed")
		}
		phase = next
	}
	return nil, fmt.Errorf("IPsec no-effect Remove journal did not reach completion")
}

func (c RemovalCheckpoint) earlyMissing() bool {
	return c.IfIndex > 0 && c.Phase != state.IPsecRemoveIssuingDevice && c.Phase != state.IPsecRemoveDeviceAbsent
}
func (c RemovalCheckpoint) kernelExtinct() bool {
	return c.IfIndex > 0 && hostidentity.ValidBootID(c.KernelBootID) &&
		hostidentity.ValidBootID(c.CurrentKernelBootID) && c.KernelBootID != c.CurrentKernelBootID
}
func (c RemovalCheckpoint) bootUnverified() bool {
	return c.IfIndex > 0 && c.KernelBootID != "" && !hostidentity.ValidBootID(c.CurrentKernelBootID)
}
func ipsecRemoveGenerationRequired(p Profile, c RemovalCheckpoint) error {
	out := stlerr.New(stlerr.CodeConflict, "ipsec_reconcile_remove", string(p.Link.ID), "ipsec",
		"original IPsec device disappeared before its recorded deletion; generation extinction not yet verified")
	out.ReasonCode = "ipsec_remove_generation_unverified"
	command := "stl link reconcile-ipsec " + string(p.Link.ID) + " --confirm " + string(p.Link.ID) + " --json"
	switch {
	case c.bootUnverified() || !hostidentity.ValidBootID(c.CurrentKernelBootID):
		out.NextStep = "Run " + command + " from the original host with its trusted kernel boot identity available. Preserve the journal; do not recreate the tunnel or erase State."
	case c.KernelBootID == "":
		out.NextStep = "Run " + command + " to record a trusted legacy recovery boundary after complete local vacancy. Do not recreate the tunnel or erase State."
	default:
		out.NextStep = "Current scoped resources are vacant, but the original generation is not proven extinct. Inspect the original host; if appropriate, explicitly authorize a local reboot, then run " + command + ". No peer or recreated tunnel is required."
	}
	return out
}
