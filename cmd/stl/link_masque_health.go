package main

import (
	"context"
	"errors"

	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

// An active ICMP probe requires exact, committed original ownership AND a
// read-only verified local TUN/service. This does not assume an open remote
// CONNECT-IP stream, which the actual five pings must measure separately.
func inspectMASQUEQuality(ctx context.Context, link domain.Link, opts runtimeOptions, sampleInner bool) (linkDiagnostic, error) {
	snapshot, err := state.NewFileStore(opts.stateRoot).Load(ctx)
	if err != nil {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeInspect, "masque_health", string(link.ID), "masque", "cannot read saved original Link identity")
	}
	record, committed := snapshot.Find(link.ID)
	if !committed || record.Desired != link {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeConflict, "masque_health", string(link.ID), "masque", "original MASQUE identity is not committed")
	}
	if _, pending := snapshot.FindMASQUEOperation(link.ID); pending {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeConflict, "masque_health", string(link.ID), "masque", "MASQUE host effect has an unresolved journal")
	}
	observed, err := inspectMASQUEHost(ctx, link, &opts)
	if stlerr.CodeOf(err) == stlerr.CodeUnsupported {
		return linkDiagnostic{}, err
	}
	if errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
		return linkDiagnostic{}, stlerr.Wrap(stlerr.CodeInspect, "masque_health", string(link.ID), "masque", systemdunit.ErrDefinitionReloadUnverified.Error(), systemdunit.ErrDefinitionReloadUnverified)
	}
	if err != nil || !observed.RuntimeReady {
		return linkDiagnostic{}, stlerr.New(stlerr.CodeInspect, "masque_health", string(link.ID), "masque", "owned local MASQUE service, TUN, route and credentials are not all verified")
	}
	iface, err := masque.AgentInterfaceName(link.ID)
	if err != nil {
		return linkDiagnostic{}, err
	}
	runner := opts.probeRunner
	if runner == nil {
		runner = linux.ExecRunner{}
	}
	report, err := diagnostics.ObservePrivateLinkQuality(ctx, link, iface, runner, sampleInner)
	if err != nil {
		return linkDiagnostic{}, stlerr.Wrap(stlerr.CodeInspect, "masque_health", string(link.ID), "masque", "private MASQUE ICMP observation unavailable", err)
	}
	queue := projectMASQUEQueue(record, observed, true)
	report.TXQueue = &queue
	return linkDiagnostic{report: report, interfaceIndex: observed.InterfaceIndex, mtu: report.MTU, quality: report.Quality}, nil
}
