package ipsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostaddress"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// RuntimeAdmission is independent of daemon/VICI/kernel vacancy checks.
// Authorize must prove a currently STL-exclusive strongSwan process, loaded
// configuration/logging, protected socket, and sole writer ownership. A
// valid Link ID, same-name VICI object or protected PSK is NOT such proof.
// The production adapter MUST fail closed if even one fact is uncertain.
type RuntimeAdmission interface {
	Authorize(context.Context) error
}

type OperationalOptions struct {
	Admission RuntimeAdmission
	Runner    BoundedCommandRunner
	Routes    HostRouteResolver
	Keys      *PSKStore
	Writer    ScopedWriter
	XFRM      XFRMVacancyInspector

	IPBinary string
	Index    func(string) (int, error)
	SetAlias func(context.Context, int, string) error
	AddAddr  func(context.Context, int, netip.Prefix) error
	SetUp    func(context.Context, int) error
	SetAdmin func(context.Context, int, bool) error
	Delete   func(context.Context, int) error
}

// OperationalBackend uses canonical Engine resource locks and state commits.
// The required admission interface makes it impossible to enable this with
// only public underlay addresses or an IPsec-looking kernel interface.
type OperationalBackend struct {
	OperationalOptions
	phaseJournal    func(context.Context, Profile, string, string) error
	removeJournal   func(context.Context, Profile) (RemovalCheckpoint, error)
	advanceRemove   func(context.Context, Profile, string, string) error
	armLegacyRemove func(context.Context, Profile, RemovalCheckpoint) error
	advanceDevice   func(context.Context, Profile, string, string, int) error
}

// SetPhaseJournal binds an Engine-owned durable phase transition to the
// backend. It must be set once at runtime assembly before concurrent calls.
func (b *OperationalBackend) SetPhaseJournal(fn func(context.Context, Profile, string, string) error) {
	b.phaseJournal = fn
}

// RemovalCheckpoint is read from durable, Engine-owned committed Link state;
// it must never be synthesized by the backend from a matching VICI name.
type RemovalCheckpoint struct {
	Phase               string
	IfIndex             int
	Nonce               string
	KernelBootID        string
	CurrentKernelBootID string
	LegacyBootArmed     bool
}

func (b *OperationalBackend) SetRemoveJournal(load func(context.Context, Profile) (RemovalCheckpoint, error), advance func(context.Context, Profile, string, string) error) {
	b.removeJournal, b.advanceRemove = load, advance
}

// SetRemoveLegacyBootArm binds the Engine-owned legacy recovery checkpoint.
func (b *OperationalBackend) SetRemoveLegacyBootArm(arm func(context.Context, Profile, RemovalCheckpoint) error) {
	b.armLegacyRemove = arm
}

// SetDeviceJournal binds ifindex evidence before the non-atomic Linux alias
// step; it cannot authorize deleting a same-name or same-if_id foreign link.
func (b *OperationalBackend) SetDeviceJournal(advance func(context.Context, Profile, string, string, int) error) {
	b.advanceDevice = advance
}

func NewOperationalBackend(opts OperationalOptions) (*OperationalBackend, error) {
	if opts.Admission == nil || opts.Runner == nil || opts.Routes == nil || opts.Keys == nil ||
		opts.Writer.validate() != nil || opts.XFRM.Runner == nil {
		return nil, fmt.Errorf("protected IPsec backend requires admitted daemon, private keys and inspected kernel")
	}
	if opts.IPBinary == "" {
		opts.IPBinary = "ip"
	}
	if opts.Index == nil {
		opts.Index = func(name string) (int, error) {
			iface, err := net.InterfaceByName(name)
			if err != nil {
				return 0, fmt.Errorf("cannot resolve IPsec interface index")
			}
			return iface.Index, nil
		}
	}
	if opts.SetAlias == nil || opts.AddAddr == nil || opts.SetUp == nil || opts.SetAdmin == nil || opts.Delete == nil {
		return nil, fmt.Errorf("IPsec requires explicit index-pinned Linux netlink operations")
	}
	return &OperationalBackend{OperationalOptions: opts}, nil
}

func (*OperationalBackend) Kind() domain.Backend { return domain.BackendIPsec }

// CredentialDigest only computes a non-secret identity of the exact
// protected 256-bit PSK. It does not authorize deletion; Engine must publish
// its durable post-Remove receipt under canonical locks first.
func (b *OperationalBackend) CredentialDigest(id domain.LinkID) (string, error) {
	if b == nil || b.Keys == nil {
		return "", fmt.Errorf("protected IPsec credential source unavailable")
	}
	return b.Keys.Digest(id)
}

// VerifyCredentialAbsent is read-only and valid only in an Engine-locked
// credential-free Remove transaction or exact receipt-bound retirement.
func (b *OperationalBackend) VerifyCredentialAbsent(id domain.LinkID) error {
	if b == nil || b.Keys == nil {
		return fmt.Errorf("protected IPsec credential source unavailable")
	}
	return b.Keys.VerifyAbsent(id)
}

// RetireCredential is called only after Engine has verified the durable
// post-Remove receipt and holds the same maintenance/Link lock. Do not
// require a running daemon for secure file retirement after host teardown.
func (b *OperationalBackend) RetireCredential(id domain.LinkID, digest string) error {
	if b == nil || b.Keys == nil {
		return fmt.Errorf("protected IPsec credential source unavailable")
	}
	return b.Keys.RetireMatching(id, digest)
}

// CheckAdmission is an observational, fail-closed prerequisite. It performs
// no connection or credential writes and cannot start a service.
func (b *OperationalBackend) CheckAdmission(ctx context.Context) error {
	if b == nil {
		return fmt.Errorf("operational IPsec runtime unavailable")
	}
	return b.authorize(ctx)
}

// DiagnosticState is deliberately public/secret-free. An installed SA does
// not prove remote packet reachability.
type DiagnosticState struct {
	Interface                  string `json:"interface"`
	IfIndex                    int    `json:"if_index"`
	XFRMID                     uint32 `json:"xfrm_id"`
	ConnectionConfigured       bool   `json:"connection_configured"`
	SecurityAssociationPresent bool   `json:"security_association_present"`
	// Only a proven exact-owner kernel stats64 read may populate these.
	// A nil pointer means not measured, not a numerical zero.
	RXPackets   *uint64 `json:"rx_packets,omitempty"`
	TXPackets   *uint64 `json:"tx_packets,omitempty"`
	CounterUnit string  `json:"counter_unit,omitempty"`
}

func (b *OperationalBackend) DiagnosticState(ctx context.Context, l domain.Link) (DiagnosticState, error) {
	state, err := b.Inspect(ctx, l)
	if err != nil {
		return DiagnosticState{}, err
	}
	o := state.(operationalObservation)
	if !o.Iface.matches(o.Profile) || !o.Connection || !o.Shared {
		return DiagnosticState{}, fmt.Errorf("IPsec observed identity or configuration is not verified")
	}
	sa, err := b.hasIPsecSA(ctx, o.Profile)
	if err != nil {
		return DiagnosticState{}, fmt.Errorf("IPsec SA inventory unavailable")
	}
	diag := DiagnosticState{Interface: o.Profile.InterfaceName, IfIndex: o.Iface.Index,
		XFRMID: o.Profile.InterfaceID, ConnectionConfigured: true,
		SecurityAssociationPresent: sa}
	if sa {
		diag.RXPackets, diag.TXPackets = b.diagnosticPacketCounters(ctx, o.Profile, o.Iface.Index)
		if diag.RXPackets != nil && diag.TXPackets != nil {
			diag.CounterUnit = "packets"
		}
	}
	return diag, nil
}

type operationalObservation struct {
	Profile      Profile
	Iface        xfrmLink
	Connection   bool
	Shared       bool
	DaemonAbsent bool
}

func (o operationalObservation) RemovalIfIndex() int { return o.Iface.Index }

func (o operationalObservation) ObservedResources() []domain.ResourceClaim {
	if !o.Iface.Exists {
		return nil
	}
	return o.Profile.ResourceClaims()
}

type operationalPlan struct {
	Profile          Profile
	Claims           []domain.ResourceClaim
	Create           bool
	Load             bool
	Remove           bool
	ActivationBefore core.LocalActivation
	ActivationChange bool
	// CredentialAbsent is only set after exact local host vacancy and the
	// protected PSK file's descriptor-verified absence; it never permits
	// rollback-free teardown of a live or unknown owner-scoped resource.
	CredentialAbsent bool
	// DaemonAbsent permits only a positive, no-host-effect Remove.
	DaemonAbsent   bool
	RemoveRecovery bool
}

func (p operationalPlan) Empty() bool {
	return !p.Create && !p.Load && !p.Remove && !p.ActivationChange
}
func (p operationalPlan) NeedsIPsecVICILoad() bool    { return p.Load }
func (p operationalPlan) NeedsIPsecXFRMCreate() bool  { return p.Create }
func (p operationalPlan) IPsecRetainedIfIndex() int   { return p.ActivationBefore.IfIndex }
func (p operationalPlan) IPsecCredentialAbsent() bool { return p.Remove && p.CredentialAbsent }

func (p operationalPlan) Resources() []domain.ResourceClaim {
	return append([]domain.ResourceClaim(nil), p.Claims...)
}

func (b *OperationalBackend) authorize(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return fmt.Errorf("IPsec context unavailable")
	}
	if err := b.Admission.Authorize(ctx); err != nil {
		if errors.Is(err, ErrNativeExecutableStale) {
			return ErrNativeExecutableStale
		}
		// The gate's raw error may contain sensitive process details.
		return fmt.Errorf("exclusive IPsec daemon origin, runtime logging or writer boundary is unverified")
	}
	return nil
}

func (b *OperationalBackend) Inspect(ctx context.Context, link domain.Link) (core.Observation, error) {
	p, err := NewProfile(link)
	if err != nil {
		return nil, err
	}
	if err := b.authorize(ctx); err != nil {
		if !core.IsRemovalObservation(ctx, link.ID) {
			return nil, err
		}
		if absentErr := b.inspectVacantDaemon(ctx, p); absentErr != nil {
			return nil, ipsecRemoveRuntimeError(link, errors.Join(err, absentErr))
		}
		return operationalObservation{Profile: p, DaemonAbsent: true}, nil
	}
	iface, err := b.inspectDevice(ctx, p)
	if err != nil {
		return nil, err
	}
	objects, err := b.Writer.Inspect(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("private strongSwan inventory unavailable")
	}
	return operationalObservation{Profile: p, Iface: iface, Connection: objects.ConnectionNamePresent, Shared: objects.SecretNamePresent}, nil
}

func (b *OperationalBackend) Plan(ctx context.Context, req core.Request, observed core.Observation) (core.Plan, error) {
	o, ok := observed.(operationalObservation)
	if !ok {
		return nil, fmt.Errorf("invalid IPsec observation")
	}
	if o.Profile.Link != req.Link {
		return nil, fmt.Errorf("IPsec observed Link identity changed")
	}
	if req.Prior != nil && *req.Prior != req.Link {
		// Endpoint-local MTU policy changes are performed by the canonical
		// Engine, not by strongSwan/VICI reconfiguration or credential churn.
		sameConfig := *req.Prior
		sameConfig.MTU = req.Link.MTU
		if sameConfig != req.Link {
			return nil, fmt.Errorf("IPsec reconfiguration/rekey is not supported; use a new Link")
		}
	}
	p := operationalPlan{Profile: o.Profile, Claims: o.Profile.ResourceClaims(), DaemonAbsent: o.DaemonAbsent, RemoveRecovery: req.IPsecRemoveRecovery}
	if o.DaemonAbsent && (req.Operation != core.OperationRemove || !core.IsRemovalObservation(ctx, req.Link.ID) || o.Iface.Exists || o.Connection || o.Shared) {
		return nil, fmt.Errorf("absent-daemon observation is not operational admission")
	}
	switch req.Operation {
	case core.OperationEnsure:
		key, err := b.Keys.Load(req.Link.ID)
		if err != nil {
			return nil, fmt.Errorf("protected IPsec credential not available or unsafe")
		}
		key.Zeroize()
		// Disallow one-sided kernel/daemon adoption on first Ensure.
		if (o.Iface.Exists || o.Connection) && req.Prior == nil {
			return nil, fmt.Errorf("IPsec name occupied without a committed Link; no adoption")
		}
		p.Create = !o.Iface.Exists
		p.Load = !o.Connection
		if o.Iface.Exists {
			p.ActivationBefore, err = b.checkLocalActivation(ctx, req.Link, req.OwnedResources, o)
			if err != nil {
				return nil, err
			}
			p.ActivationChange = !o.Iface.Up || req.RestartLocal
		} else {
			if o.Connection != o.Shared {
				return nil, fmt.Errorf("ambiguous partial VICI object set; explicit reconciliation required")
			}
			if o.Connection && !ipsecClaimsRecorded(req.OwnedResources, o.Profile) {
				return nil, fmt.Errorf("committed IPsec daemon ownership claims are incomplete")
			}
		}
	case core.OperationPause:
		if req.Prior == nil || *req.Prior != req.Link {
			return nil, fmt.Errorf("IPsec Pause requires exact committed Link intent")
		}
		before, err := b.checkLocalActivation(ctx, req.Link, req.OwnedResources, o)
		if err != nil {
			return nil, err
		}
		p.Claims = append([]domain.ResourceClaim(nil), req.OwnedResources...)
		p.ActivationBefore = before
		p.ActivationChange = before.State == "up"
	case core.OperationRemove:
		if req.Prior == nil || !ipsecClaimsRecorded(req.OwnedResources, o.Profile) {
			return nil, fmt.Errorf("cannot remove IPsec resources without exact committed ownership")
		}
		if o.Iface.Exists && !o.Iface.matchesOwnedConfig(o.Profile) {
			return nil, fmt.Errorf("refusing removal of unowned IPsec interface")
		}
		if o.Connection != o.Shared && !req.IPsecRemoveRecovery {
			return nil, fmt.Errorf("partial VICI state requires explicit journal-bound reconcile-ipsec")
		}
		// A live XFRM/VICI resource may need the original rollback PSK.
		// If and ONLY if every scoped object is independently absent,
		// finalizing the existing committed intent needs no reconstruction
		// credential. Unreadable/foreign/corrupt paths remain denied.
		key, loadErr := b.Keys.Load(req.Link.ID)
		if loadErr == nil {
			key.Zeroize()
		} else {
			if o.Iface.Exists || o.Connection || o.Shared {
				return nil, fmt.Errorf("cannot safely remove live IPsec resources without protected rollback credential")
			}
			if err := b.Keys.VerifyAbsent(req.Link.ID); err != nil {
				return nil, fmt.Errorf("cannot independently prove original protected IPsec PSK absent")
			}
			if err := b.XFRM.RequireVacant(ctx, o.Profile); err != nil {
				return nil, fmt.Errorf("cannot verify absent IPsec XFRM interface, policy and SA for credential-free finalization")
			}
			p.CredentialAbsent = true
		}
		// Even a fully vacant committed Link requires the canonical
		// durable Remove journal, state deletion and retirement receipt.
		p.Remove = true
	default:
		return nil, fmt.Errorf("unsupported IPsec operation")
	}
	return p, nil
}

func ipsecClaimsRecorded(owned []domain.ResourceClaim, p Profile) bool {
	for _, required := range p.ResourceClaims() {
		found := false
		for _, c := range owned {
			if c.Canonical() == required.Canonical() {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (b *OperationalBackend) Validate(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) error {
	o, ok := observed.(operationalObservation)
	p, valid := candidate.(operationalPlan)
	if !ok || !valid || p.Profile != o.Profile || p.Profile.Link != req.Link || p.DaemonAbsent != o.DaemonAbsent {
		return fmt.Errorf("IPsec operation plan identity invalid")
	}
	fresh, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return err
	}
	if current := fresh.(operationalObservation); current.Iface != o.Iface || current.Connection != o.Connection || current.Shared != o.Shared || current.DaemonAbsent != o.DaemonAbsent {
		return fmt.Errorf("IPsec kernel or VICI identity changed during operation")
	}
	if p.DaemonAbsent {
		if req.Operation != core.OperationRemove || req.Prior == nil || !ipsecClaimsRecorded(req.OwnedResources, o.Profile) || o.Iface.Exists || o.Connection || o.Shared {
			return fmt.Errorf("absent-daemon Remove requires exact vacant committed owner")
		}
		if err := b.inspectVacantDaemon(ctx, p.Profile); err != nil {
			return ipsecRemoveRuntimeError(req.Link, err)
		}
	}
	if p.CredentialAbsent {
		if req.Operation != core.OperationRemove || req.Prior == nil ||
			!ipsecClaimsRecorded(req.OwnedResources, o.Profile) || o.Iface.Exists || o.Connection || o.Shared {
			return fmt.Errorf("credential-free IPsec Remove requires entirely vacant committed owner")
		}
		if err := b.Keys.VerifyAbsent(req.Link.ID); err != nil {
			return fmt.Errorf("IPsec PSK absence changed or is unverified under resource lock")
		}
		if err := b.XFRM.RequireVacant(ctx, o.Profile); err != nil {
			return fmt.Errorf("IPsec XFRM vacancy changed or is unverified under resource lock")
		}
	}

	if p.ActivationBefore.State != "" {
		current, err := b.checkLocalActivation(ctx, req.Link, req.OwnedResources, fresh.(operationalObservation))
		if err != nil {
			return err
		}
		if current != p.ActivationBefore {
			return fmt.Errorf("IPsec local activation identity changed during validation")
		}
	}
	if p.Create {
		if err := b.XFRM.RequireVacant(ctx, p.Profile); err != nil {
			return fmt.Errorf("IPsec XFRM identity not vacant or inventory uncertain")
		}
	}
	// Ensure must prove a concrete route/source before creating XFRM.
	// Remove must remain available when the underlay was disconnected or
	// the peer/provider disappeared; deletion is guarded by exact committed
	// resource claims, interface owner tag+ifindex and private VICI names,
	// not by continued reachability to the remote endpoint.
	if req.Operation == core.OperationEnsure && (p.Create || p.Load || (!req.ResumePaused && !req.RestartLocal)) {
		route, err := b.resolveLocalUnderlay(ctx, req.Link)
		if err != nil || route.Source != req.Link.Underlay.Local || route.Device == "" {
			return stlerr.LocalUnderlayUnverified("ipsec_validate", string(req.Link.ID), string(req.Link.Backend), err)
		}
	}
	if p.DaemonAbsent {
		return b.inspectVacantDaemon(ctx, p.Profile)
	}
	return b.authorize(ctx)
}

func (b *OperationalBackend) Apply(ctx context.Context, req core.Request, observed core.Observation, candidate core.Plan) (core.Rollback, error) {
	p, ok := candidate.(operationalPlan)
	if !ok || p.Profile.Link != req.Link {
		return nil, fmt.Errorf("invalid IPsec Apply plan")
	}
	if p.DaemonAbsent {
		if req.Operation != core.OperationRemove || req.Prior == nil || !ipsecClaimsRecorded(req.OwnedResources, p.Profile) {
			return nil, fmt.Errorf("absent-daemon plan cannot authorize IPsec effects")
		}
		return b.applyJournalledVacantRemove(ctx, p)
	}
	if err := b.authorize(ctx); err != nil {
		return nil, err
	}
	switch req.Operation {
	case core.OperationEnsure:
		if !p.Create && !p.Load && p.ActivationChange {
			return b.changeLocalActivation(ctx, req, p, true)
		}
		undo, err := b.applyEnsure(ctx, p)
		if err != nil || !p.ActivationChange {
			return undo, err
		}
		// Loading missing VICI objects remains journaled. If subsequent
		// local activation fails, compensate only the exact interface;
		// never undo an uncertain daemon mutation or clear its journal.
		activationUndo, err := b.changeLocalActivation(ctx, req, p, true)
		return func(c context.Context) error {
			if activationUndo == nil {
				return undo(c)
			}
			return errors.Join(activationUndo(c), undo(c))
		}, err
	case core.OperationPause:
		return b.changeLocalActivation(ctx, req, p, false)
	case core.OperationRemove:
		return b.applyRemove(ctx, p)
	default:
		return nil, errors.New("unsupported IPsec Apply operation")
	}
}

func (b *OperationalBackend) Verify(ctx context.Context, req core.Request) (core.Observation, error) {
	current, err := b.Inspect(ctx, req.Link)
	if err != nil {
		return nil, err
	}
	o := current.(operationalObservation)
	switch req.Operation {
	case core.OperationEnsure:
		if !o.Iface.matches(o.Profile) || !o.Connection || !o.Shared {
			return nil, fmt.Errorf("IPsec interface or private VICI profile could not be verified")
		}
	case core.OperationPause:
		observed, err := b.checkLocalActivation(ctx, req.Link, req.OwnedResources, o)
		if err != nil {
			return nil, err
		}
		if observed.State == "up" {
			return nil, fmt.Errorf("IPsec interface still active after Pause")
		}
	case core.OperationRemove:
		if o.Iface.Exists || o.Connection || o.Shared {
			return nil, fmt.Errorf("removed IPsec resources still present")
		}
		if err := b.XFRM.RequireVacant(ctx, o.Profile); err != nil {
			return nil, fmt.Errorf("removed IPsec XFRM policy or SA identity could not be verified vacant")
		}
	default:
		return nil, fmt.Errorf("unsupported IPsec verify operation")
	}
	return o, nil
}

// Connect must only be reached through a canonical Engine method that has
// acquired the maintenance, Link and resource locks and rechecked persisted
// ownership. It does not replace missing credentials or implicit globals.
func (b *OperationalBackend) Connect(ctx context.Context, link domain.Link, owned []domain.ResourceClaim) error {
	if err := b.authorize(ctx); err != nil {
		return err
	}
	p, err := NewProfile(link)
	if err != nil {
		return err
	}
	if !ipsecClaimsRecorded(owned, p) {
		return fmt.Errorf("IPsec Link is not committed with exact owned claims")
	}
	o, err := b.Inspect(ctx, link)
	if err != nil {
		return err
	}
	state := o.(operationalObservation)
	if !state.Iface.matches(p) || !state.Connection || !state.Shared {
		return fmt.Errorf("IPsec connection is not configured and owned")
	}
	// The Engine holds maintenance, Link and resource locks throughout this
	// check. Menu status is only a hint: another operator or the peer may
	// have established the CHILD after the prompt. Read current exact SA
	// inventory immediately before any stateful VICI Initiate call.
	if err := b.authorize(ctx); err != nil {
		return err
	}
	return connectIPsecIfSAAbsent(ctx, p, b.hasIPsecSA, b.Writer.Initiate)
}

// The same final guard is used by every canonical Connect caller, not just
// the menu. A verified existing peer SA is a no-op; unknown/partial XFRM
// inventory fails closed, with no IKE request.
func connectIPsecIfSAAbsent(ctx context.Context, p Profile,
	observe func(context.Context, Profile) (bool, error),
	initiate func(context.Context, Profile) error) error {
	if ctx == nil || ctx.Err() != nil || observe == nil || initiate == nil {
		return fmt.Errorf("IPsec Connect state unavailable")
	}
	present, err := observe(ctx, p)
	if err != nil || ctx.Err() != nil {
		return fmt.Errorf("exact IPsec peer SA state unverified; no IKE initiation attempted")
	}
	if present {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("IPsec Connect interrupted before initiation")
	}
	return initiate(ctx, p)
}

func (b *OperationalBackend) applyEnsure(ctx context.Context, p operationalPlan) (core.Rollback, error) {
	profile := p.Profile
	// Durable VICI/XFRM transactions forbid blind rollback of unknown daemon
	// writes or pre-alias kernel effects; recovery is explicit and scoped.
	undo := func(context.Context) error {
		return fmt.Errorf("IPsec issuing journal requires explicit owner-scoped reconciliation")
	}
	if p.Create {
		if _, err := b.createDevice(ctx, profile); err != nil {
			return nil, err
		}
	}
	if p.Load {
		// A previously started transaction is not replayable merely because
		// the daemon names now appear vacant. Every potentially sensitive
		// effect has an adjacent durable, Engine-owned issuing phase.
		if err := b.authorize(ctx); err != nil {
			return nil, err
		}
		before, err := b.Writer.Inspect(ctx, profile)
		if err != nil || before.ConnectionNamePresent || before.SecretNamePresent {
			return nil, fmt.Errorf("scoped VICI occupancy changed; refusing replacement")
		}
		key, err := b.Keys.Load(profile.Link.ID)
		if err != nil {
			return nil, fmt.Errorf("protected IPsec PSK unavailable")
		}
		defer key.Zeroize()
		if b.phaseJournal == nil {
			return nil, fmt.Errorf("IPsec Engine phase journal unavailable")
		}
		if err = b.phaseJournal(ctx, profile, "prepared", "issuing-shared"); err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(profile.Link.ID), "ipsec", "cannot durably prepare IPsec shared credential load", err)
		}
		if err = b.Writer.LoadShared(ctx, profile, &key); err != nil {
			return nil, fmt.Errorf("IPsec key load uncertain; preserve resources for reconciliation")
		}
		if err = b.phaseJournal(ctx, profile, "issuing-shared", "shared-observed"); err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(profile.Link.ID), "ipsec", "cannot durably observe IPsec shared credential", err)
		}
		if err = b.phaseJournal(ctx, profile, "shared-observed", "issuing-connection"); err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(profile.Link.ID), "ipsec", "cannot durably prepare IPsec connection load", err)
		}
		if err = b.Writer.LoadConnection(ctx, profile); err != nil {
			return nil, fmt.Errorf("IPsec connection load uncertain; preserve resources for reconciliation")
		}
		if err = b.phaseJournal(ctx, profile, "issuing-connection", "connection-observed"); err != nil {
			return nil, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(profile.Link.ID), "ipsec", "cannot durably observe created IPsec connection", err)
		}
	}
	return undo, nil
}

func (b *OperationalBackend) applyRemove(ctx context.Context, p operationalPlan) (core.Rollback, error) {
	if p.CredentialAbsent {
		return b.applyJournalledVacantRemove(ctx, p)
	}
	return b.applyJournalledRemove(ctx, p)
}

type ipsecProgress struct {
	Created                     bool
	Index                       int
	Shared, Connection, Deleted bool
}

// resolveLocalUnderlay never trusts a route source/device unless the
// owner-private local address inventory independently attests that exact
// unique binding. If the peer route is missing/misleading, the assigned local
// IPv4/interface still supports local XFRM Create, with no peer reachability
// assumption. The backend rechecks under Engine locks before mutation.
func (b *OperationalBackend) resolveLocalUnderlay(ctx context.Context, link domain.Link) (HostRoute, error) {
	if b.Runner == nil {
		return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory runner unavailable")
	}
	if ctx == nil {
		return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory context unavailable")
	}
	if err := ctx.Err(); err != nil {
		return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory interrupted: %w", err)
	}
	binary := b.IPBinary
	if binary == "" {
		binary = "ip"
	}
	result, err := b.Runner.RunBounded(ctx, CaptureLimits{Stdout: 256 << 10, Stderr: 1024}, binary, "-json", "address", "show")
	if ctx.Err() != nil {
		return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory interrupted: %w", ctx.Err())
	}
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory timed out: %w", context.DeadlineExceeded)
		case errors.Is(err, context.Canceled):
			return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory canceled: %w", context.Canceled)
		case errors.Is(err, ErrBoundedOutput):
			return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory exceeded bounded capture: %w", ErrBoundedOutput)
		default:
			// Unknown command errors may carry secrets; preserve neither
			// their raw text nor untrusted stderr in typed/public failures.
			return HostRoute{}, fmt.Errorf("cannot verify assigned local IPsec IPv4/interface")
		}
	}
	if len(result.Stdout) > 256<<10 || len(result.Stderr) > 1024 {
		// Defense in depth for a nonconforming injected bounded runner:
		// never classify a truncated/oversized result as a complete host.
		return HostRoute{}, fmt.Errorf("IPsec local IPv4 inventory exceeded bounded capture: %w", ErrBoundedOutput)
	}
	if len(result.Stderr) != 0 {
		return HostRoute{}, fmt.Errorf("cannot verify assigned local IPsec IPv4/interface")
	}
	defer clear(result.Stdout)
	inventory, err := hostaddress.Parse(result.Stdout)
	if err != nil {
		return HostRoute{}, fmt.Errorf("invalid local IPsec address inventory: %w", err)
	}
	assigned, err := hostaddress.Unique(inventory, link.Underlay.Local, "")
	if err != nil {
		return HostRoute{}, fmt.Errorf("IPsec local underlay not uniquely assigned: %w", err)
	}
	if b.Routes != nil {
		if candidate, routeErr := b.Routes.Resolve(ctx, link.Underlay.Peer); routeErr == nil &&
			candidate.Source == link.Underlay.Local && candidate.Device == assigned.Interface {
			return candidate, nil
		}
	}
	return HostRoute{Source: link.Underlay.Local, Device: assigned.Interface}, nil
}

// ErrCreateDeviceUnderlayRecheck identifies the final local IPv4 readback
// inside backend Apply, before the first XFRM device creation command. This
// marker is internal to STL, not a new host/journal ownership authority.
var ErrCreateDeviceUnderlayRecheck = errors.New("IPsec pre-XFRM local underlay recheck failed")

func (b *OperationalBackend) createDevice(ctx context.Context, p Profile) (ipsecProgress, error) {
	progress := ipsecProgress{}
	if b.advanceDevice == nil {
		return progress, fmt.Errorf("durable XFRM creation journal unavailable")
	}
	route, err := b.resolveLocalUnderlay(ctx, p.Link)
	if err != nil {
		// Keep only sanitized typed local inventory causes. Engine already
		// entered Apply and may have prepared journals, so the CLI must
		// distinguish this late check from pre-Apply rejection.
		return progress, fmt.Errorf("%w: %w", ErrCreateDeviceUnderlayRecheck, err)
	}
	if route.Source != p.Link.Underlay.Local || route.Device == "" {
		return progress, fmt.Errorf("%w: resolved IPsec local interface changed", ErrCreateDeviceUnderlayRecheck)
	}
	if err = b.XFRM.RequireVacant(ctx, p); err != nil {
		return progress, fmt.Errorf("XFRM resources no longer vacant")
	}
	if err = b.authorize(ctx); err != nil {
		return progress, err
	}
	// Journal issuing-create BEFORE the kernel may allocate an ifindex. If a
	// crash occurs before the returned ifindex can be fsynced, the identity
	// remains unknown and must never be adopted/deleted by name alone.
	if err = b.advanceDevice(ctx, p, "prepared", "issuing-create", 0); err != nil {
		return progress, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(p.Link.ID), "ipsec", "cannot journal XFRM create before kernel effect", err)
	}
	_, err = b.Runner.RunBounded(ctx, CaptureLimits{Stdout: 4096, Stderr: 1024},
		b.IPBinary, "link", "add", "name", p.InterfaceName, "type", "xfrm",
		"dev", route.Device, "if_id", strconv.FormatUint(uint64(p.InterfaceID), 10))
	if err != nil {
		return progress, fmt.Errorf("XFRM device create failed or uncertain")
	}
	progress.Created = true
	idx, err := b.Index(p.InterfaceName)
	if err != nil || idx <= 0 {
		return progress, fmt.Errorf("cannot identify freshly created XFRM ifindex")
	}
	progress.Index = idx
	observed, err := b.inspectDevice(ctx, p)
	if err != nil || !observed.Exists || observed.Index != idx || observed.ID != p.InterfaceID || observed.Alias != "" {
		return progress, fmt.Errorf("XFRM creation identity uncertain")
	}
	// This durable identity is the sole authority to recover the unaliased
	// device after a process crash. It must precede the separate alias call.
	if err = b.advanceDevice(ctx, p, "issuing-create", "indexed", idx); err != nil {
		return progress, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(p.Link.ID), "ipsec", "XFRM original ifindex was not durably published", err)
	}
	tag, _ := domain.OwnerTag(p.Link.ID)
	if err = b.SetAlias(ctx, idx, tag); err != nil {
		return progress, fmt.Errorf("cannot mark XFRM device owner")
	}
	observed, err = b.inspectDevice(ctx, p)
	if err != nil || observed.Index != idx || observed.Alias != tag || observed.ID != p.InterfaceID {
		return progress, fmt.Errorf("XFRM ownership marking incomplete")
	}
	if err = b.advanceDevice(ctx, p, "indexed", "aliased", idx); err != nil {
		return progress, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(p.Link.ID), "ipsec", "XFRM owner alias journal unconfirmed", err)
	}
	if err = b.AddAddr(ctx, idx, p.Link.Addresses.Local); err != nil {
		return progress, fmt.Errorf("cannot assign IPsec Link Address")
	}
	if err = b.SetUp(ctx, idx); err != nil {
		return progress, fmt.Errorf("cannot activate XFRM device")
	}
	observed, err = b.inspectDevice(ctx, p)
	if err != nil || !observed.matches(p) || observed.Index != idx {
		return progress, fmt.Errorf("created IPsec XFRM device differs from exact intent")
	}
	if err = b.advanceDevice(ctx, p, "aliased", "configured", idx); err != nil {
		return progress, stlerr.Wrap(stlerr.CodeState, "ipsec_apply", string(p.Link.ID), "ipsec", "XFRM configured journal unconfirmed", err)
	}
	return progress, nil
}

func (b *OperationalBackend) rollbackCreation(ctx context.Context, p Profile, progress ipsecProgress) error {
	if err := b.authorize(ctx); err != nil {
		return err
	}
	if progress.Connection {
		if err := b.Writer.UnloadConnection(ctx, p); err != nil {
			return fmt.Errorf("cannot reconcile created IPsec connection")
		}
	}
	if progress.Shared {
		if err := b.Writer.UnloadShared(ctx, p); err != nil {
			return fmt.Errorf("cannot reconcile created IPsec PSK")
		}
	}
	if progress.Created {
		current, err := b.inspectDevice(ctx, p)
		if err != nil {
			return err
		}
		if current.Exists && current.Index == progress.Index && current.ID == p.InterfaceID &&
			(current.Alias == "" || current.matches(p)) {
			if err := b.Delete(ctx, current.Index); err != nil {
				return fmt.Errorf("cannot remove created XFRM device")
			}
		} else if current.Exists {
			return fmt.Errorf("XFRM device replaced during attempted rollback")
		}
	}
	return nil
}

func ipsecRemoveRuntimeError(link domain.Link, cause error) error {
	out := stlerr.Wrap(stlerr.CodeInspect, "ipsec_remove", string(link.ID), string(link.Backend),
		"private IPsec runtime is not admitted and complete daemon/XFRM vacancy is unverified", cause)
	out.ReasonCode = "ipsec_remove_runtime_unverified"
	out.NextStep = "Run stl doctor ipsec --json and inspect the private service with systemctl status simple-tun-link-ipsec.service. Verify exact local XFRM and VICI ownership; if live resources remain, restore only the original admitted service or use the existing journal-bound reconciliation. Do not start a foreign service or erase State."
	return out
}
