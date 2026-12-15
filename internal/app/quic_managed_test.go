package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/composition"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
	"github.com/ach1992/simple-tun-link/internal/linktuning"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type managedQUICObservation struct {
	claims []domain.ResourceClaim
	index  int
	down   bool
}

func (o managedQUICObservation) LocalActivation() backend.LocalActivation {
	if o.index == 0 {
		return backend.LocalActivation{State: "absent"}
	}
	state := "up"
	if o.down {
		state = "down"
	}
	return backend.LocalActivation{State: state, IfIndex: o.index}
}
func (o managedQUICObservation) ObservedResources() []domain.ResourceClaim { return o.claims }
func (o managedQUICObservation) QUICOriginalIfIndex() int                  { return o.index }

type managedQUICPlan struct {
	claims   []domain.ResourceClaim
	empty    bool
	index    int
	retained int
}

func (p managedQUICPlan) ManagedRetainedActivationIndex() int { return p.retained }
func (p managedQUICPlan) Empty() bool                         { return p.empty }
func (p managedQUICPlan) Resources() []domain.ResourceClaim   { return p.claims }
func (p managedQUICPlan) QUICOriginalRemoveIndex() int        { return p.index }

// This is an Engine ordering model, not a real host or reboot witness. Native
// configuration, guard and helper implementations have their own acceptance.
type managedQUICBackend struct {
	store                                 *state.FileStore
	events                                []string
	boot                                  string
	owners                                map[domain.LinkID]managedQUICObservation
	nextIndex                             int
	active                                bool
	applyCount, rollbackCount, closeCount int
	attestError                           bool
	uncertainApply                        bool
	closedWithOwner                       bool
	recoveryCalls                         int
	recoveryVacancyError                  bool
	beginError                            bool
}

func (b *managedQUICBackend) Kind() domain.Backend { return domain.BackendWireGuardQUIC }
func (b *managedQUICBackend) Inspect(_ context.Context, link domain.Link) (backend.Observation, error) {
	return b.owners[link.ID], nil
}
func (b *managedQUICBackend) Plan(_ context.Context, req backend.Request, observed backend.Observation) (backend.Plan, error) {
	p, err := composition.Build(req.Link, composition.CarrierForLink(req.Link))
	if err != nil {
		return nil, err
	}
	claims, err := composition.WireGuardProviderClaims(req.Link.ID, req.Link.Addresses.Local, req.Link.WireGuard)
	if err != nil {
		return nil, err
	}
	claims, err = validatedClaims(append(claims, p.CarrierClaims()...))
	if err != nil {
		return nil, err
	}
	o := observed.(managedQUICObservation)
	if req.Operation == backend.OperationRemove {
		return managedQUICPlan{claims: claims, empty: o.index == 0, index: o.index}, nil
	}
	if req.Operation == backend.OperationPause {
		return managedQUICPlan{claims: claims, retained: o.index, empty: o.index == 0 || o.down}, nil
	}
	if o.index > 0 && (o.down || req.ResumePaused || req.RestartLocal) {
		return managedQUICPlan{claims: claims, retained: o.index, empty: !o.down && !req.RestartLocal}, nil
	}
	return managedQUICPlan{claims: claims, empty: o.index > 0}, nil
}
func (b *managedQUICBackend) Validate(ctx context.Context, req backend.Request, _ backend.Observation, p backend.Plan) error {
	if !b.active && !(req.Operation == backend.OperationRemove && p.Empty() && backend.HasQUICColdBootExtinctionWitness(ctx, req.Link.ID)) {
		return fmt.Errorf("scope missing at Validate")
	}
	b.events = append(b.events, "validate")
	return nil
}
func (b *managedQUICBackend) Apply(ctx context.Context, req backend.Request, _ backend.Observation, p backend.Plan) (backend.Rollback, error) {
	if !b.active {
		return nil, fmt.Errorf("scope missing at Apply")
	}
	op, ok := backend.QUICManagedOperation(ctx)
	s, err := b.store.Load(ctx)
	actual, present := s.FindQUICCrashOperation(req.Link.ID)
	if err != nil || !ok || !present || !sameQUICOperation(actual, op) {
		return nil, fmt.Errorf("durable exact journal missing at Apply")
	}
	b.events = append(b.events, "apply")
	b.applyCount++
	before := b.owners[req.Link.ID]
	if req.Operation == backend.OperationPause {
		beforeCopy := before
		beforeCopy.down = true
		b.owners[req.Link.ID] = beforeCopy
	} else if req.Operation == backend.OperationEnsure && p.(managedQUICPlan).retained > 0 {
		beforeCopy := before
		beforeCopy.down = false
		b.owners[req.Link.ID] = beforeCopy
	} else if req.Operation == backend.OperationEnsure {
		b.nextIndex++
		b.owners[req.Link.ID] = managedQUICObservation{claims: p.Resources(), index: b.nextIndex}
	} else {
		delete(b.owners, req.Link.ID)
	}
	if b.uncertainApply {
		return nil, backend.ErrIndeterminateHostEffect
	}
	return func(context.Context) error {
		if !b.active {
			return fmt.Errorf("scope closed before rollback")
		}
		b.events = append(b.events, "rollback")
		b.rollbackCount++
		if before.index == 0 {
			delete(b.owners, req.Link.ID)
		} else {
			b.owners[req.Link.ID] = before
		}
		return nil
	}, nil
}
func (b *managedQUICBackend) Verify(_ context.Context, req backend.Request) (backend.Observation, error) {
	b.events = append(b.events, "verify")
	o := b.owners[req.Link.ID]
	if (req.Operation == backend.OperationEnsure && (o.index == 0 || o.down)) ||
		(req.Operation == backend.OperationPause && o.index > 0 && !o.down) ||
		(req.Operation == backend.OperationRemove && o.index > 0) {
		return nil, fmt.Errorf("unexpected fake host presence")
	}
	return o, nil
}
func (b *managedQUICBackend) ObserveLocalActivation(_ context.Context, link domain.Link, _ []domain.ResourceClaim) (backend.LocalActivation, error) {
	if !b.active {
		return backend.LocalActivation{}, fmt.Errorf("scope missing at local activation observation")
	}
	return b.owners[link.ID].LocalActivation(), nil
}
func (b *managedQUICBackend) QUICDiagnostic(ctx context.Context, link domain.Link) (backend.ManagedWGDiagnostic, error) {
	a, err := b.ObserveLocalActivation(ctx, link, nil)
	return backend.ManagedWGDiagnostic{IfIndex: a.IfIndex, KernelPresent: a.IfIndex > 0}, err
}

func (b *managedQUICBackend) BeginQUIC(ctx context.Context, link domain.Link, _ *state.QUICGeneration) (context.Context, func() error, error) {
	if b.beginError {
		return nil, nil, fmt.Errorf("launch executable unavailable")
	}
	if b.active {
		return nil, nil, fmt.Errorf("nested managed scope")
	}
	b.active = true
	b.events = append(b.events, "begin")
	return ctx, func() error {
		b.events = append(b.events, "close")
		b.closeCount++
		b.active = false
		s, err := b.store.Load(context.Background())
		if err == nil {
			_, b.closedWithOwner = s.Find(link.ID)
		}
		return nil
	}, nil
}
func (b *managedQUICBackend) AttestQUICPaused(ctx context.Context, link domain.Link) (state.QUICGeneration, error) {
	if !b.owners[link.ID].down {
		return state.QUICGeneration{}, fmt.Errorf("fake original not paused")
	}
	return b.AttestQUIC(ctx, link)
}
func (b *managedQUICBackend) AttestQUIC(ctx context.Context, link domain.Link) (state.QUICGeneration, error) {
	if !b.active {
		return state.QUICGeneration{}, fmt.Errorf("scope closed before attestation")
	}
	b.events = append(b.events, "attest")
	if b.attestError {
		return state.QUICGeneration{}, fmt.Errorf("material or process drift")
	}
	if prior, ok := backend.QUICGenerationFromContext(ctx); ok {
		prior.WGIfIndex = b.owners[link.ID].index
		prior.KernelBootID = b.boot
		return prior, nil
	}
	op, ok := backend.QUICManagedOperation(ctx)
	if !ok {
		return state.QUICGeneration{}, fmt.Errorf("new creation journal missing")
	}
	return state.QUICGeneration{Version: 1, OriginNonce: backend.QUICOrigin(ctx), MaterialNonce: op.Nonce, KernelBootID: b.boot, KernelBootSource: hostidentity.VerifiedHostBootSourceV1, NetworkNS: "net:[42]", WGIfIndex: b.owners[link.ID].index,
		GuardTableHandle: 1, GuardChainHandle: 2, GuardRuleHandle: 3,
		Files:          state.QUICFileIdentity{Certificate: op.CertificateSHA256, TLSKey: strings.Repeat("f", 64), TrustCA: op.TrustCASHA256, Authorization: op.AuthorizationSHA256, ObfuscationSHA256: op.ObfuscationSHA256, HelperConfig: op.HelperConfigSHA256, DirectoryDevice: 1, DirectoryInode: 5, ReceiptDevice: 1, ReceiptInode: 6},
		ExecutablePath: op.ExecutablePath, ExecutableSHA256: op.ExecutableSHA256, ExecutableDevice: op.ExecutableDevice, ExecutableInode: op.ExecutableInode}, nil
}
func (b *managedQUICBackend) QUICHostVacant(ctx context.Context, link domain.Link) (bool, error) {
	if !backend.HasQUICColdBootExtinctionWitness(ctx, link.ID) && !backend.HasQUICWGDeletionWitness(ctx, link.ID) {
		return false, fmt.Errorf("positive original termination missing")
	}
	return b.owners[link.ID].index == 0, nil
}
func (b *managedQUICBackend) QUICRecoveryHostVacant(ctx context.Context, op state.QUICCrashOperation) (bool, error) {
	b.recoveryCalls++
	if b.recoveryVacancyError {
		return false, fmt.Errorf("fixture host vacancy unverified")
	}
	return b.QUICHostVacant(ctx, op.Managed.Intent)
}

type managedQUICKeyStore struct {
	b    *managedQUICBackend
	fail bool
}

func (k managedQUICKeyStore) EnsureRecipient(domain.LinkID, []byte, string) error {
	return fmt.Errorf("idempotent adopter must never create a new QUIC key")
}
func (k managedQUICKeyStore) PutRecipient(id domain.LinkID, _ []byte, _ string) error {
	s, err := k.b.store.Load(context.Background())
	if err != nil {
		return err
	}
	op, ok := s.FindQUICCrashOperation(id)
	if !ok || op.Managed == nil {
		return fmt.Errorf("key created before managed journal")
	}
	k.b.events = append(k.b.events, "key")
	if k.fail {
		return fmt.Errorf("private key already exists")
	}
	return nil
}

type managedQUICRetirement struct{ calls, abandonedCalls, abandonedVerifications int }

func (r *managedQUICRetirement) RetireAfterRemove(context.Context, domain.Link, state.QUICGeneration) error {
	r.calls++
	return nil
}
func (r *managedQUICRetirement) VerifyAbsent(context.Context, domain.Link, state.QUICGeneration) error {
	return nil
}
func (r *managedQUICRetirement) RetireAfterAbandonment(context.Context, state.QUICAbandonmentReceipt) error {
	r.abandonedCalls++
	return nil
}
func (r *managedQUICRetirement) VerifyAbandonmentAbsent(context.Context, state.QUICAbandonmentReceipt) error {
	r.abandonedVerifications++
	return nil
}

func managedQUICEngineFixture(t *testing.T) (*Engine, *managedQUICBackend, domain.Link) {
	t.Helper()
	return managedQUICEngineFixtureWithObfuscation(t, domain.QUICObfuscationPlain)
}

func managedQUICEngineFixtureWithObfuscation(t *testing.T, mode string) (*Engine, *managedQUICBackend, domain.Link) {
	return managedQUICEngineFixtureWithMode(t, mode, false)
}

func managedQUICEngineFixtureWithMode(t *testing.T, mode string, publicHTTP3 bool) (*Engine, *managedQUICBackend, domain.Link) {
	t.Helper()
	root := t.TempDir()
	store := state.NewFileStore(root)
	b := &managedQUICBackend{store: store, boot: testWSSBootBefore, owners: map[domain.LinkID]managedQUICObservation{}, nextIndex: 100}
	registry, err := backend.NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(registry, store, state.NewLockManager(root))
	if err != nil {
		t.Fatal(err)
	}
	e.kernelBootID = func() (string, error) { return b.boot, nil }
	e.SetQUICRetirementStore(&managedQUICRetirement{})
	intent := quicCrashIntentFixture()
	intent.Plan.Obfuscation = mode
	intent.Plan.PublicHTTP3 = publicHTTP3
	if mode == domain.QUICObfuscationSalamander {
		intent.ObfuscationSHA256 = strings.Repeat("9", 64)
	}
	intent.WireGuard.PeerPort = intent.Plan.Local.RemoteWGUDPPort
	link := domain.Link{ID: intent.Plan.Local.LinkID, DisplayName: "managed-quic", Backend: domain.BackendWireGuardQUIC, Encapsulation: domain.EncapUDP,
		Underlay: domain.Underlay{Local: netip.MustParseAddr("192.0.2.10"), Peer: intent.Plan.Physical.Addr()}, Addresses: intent.Addresses, WireGuard: intent.WireGuard,
		QUIC: domain.QUICOptions{Role: "dial", UDPPort: intent.Plan.Physical.Port(), ForwardUDPPort: intent.Plan.Local.LocalHelperUDPPort, TLSServerName: intent.Plan.TLSName, Obfuscation: mode, PublicHTTP3: publicHTTP3}}
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	expected := quicExpectedMaterialIdentity(intent)
	e.quicPreviewMaterial = func(_ string, p quic.Plan, _ uint16, _ string, _ quic.CredentialBundle) (quic.HelperConfigIdentity, error) {
		if p.Obfuscation != mode || p.PublicHTTP3 != publicHTTP3 {
			return quic.HelperConfigIdentity{}, fmt.Errorf("preview lost the selected obfuscation mode")
		}
		b.events = append(b.events, "preview")
		return expected, nil
	}
	e.quicStageGeneration = func(ctx context.Context, _ string, p quic.Plan, _ uint16, _ string, nonce string, _ quic.CredentialBundle, want quic.HelperConfigIdentity) (quic.HelperConfigIdentity, error) {
		s, err := store.Load(ctx)
		if err != nil {
			return quic.HelperConfigIdentity{}, err
		}
		op, ok := s.FindQUICCrashOperation(p.LinkID)
		if !ok || op.Managed == nil || op.Nonce != nonce || p.Obfuscation != mode || op.Plan.Obfuscation != mode || op.Plan.PublicHTTP3 != publicHTTP3 ||
			op.ObfuscationSHA256 != expected.Credentials.ObfuscationSHA256 || want != expected {
			return quic.HelperConfigIdentity{}, fmt.Errorf("material staged before durable exact journal")
		}
		b.events = append(b.events, "stage")
		return want, nil
	}
	e.quicInspectGeneration = func(_ string, p quic.Plan, _ uint16, _ string, _ string, want quic.HelperConfigIdentity) (quic.HelperConfigIdentity, error) {
		if p.Obfuscation != mode || p.PublicHTTP3 != publicHTTP3 || want != expected {
			return quic.HelperConfigIdentity{}, fmt.Errorf("readback lost the selected mode or material identity")
		}
		return expected, nil
	}
	e.quicInspectRecordedGeneration = func(_ context.Context, _ string, p quic.Plan, _ uint16, _ string, want quic.HelperConfigIdentity) (state.QUICFileIdentity, error) {
		if p.Obfuscation != mode || p.PublicHTTP3 != publicHTTP3 || want != expected {
			return state.QUICFileIdentity{}, fmt.Errorf("removal lost the selected mode or material identity")
		}
		return state.QUICFileIdentity{Certificate: expected.Credentials.CertificateSHA256, TLSKey: strings.Repeat("f", 64), TrustCA: expected.Credentials.TrustCASHA256, Authorization: expected.Credentials.AuthorizationSHA256, ObfuscationSHA256: expected.Credentials.ObfuscationSHA256, HelperConfig: expected.ConfigSHA256, DirectoryDevice: 1, DirectoryInode: 5, ReceiptDevice: 1, ReceiptInode: 6}, nil
	}
	return e, b, link
}

func createManagedQUIC(t *testing.T, e *Engine, b *managedQUICBackend, link domain.Link) {
	t.Helper()
	if _, err := e.EnsureWithQUICCredential(context.Background(), link, []byte("private fixture credential"), managedQUICKeyStore{b: b}, quic.CredentialBundle{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestManagedQUICJournalStageHandoffScopeAndAtomicCommit(t *testing.T) {
	e, b, link := managedQUICEngineFixture(t)
	digest := strings.Repeat("a", 64)
	publish := func() error {
		snap, err := b.store.Load(context.Background())
		if err != nil {
			return err
		}
		op, ok := snap.FindQUICCrashOperation(link.ID)
		if !ok || op.Managed == nil || op.Managed.SenderHandoffSHA256 != digest {
			return fmt.Errorf("original digest not durable before publication")
		}
		b.events = append(b.events, "handoff")
		return nil
	}
	result, err := e.EnsureWithQUICCredential(WithCarrierSenderHandoff(context.Background(), digest, publish), link, []byte("sensitive fixture"), managedQUICKeyStore{b: b}, quic.CredentialBundle{}, publish)
	if err != nil || !result.Changed {
		t.Fatalf("managed creation failed: %+v %v", result, err)
	}
	want := []string{"preview", "key", "stage", "begin", "handoff", "validate", "apply", "verify", "attest", "close"}
	if !reflect.DeepEqual(b.events, want) || !b.closedWithOwner || b.active {
		t.Fatalf("wrong original lifetime/order: %v", b.events)
	}
	s, err := state.NewFileStore(b.store.RootDir()).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r, ok := s.Find(link.ID)
	if !ok || r.PairingReceipt != (state.PairingReceipt{Origin: "sender", HandoffSHA256: digest}) || r.QUICGeneration.Validate(link) != nil || len(s.QUICCrashOperations) != 0 {
		t.Fatal("verified original generation did not atomically replace journal")
	}
	calls := b.applyCount
	b.events = nil
	result, err = e.Ensure(context.Background(), link)
	if err != nil || result.Changed || b.applyCount != calls {
		t.Fatalf("committed Ensure is not idempotent: %+v %v", result, err)
	}
	after, _ := b.store.Load(context.Background())
	if !reflect.DeepEqual(s, after) {
		t.Fatal("no-op Ensure rewrote provenance")
	}
}

func TestManagedQUICPublicHTTP3RetainsCanonicalEngineOwnership(t *testing.T) {
	e, b, link := managedQUICEngineFixtureWithMode(t, domain.QUICObfuscationPlain, true)
	createManagedQUIC(t, e, b, link)
	before, err := b.store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	record, ok := before.Find(link.ID)
	if !ok || !record.Desired.QUIC.PublicHTTP3 || record.QUICGeneration.Validate(link) != nil {
		t.Fatal("public H3 Link was not committed through one canonical Engine")
	}
	// A saved profile change is not an in-place implicit authentication
	// migration; the original still owns exactly its material and helper.
	altered := link
	altered.QUIC.PublicHTTP3 = false
	count := b.applyCount
	if _, err := e.Ensure(context.Background(), altered); err == nil || b.applyCount != count {
		t.Fatal("changed public handshake modified existing owned Link")
	}
	after, _ := b.store.Load(context.Background())
	if !reflect.DeepEqual(before, after) {
		t.Fatal("rejected mode change rewrote original State")
	}
	if result, err := e.Ensure(context.Background(), link); err != nil || result.Changed || b.applyCount != count {
		t.Fatal("public H3 repeat ensure did not converge idempotently")
	}
	delete(b.owners, link.ID)
	b.boot = testWSSBootAfter
	if _, err := e.RestoreAll(context.Background()); err != nil {
		t.Fatal("public H3 restore:", err)
	}
	restored, _ := b.store.Load(context.Background())
	if next, found := restored.Find(link.ID); !found || next.Desired != link || next.QUICGeneration.Validate(link) != nil {
		t.Fatal("public H3 restore altered identity or failed original receipt validation")
	}
	if _, err := e.Remove(context.Background(), link.ID); err != nil {
		t.Fatal("public H3 removal:", err)
	}
	removed, _ := b.store.Load(context.Background())
	if len(removed.Links) != 0 {
		t.Fatal("public H3 Link survived canonical Engine removal")
	}
}

func TestManagedQUICFailureQuarantineAndDependencyScope(t *testing.T) {
	for _, stage := range []string{"key", "material", "handoff", "attest", "uncertain-apply"} {
		t.Run(stage, func(t *testing.T) {
			e, b, link := managedQUICEngineFixture(t)
			keys := managedQUICKeyStore{b: b}
			var handoff func() error
			switch stage {
			case "key":
				keys.fail = true
			case "material":
				e.quicStageGeneration = func(context.Context, string, quic.Plan, uint16, string, string, quic.CredentialBundle, quic.HelperConfigIdentity) (quic.HelperConfigIdentity, error) {
					return quic.HelperConfigIdentity{}, fmt.Errorf("material failure")
				}
			case "handoff":
				handoff = func() error { return fmt.Errorf("handoff publication failed") }
			case "attest":
				b.attestError = true
			case "uncertain-apply":
				b.uncertainApply = true
			}
			if _, err := e.EnsureWithQUICCredential(context.Background(), link, []byte("fixture private key"), keys, quic.CredentialBundle{}, handoff); err == nil {
				t.Fatal("failed transaction reported success")
			}
			s, err := b.store.Load(context.Background())
			if err != nil || len(s.Links) != 0 || len(s.QUICCrashOperations) != 1 || s.QUICCrashOperations[0].Managed == nil {
				t.Fatalf("uncertain operation lost quarantine: %v", err)
			}
			if stage == "attest" && b.rollbackCount != 1 {
				t.Fatal("known owned effect not rolled back within retained scope")
			}
			if stage == "uncertain-apply" && (b.rollbackCount != 0 || b.owners[link.ID].index == 0) {
				t.Fatal("uncertain effect was destroyed")
			}
			if stage != "attest" && stage != "uncertain-apply" && b.applyCount != 0 {
				t.Fatal("pre-effect failure reached Apply")
			}
			calls := b.applyCount
			if _, err := e.Ensure(context.Background(), link); err == nil || b.applyCount != calls {
				t.Fatal("quarantined initial journal was replayed")
			}
		})
	}
}

type quicUncertainCommitStore struct {
	*state.FileStore
	fail bool
}

func (s *quicUncertainCommitStore) Update(ctx context.Context, fn func(*state.Snapshot) error) error {
	if err := s.FileStore.Update(ctx, fn); err != nil {
		return err
	}
	current, err := s.FileStore.Load(ctx)
	if err != nil {
		return err
	}
	if s.fail && len(current.Links) > 0 {
		s.fail = false
		return &state.PublicationError{Cause: errors.New("injected post-publication fsync failure")}
	}
	return nil
}

func TestManagedQUICVisibleUnconfirmedPublicationPreservesHost(t *testing.T) {
	e, b, link := managedQUICEngineFixture(t)
	e.store = &quicUncertainCommitStore{FileStore: b.store, fail: true}
	_, err := e.EnsureWithQUICCredential(context.Background(), link, []byte("fixture private key"), managedQUICKeyStore{b: b}, quic.CredentialBundle{}, nil)
	evidence := stlerr.EvidenceOf(err)
	if err == nil || evidence == nil || evidence.DesiredState != "visible_unconfirmed" || b.rollbackCount != 0 || b.owners[link.ID].index == 0 || !b.closedWithOwner {
		t.Fatalf("publication uncertainty destroyed host or lost evidence: %v %+v", err, evidence)
	}
	s, _ := b.store.Load(context.Background())
	if len(s.Links) != 1 || len(s.QUICCrashOperations) != 0 {
		t.Fatal("published transaction was not retained")
	}
}

func TestManagedQUICMissingOriginalRequiresTrustedNewKernel(t *testing.T) {
	for _, mode := range []string{domain.QUICObfuscationPlain, domain.QUICObfuscationSalamander} {
		name := mode
		if name == "" {
			name = "plain"
		}
		t.Run(name, func(t *testing.T) { runManagedQUICMissingOriginalRequiresTrustedNewKernel(t, mode) })
	}
}

func runManagedQUICMissingOriginalRequiresTrustedNewKernel(t *testing.T, mode string) {
	e, b, link := managedQUICEngineFixtureWithObfuscation(t, mode)
	createManagedQUIC(t, e, b, link)
	before, _ := b.store.Load(context.Background())
	prior, _ := before.Find(link.ID)
	delete(b.owners, link.ID)
	calls := b.applyCount
	for _, operation := range []func() error{
		func() error { _, err := e.Ensure(context.Background(), link); return err },
		func() error { _, err := e.RestoreAll(context.Background()); return err },
		func() error { _, err := e.Remove(context.Background(), link.ID); return err },
	} {
		if err := operation(); err == nil {
			t.Fatal("same-boot absent original granted recreation or retirement")
		}
	}
	after, _ := b.store.Load(context.Background())
	if !reflect.DeepEqual(before, after) || b.applyCount != calls {
		t.Fatal("missing same-kernel original altered owner or journal")
	}
	b.boot = testWSSBootAfter
	if _, err := e.RestoreAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	restored, _ := b.store.Load(context.Background())
	current, _ := restored.Find(link.ID)
	if current.QUICGeneration.KernelBootID != testWSSBootAfter || current.QUICGeneration.WGIfIndex == prior.QUICGeneration.WGIfIndex || current.QUICGeneration.MaterialNonce != prior.QUICGeneration.MaterialNonce || current.QUICGeneration.Files != prior.QUICGeneration.Files {
		t.Fatal("trusted new-generation restore replaced credentials or reused stale host identity")
	}
	if _, err := e.Remove(context.Background(), link.ID); err != nil {
		t.Fatal(err)
	}
	removed, _ := b.store.Load(context.Background())
	receipt, ok := removed.FindRemovalReceipt(link.ID)
	if !ok || receipt.QUICOriginalTermination != state.QUICOriginalExactIfIndexDeleted || !receipt.Retired || len(removed.QUICCrashOperations) != 0 {
		t.Fatal("managed Remove did not atomically publish/consume exact receipt")
	}
}

func TestManagedQUICCancellationBeforeJournalHasNoPrivateOrHostEffect(t *testing.T) {
	e, b, link := managedQUICEngineFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.EnsureWithQUICCredential(ctx, link, []byte("fixture private key"), managedQUICKeyStore{b: b}, quic.CredentialBundle{}, nil); err == nil {
		t.Fatal("canceled create accepted")
	}
	s, err := b.store.Load(context.Background())
	if err != nil || len(s.QUICCrashOperations) != 0 || b.applyCount != 0 || len(b.events) != 0 {
		t.Fatal("canceled preflight had effects")
	}
}

func TestManagedQUICRepeatedImportCannotIgnoreDifferentPrivateKey(t *testing.T) {
	e, b, link := managedQUICEngineFixture(t)
	createManagedQUIC(t, e, b, link)
	before, _ := b.store.Load(context.Background())
	calls := b.applyCount
	_, err := e.EnsureWithQUICCredential(context.Background(), link, []byte("wrong receiver credential"), managedQUICKeyStore{b: b}, quic.CredentialBundle{}, nil)
	if err == nil {
		t.Fatal("repeat import ignored a different private WireGuard credential")
	}
	after, _ := b.store.Load(context.Background())
	if !reflect.DeepEqual(before, after) || b.applyCount != calls {
		t.Fatal("bad repeat credential mutated committed owner")
	}
}

func TestManagedQUICRetainedActivationAndRecovery(t *testing.T) {
	ctx := context.Background()
	e, b, link := managedQUICEngineFixture(t)
	createManagedQUIC(t, e, b, link)
	snapshot, _ := b.store.Load(ctx)
	original, _ := snapshot.Find(link.ID)
	activate := func(action string) (Result, error) {
		return e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: action})
	}
	check := func(paused bool) {
		t.Helper()
		snap, err := b.store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := snap.Find(link.ID)
		_, pending := snap.FindQUICCrashOperation(link.ID)
		if !ok || pending || r.Paused != paused || r.QUICGeneration != original.QUICGeneration || b.owners[link.ID].down != paused {
			t.Fatalf("retained identity or saved lifecycle changed: paused=%t pending=%t", r.Paused, pending)
		}
	}
	if _, err := activate("pause"); err != nil {
		t.Fatal(err)
	}
	check(true)
	count := b.applyCount
	if _, err := activate("pause"); err != nil || b.applyCount != count {
		t.Fatalf("idempotent pause: %v", err)
	}
	if _, err := activate("restart"); err == nil {
		t.Fatal("paused restart admitted")
	}
	b.uncertainApply = true
	if _, err := activate("resume"); err == nil || stlerr.Public(err).ReasonCode != "quic_activation_recovery_required" {
		t.Fatalf("missing recovery guidance: %v", err)
	}
	b.uncertainApply = false
	snap, _ := b.store.Load(ctx)
	op, ok := snap.FindQUICCrashOperation(link.ID)
	if !ok || !op.Managed.RetainedActivation || !op.Managed.PriorPaused {
		t.Fatal("original paused journal missing")
	}
	if _, err := e.ReconcileQUICOriginal(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
	check(true)
	if _, err := activate("resume"); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, err := activate("restart"); err != nil {
		t.Fatal(err)
	}
	check(false)
	b.uncertainApply = true
	if _, err := activate("pause"); err == nil {
		t.Fatal("uncertain pause reported success")
	}
	b.uncertainApply = false
	if _, err := e.ReconcileQUICOriginal(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestManagedQUICRetainedJournalPublicationUncertain(t *testing.T) {
	ctx := context.Background()
	e, b, link := managedQUICEngineFixture(t)
	createManagedQUIC(t, e, b, link)
	before, _ := b.store.Load(ctx)
	original, _ := before.Find(link.ID)
	calls := b.applyCount
	e.store = &quicUncertainCommitStore{FileStore: b.store, fail: true}
	_, err := e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"})
	if err == nil || stlerr.Public(err).ReasonCode != "quic_activation_recovery_required" || calls != b.applyCount {
		t.Fatalf("uncertain preparation crossed Apply or lost recovery guidance: %v", err)
	}
	after, _ := b.store.Load(ctx)
	owner, _ := after.Find(link.ID)
	op, ok := after.FindQUICCrashOperation(link.ID)
	if !sameQUICRecord(original, owner) || !ok || !op.Managed.RetainedActivation || op.Managed.PriorPaused {
		t.Fatal("uncertain publication failed to preserve exact owner and journal")
	}
	if _, err := e.ReconcileQUICOriginal(ctx, link.ID); err != nil {
		t.Fatal(err)
	}
}

func TestManagedQUICPauseAfterVerifiedKernelExtinction(t *testing.T) {
	ctx := context.Background()
	e, b, link := managedQUICEngineFixture(t)
	createManagedQUIC(t, e, b, link)
	before, _ := b.store.Load(ctx)
	original, _ := before.Find(link.ID)
	delete(b.owners, link.ID)
	b.boot = testWSSBootAfter
	calls := b.applyCount
	if _, err := e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RestoreAll(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := b.store.Load(ctx)
	owner, ok := after.Find(link.ID)
	if !ok || !owner.Paused || owner.QUICGeneration != original.QUICGeneration || b.applyCount != calls || len(after.QUICCrashOperations) != 0 {
		t.Fatal("absent original was created or its prior generation altered")
	}
	if _, err := e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "resume"}); err != nil {
		t.Fatal(err)
	}
}

// Restore sees the initial paused owner, then a normal lifecycle operation
// publishes its exact journal before Restore takes the Link lock.
func TestRestoreRefreshesPausedQUICRecoveryJournal(t *testing.T) {
	for _, tc := range []struct {
		name, action, operation string
		coldBoot, retained      bool
	}{
		{name: "remove", action: "remove", operation: "remove"},
		{name: "cold_boot_resume", action: "resume", operation: "ensure", coldBoot: true},
		{name: "retained_resume", action: "resume", operation: "ensure", retained: true},
		{name: "healthy_paused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			e, b, link := managedQUICEngineFixture(t)
			createManagedQUIC(t, e, b, link)
			if _, err := e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: "pause"}); err != nil {
				t.Fatal(err)
			}
			siblingBackend := newFakeBackend()
			registry, err := backend.NewRegistry(b, siblingBackend)
			if err != nil {
				t.Fatal(err)
			}
			e.backends = registry
			sibling := linkFor(t, "quic-restore-sibling", "10.96.21.0/31", "10.96.21.1/31")
			// Ensure the affected Link precedes the sibling so a batch halt
			// could not pass the sibling progress assertion.
			sibling.ID = domain.LinkID("lnk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
			if _, err := e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			delete(siblingBackend.present, sibling.ID)
			siblingCalls := siblingBackend.applyCount
			initial, err := b.store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			prior, found := initial.Find(link.ID)
			if !found || !prior.Paused || len(initial.QUICCrashOperations) != 0 {
				t.Fatal("invalid initial paused fixture")
			}

			var pending state.Snapshot
			var events, applies int
			var observed managedQUICObservation
			restorer := *e
			hook := &restoreSnapshotHookStore{Store: b.store}
			hook.onInitialSnapshot = func() {
				if tc.action != "" {
					if tc.coldBoot {
						delete(b.owners, link.ID)
						b.boot = testWSSBootAfter
					}
					beforeApply := b.applyCount
					b.uncertainApply = true
					var interrupted error
					if tc.action == "remove" {
						_, interrupted = e.Remove(ctx, link.ID)
					} else {
						_, interrupted = e.ActivateSaved(ctx, link.ID, ActivationRequest{Action: tc.action})
					}
					b.uncertainApply = false
					if interrupted == nil || b.applyCount != beforeApply+1 {
						t.Fatalf("fixture did not interrupt a canonical Apply: %v", interrupted)
					}
				}
				pending, err = b.store.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				owner, ok := pending.Find(link.ID)
				op, journal := pending.FindQUICCrashOperation(link.ID)
				if !ok || !reflect.DeepEqual(prior, owner) || journal != (tc.action != "") ||
					journal && (op.Managed == nil || op.Managed.Operation != tc.operation ||
						op.Managed.RetainedActivation != tc.retained || !op.Managed.PriorPaused ||
						op.Managed.OriginalGeneration != prior.QUICGeneration) {
					t.Fatal("concurrent action did not preserve paused owner and exact pending intent")
				}
				events, applies, observed = len(b.events), b.applyCount, b.owners[link.ID]
			}
			restorer.store = hook
			results, restoreErr := restorer.RestoreAll(ctx)
			if tc.action == "" {
				if restoreErr != nil {
					t.Fatalf("healthy paused Link failed restore: %v", restoreErr)
				}
			} else {
				var failure *stlerr.Error
				if stlerr.CodeOf(restoreErr) != stlerr.CodeApply ||
					!errors.As(errors.Unwrap(restoreErr), &failure) ||
					failure.Code != stlerr.CodeConflict || failure.ObjectID != string(link.ID) {
					t.Errorf("RestoreAll concealed the refreshed QUIC journal: %v", restoreErr)
				} else if tc.retained {
					want := QUICActivationRecoveryRequired(pending, link.ID, "restore")
					if want == nil || failure.ReasonCode != want.ReasonCode || failure.NextStep != want.NextStep {
						t.Errorf("retained recovery guidance changed: %v", failure)
					}
				} else if failure.Detail != "unresolved QUIC pre-effect journal blocks automatic Link replay" {
					t.Errorf("non-retained journal conflict changed: %v", failure)
				}
			}
			if !hook.fired.Load() || len(results) != 1 || results[0].LinkID != sibling.ID ||
				siblingBackend.applyCount != siblingCalls+1 {
				t.Errorf("independent sibling was not restored: results=%+v err=%v", results, restoreErr)
			}
			after, err := b.store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			owner, ok := after.Find(link.ID)
			_, removed := after.FindRemovalReceipt(link.ID)
			if !ok || !reflect.DeepEqual(prior, owner) ||
				!reflect.DeepEqual(pending.QUICCrashOperations, after.QUICCrashOperations) ||
				removed || e.quicRetirement.(*managedQUICRetirement).calls != 0 ||
				len(b.events) != events || b.applyCount != applies || !reflect.DeepEqual(observed, b.owners[link.ID]) {
				t.Fatal("RestoreAll replayed or retired a paused original or changed its journal")
			}
		})
	}
}

func TestManagedQUICTuningPreservesExactGenerationAndScope(t *testing.T) {
	ctx := t.Context()
	e, b, l := managedQUICEngineFixture(t)
	createManagedQUIC(t, e, b, l)
	original, _ := b.store.Load(ctx)
	prior, _ := original.Find(l.ID)
	index := prior.QUICGeneration.WGIfIndex
	value := uint32(1000)
	writes := 0
	failWrite := false
	e.SetQueueIO(linktuning.QueueIO{
		Read: func(_ context.Context, i int) (uint32, error) {
			if !b.active || i != b.owners[l.ID].index {
				return 0, fmt.Errorf("queue read outside exact original scope")
			}
			return value, nil
		},
		Write: func(_ context.Context, i int, n uint32) error {
			if !b.active || i != b.owners[l.ID].index {
				return fmt.Errorf("queue write outside exact original scope")
			}
			writes++
			value = n
			if failWrite {
				failWrite = false
				return fmt.Errorf("failed ACK after effect")
			}
			return nil
		},
	})
	count := b.applyCount
	check := func(policy domain.TXQueuePolicy, paused bool, originalIndex int) {
		t.Helper()
		s, err := b.store.Load(ctx)
		r, ok := s.Find(l.ID)
		if err != nil || !ok || len(s.QUICCrashOperations) != 0 || r.Desired.TXQueue != policy ||
			r.Paused != paused || !r.Desired.SameExceptTXQueue(l) || r.QUICGeneration.WGIfIndex != originalIndex ||
			r.QUICGeneration.Files != prior.QUICGeneration.Files ||
			r.QUICGeneration.OriginNonce != prior.QUICGeneration.OriginNonce ||
			r.QUICGeneration.MaterialNonce != prior.QUICGeneration.MaterialNonce || b.active {
			t.Fatalf("lost original protected generation, desired intent or scope: err=%v paused=%t index=%d", err, r.Paused, r.QUICGeneration.WGIfIndex)
		}
	}
	policy := domain.TXQueuePolicy{Managed: true, Packets: 0}
	edit := func(p domain.TXQueuePolicy) (Result, error) { return e.SetTXQueue(ctx, l.ID, p, ActivationRequest{}) }
	if r, err := edit(policy); err != nil || !r.Changed || !r.DesiredChanged || writes != 1 || value != 0 || b.applyCount != count {
		t.Fatalf("in-place edit: %+v %v", r, err)
	}
	check(policy, false, index)
	d, err := e.InspectQUIC(ctx, l.ID)
	if err != nil || d.ObservedTXQueue == nil || *d.ObservedTXQueue != 0 || b.active {
		t.Fatalf("explicit zero readback not scoped: %+v %v", d, err)
	}
	if r, err := edit(policy); err != nil || r.Changed || r.DesiredChanged || writes != 1 {
		t.Fatalf("no-op: %+v %v", r, err)
	}
	failWrite = true
	if _, err := edit(domain.TXQueuePolicy{Managed: true, Packets: 77}); err == nil || value != 0 {
		t.Fatalf("ACK failure not compensated: %v", err)
	}
	check(policy, false, index)
	if _, err := e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	policy.Packets = 200
	count = b.applyCount
	if _, err := edit(policy); err != nil || value != 200 || b.applyCount != count {
		t.Fatalf("paused retained edit: %v", err)
	}
	check(policy, true, index)
	if _, err := e.ActivateSaved(ctx, l.ID, ActivationRequest{Action: "resume"}); err != nil {
		t.Fatal(err)
	}
	check(policy, false, index)
	delete(b.owners, l.ID)
	b.boot = testWSSBootAfter
	value = 1000
	if _, err := e.RestoreAll(ctx); err != nil || value != 200 {
		t.Fatalf("restore did not apply committed queue: %v", err)
	}
	newIndex := b.owners[l.ID].index
	if newIndex == index {
		t.Fatal("fixture did not recreate")
	}
	check(policy, false, newIndex)
}

func TestManagedQUICColdVacantRemoveDoesNotNeedLaunchExecutable(t *testing.T) {
	e, b, link := managedQUICEngineFixture(t)
	createManagedQUIC(t, e, b, link)
	b.beginError = true
	delete(b.owners, link.ID)
	ctx := context.Background()
	if _, err := e.Remove(ctx, link.ID); err == nil {
		t.Fatal("same boot missing original accepted")
	}
	b.boot = testWSSBootAfter
	before := b.applyCount
	result, err := e.Remove(ctx, link.ID)
	if err != nil || result.Changed || !result.Removed || b.applyCount != before {
		t.Fatalf("cold no-effect removal: %+v %v", result, err)
	}
	s, err := b.store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := s.FindRemovalReceipt(link.ID)
	if !ok || !r.Retired || r.QUICOriginalTermination != state.QUICOriginalKernelGenerationExtinct || len(s.Links) != 0 || len(s.QUICCrashOperations) != 0 {
		t.Fatal("cold removal did not publish exact receipt")
	}
}
