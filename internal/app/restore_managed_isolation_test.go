package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/quic"
	"github.com/ach1992/simple-tun-link/internal/carrier/wss"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type failedManagedWSS struct{ *crashWSSBackend }

func (b failedManagedWSS) Apply(ctx context.Context, req backend.Request, obs backend.Observation, plan backend.Plan) (backend.Rollback, error) {
	_, err := b.crashWSSBackend.Apply(ctx, req, obs, plan)
	if err != nil {
		return nil, err
	}
	return nil, backend.ErrIndeterminateHostEffect
}

type failedManagedIPsec struct {
	*ipsecGenerationFixture
	shared bool
}

func (b failedManagedIPsec) Apply(ctx context.Context, req backend.Request, obs backend.Observation, plan backend.Plan) (backend.Rollback, error) {
	if b.shared {
		// Wrong adjacent phase after real preparation: the canonical
		// callback detects a shared journal publication failure.
		err := b.e.advanceIPsecXFRMPhase(ctx, b.profile, state.IPsecXFRMIssuingCreate, state.IPsecXFRMIndexed, 42)
		if err == nil {
			return nil, errors.New("fixture failed to detect invalid journal transition")
		}
		return nil, err
	}
	_, err := b.ipsecGenerationFixture.Apply(ctx, req, obs, plan)
	if err != nil {
		return nil, err
	}
	return nil, backend.ErrIndeterminateHostEffect
}

func TestRestoreManagedReservationsIsolateOnlyProvenLocalFailure(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque", "ipsec", "ipsec_shared"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			var e *Engine
			var store *state.FileStore
			var link domain.Link
			var impl backend.Backend
			var pending func(state.Snapshot) bool
			switch mode {
			case "wss":
				root := t.TempDir()
				h := &crashWSSBackend{fakeBackend: newFakeBackend()}
				e, store = restartedWSSRecoveryEngine(t, root, h, testWSSBootBefore)
				link = journalTestLink(t)
				if _, err := e.Ensure(ctx, link); err != nil {
					t.Fatal(err)
				}
				delete(h.present, link.ID)
				e, _ = restartedWSSRecoveryEngine(t, root, h, testWSSBootAfter)
				impl = failedManagedWSS{h}
				pending = func(s state.Snapshot) bool {
					op, ok := s.FindWSSCrashOperation(link.ID)
					return ok && op.HadCommittedLink && op.Intent == link
				}
			case "quic":
				var h *managedQUICBackend
				e, h, link = managedQUICEngineFixture(t)
				store = h.store
				createManagedQUIC(t, e, h, link)
				delete(h.owners, link.ID)
				h.boot = testWSSBootAfter
				h.uncertainApply = true
				impl = h
				pending = func(s state.Snapshot) bool {
					op, ok := s.FindQUICCrashOperation(link.ID)
					return ok && op.Managed != nil && op.Managed.HadCommittedLink && op.Managed.Intent == link
				}
			case "masque":
				h := &managedMASQUEFakeHost{}
				e, store = testMASQUEEngine(t, t.TempDir(), h, &managedMASQUERetirer{})
				link = testMASQUEDesired()
				if _, err := e.EnsureWithMASQUEProvision(ctx, link, func() error { return nil }, nil); err != nil {
					t.Fatal(err)
				}
				h.value = masque.HostObservation{}
				h.failStart = true
				impl, _ = e.backends.Get(domain.BackendMASQUE)
				pending = func(s state.Snapshot) bool {
					op, ok := s.FindMASQUEOperation(link.ID)
					return ok && op.HadCommittedLink && op.Intent == link
				}
			case "ipsec", "ipsec_shared":
				var h *ipsecGenerationFixture
				h, store, link = newIPsecGenerationFixture(t, false, true, domain.MTUPolicy{})
				e = h.e
				impl = failedManagedIPsec{h, mode == "ipsec_shared"}
				pending = func(s state.Snapshot) bool {
					op, ok := s.FindIPsecReapplyOperation(link.ID)
					x, xok := s.FindIPsecXFRMOperation(link.ID)
					return ok && xok && op.Intent == link && x.Intent == link
				}
			}
			siblingBackend := newFakeBackend()
			registry, err := backend.NewRegistry(impl, siblingBackend)
			if err != nil {
				t.Fatal(err)
			}
			e.backends = registry
			sibling := linkFor(t, "restore-sibling", "10.89.250.0/31", "10.89.250.1/31")
			sibling.ID = domain.LinkID("lnk_" + strings.Repeat("f", 32))
			if _, err = e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			delete(siblingBackend.present, sibling.ID)
			siblingBackend.applyCount = 0
			before := mustState(t, store)
			results, err := e.RestoreAll(ctx)
			if mode == "ipsec_shared" {
				if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || siblingBackend.applyCount != 0 {
					t.Fatalf("shared error did not halt: %+v %v", results, err)
				}
			} else if stlerr.CodeOf(err) != stlerr.CodeApply || len(results) != 1 || results[0].LinkID != sibling.ID || siblingBackend.applyCount != 1 {
				t.Fatalf("reserved failure did not isolate: %+v %v (applied %d)", results, err, siblingBackend.applyCount)
			}
			after := mustState(t, store)
			old, _ := before.Find(link.ID)
			current, _ := after.Find(link.ID)
			if !reflect.DeepEqual(old, current) || !pending(after) {
				t.Fatal("failed managed restore changed original owner or lost reservation")
			}
			if mode != "ipsec_shared" {
				results, err = e.RestoreAll(ctx)
				if err == nil || len(results) != 1 || results[0].LinkID != sibling.ID || !pending(mustState(t, store)) {
					t.Fatalf("unresolved original replayed or sibling blocked: %+v %v", results, err)
				}
			}
		})
	}
}

type failedCaptureWSS struct {
	fakeWSSIssuance
	failure error
}

func (f failedCaptureWSS) CaptureIdentity(context.Context, domain.Link) (state.WSSFileIdentity, error) {
	return state.WSSFileIdentity{}, f.failure
}

func TestRestoreManagedMaterialRejectionIsScopedOnlyBeforeEffects(t *testing.T) {
	for _, mode := range []string{"wss_selected", "wss_shared", "quic_selected", "quic_shared"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			var e *Engine
			var store *state.FileStore
			var link domain.Link
			var impl backend.Backend
			selected := strings.HasSuffix(mode, "selected")
			var failure error = errors.New("shared protected root unavailable")
			if selected {
				failure = stlerr.New(stlerr.CodeConflict, "identity", "", "", "selected original credential missing")
			}
			if strings.HasPrefix(mode, "wss") {
				root := t.TempDir()
				h := &crashWSSBackend{fakeBackend: newFakeBackend()}
				e, store = restartedWSSRecoveryEngine(t, root, h, testWSSBootBefore)
				link = journalTestLink(t)
				if _, err := e.Ensure(ctx, link); err != nil {
					t.Fatal(err)
				}
				delete(h.present, link.ID)
				e, _ = restartedWSSRecoveryEngine(t, root, h, testWSSBootAfter)
				e.SetWSSRetirementStore(failedCaptureWSS{failure: failure})
				impl = h
			} else {
				var h *managedQUICBackend
				e, h, link = managedQUICEngineFixture(t)
				store = h.store
				createManagedQUIC(t, e, h, link)
				delete(h.owners, link.ID)
				h.boot = testWSSBootAfter
				e.quicInspectGeneration = func(string, quic.Plan, uint16, string, string, quic.HelperConfigIdentity) (quic.HelperConfigIdentity, error) {
					return quic.HelperConfigIdentity{}, failure
				}
				impl = h
			}
			siblingBackend := newFakeBackend()
			reg, err := backend.NewRegistry(impl, siblingBackend)
			if err != nil {
				t.Fatal(err)
			}
			e.backends = reg
			sibling := linkFor(t, "credential-sibling", "10.89.251.0/31", "10.89.251.1/31")
			sibling.ID = domain.LinkID("lnk_" + strings.Repeat("f", 32))
			if _, err := e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			delete(siblingBackend.present, sibling.ID)
			siblingBackend.applyCount = 0
			before := mustState(t, store)
			for range 2 {
				results, err := e.RestoreAll(ctx)
				if selected {
					if stlerr.CodeOf(err) != stlerr.CodeApply || len(results) != 1 || results[0].LinkID != sibling.ID {
						t.Fatalf("selected pre-effect failure blocked sibling: %v %v", results, err)
					}
				} else if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || siblingBackend.applyCount != 0 {
					t.Fatalf("shared failure bypassed stop: %v %v", results, err)
				}
				after := mustState(t, store)
				old, _ := before.Find(link.ID)
				got, _ := after.Find(link.ID)
				if !reflect.DeepEqual(old, got) || len(after.WSSCrashOperations) != 0 || len(after.QUICCrashOperations) != 0 {
					t.Fatal("pre-effect rejection changed original intent or created journal")
				}
			}
		})
	}
}

// Execute the real WSS Host.Preflight semantic credential path before the
// Engine's later issuance fingerprint capture. Host inventory/effects are
// controlled fixtures; actual private directories and credential reads are not.
type semanticWSSAdmission struct {
	*crashWSSBackend
	host wss.Host
}

func (b semanticWSSAdmission) Validate(ctx context.Context, req backend.Request, _ backend.Observation, _ backend.Plan) error {
	return b.host.Preflight(ctx, req.Link, false)
}

func TestRestoreWSSProductionPreflightFailureScope(t *testing.T) {
	for _, mode := range []string{"shared_missing", "shared_untrusted", "selected_missing", "selected_invalid", "shared_executable"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			h := &crashWSSBackend{fakeBackend: newFakeBackend()}
			e, store := restartedWSSRecoveryEngine(t, root, h, testWSSBootBefore)
			link := journalTestLink(t)
			if _, err := e.Ensure(ctx, link); err != nil {
				t.Fatal(err)
			}
			listen, dial, err := wss.GeneratePair(link.ID, link.Underlay.Local.String())
			if err != nil {
				t.Fatal(err)
			}
			defer listen.Clear()
			defer dial.Clear()
			if err := wss.Stage(root, link, listen); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(root, "credentials", "wss")
			selected := filepath.Join(parent, string(link.ID))
			switch mode {
			case "shared_missing":
				err = os.Rename(parent, parent+"-retained")
			case "shared_untrusted":
				err = os.Chmod(parent, 0755)
			case "selected_missing":
				err = os.Rename(selected, selected+"-retained")
			case "selected_invalid":
				err = os.WriteFile(filepath.Join(selected, "server-cert.pem"), []byte("invalid fixture certificate"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			delete(h.present, link.ID)
			e, _ = restartedWSSRecoveryEngine(t, root, h, testWSSBootAfter)
			siblingBackend := newFakeBackend()
			impl := semanticWSSAdmission{h, wss.Host{StateRoot: root, Binary: filepath.Join(root, "missing-approved-helper")}}
			reg, err := backend.NewRegistry(impl, siblingBackend)
			if err != nil {
				t.Fatal(err)
			}
			e.backends = reg
			sibling := linkFor(t, "wss-preflight-sibling", "10.89.252.0/31", "10.89.252.1/31")
			sibling.ID = domain.LinkID("lnk_" + strings.Repeat("f", 32))
			if _, err := e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			delete(siblingBackend.present, sibling.ID)
			siblingBackend.applyCount = 0
			before := mustState(t, store)
			for range 2 {
				results, err := e.RestoreAll(ctx)
				if strings.HasPrefix(mode, "selected") {
					if stlerr.CodeOf(err) != stlerr.CodeApply || len(results) != 1 || results[0].LinkID != sibling.ID {
						t.Fatalf("selected preflight blocked sibling: %v %v", results, err)
					}
				} else if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || siblingBackend.applyCount != 0 {
					t.Fatalf("shared preflight allowed subsequent host effects: %v %v", results, err)
				}
				after := mustState(t, store)
				old, _ := before.Find(link.ID)
				got, _ := after.Find(link.ID)
				if !reflect.DeepEqual(old, got) || len(after.WSSCrashOperations) != 0 {
					t.Fatal("preflight changed original committed intent or prepared a journal")
				}
			}
		})
	}
}

type failedQUICRetainedBegin struct {
	*managedQUICBackend
	failure error
}

func (b failedQUICRetainedBegin) BeginQUIC(context.Context, domain.Link, *state.QUICGeneration) (context.Context, func() error, error) {
	return nil, nil, b.failure
}

func TestRestoreQUICLateRetainedAdmissionPreservesSharedScope(t *testing.T) {
	for _, mode := range []string{"state", "parent", "selected"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			e, h, link := managedQUICEngineFixture(t)
			createManagedQUIC(t, e, h, link)
			delete(h.owners, link.ID)
			h.boot = testWSSBootAfter
			code := stlerr.CodeState
			if mode == "selected" {
				code = stlerr.CodeConflict
			}
			rootCause := errors.New("fixture admission diagnostic")
			failure := stlerr.Wrap(stlerr.CodeInspect, "quic_begin", string(link.ID), "wireguard-quic", "retained admission failed",
				stlerr.Wrap(code, "quic_identity", string(link.ID), "wireguard-quic", "original admission rejected", rootCause))
			siblingBackend := newFakeBackend()
			reg, err := backend.NewRegistry(failedQUICRetainedBegin{h, failure}, siblingBackend)
			if err != nil {
				t.Fatal(err)
			}
			e.backends = reg
			sibling := linkFor(t, "quic-late-sibling", "10.89.253.0/31", "10.89.253.1/31")
			sibling.ID = domain.LinkID("lnk_" + strings.Repeat("f", 32))
			if _, err := e.Ensure(ctx, sibling); err != nil {
				t.Fatal(err)
			}
			delete(siblingBackend.present, sibling.ID)
			siblingBackend.applyCount = 0
			before := mustState(t, h.store)
			applies := h.applyCount
			results, err := e.RestoreAll(ctx)
			if mode == "selected" {
				if stlerr.CodeOf(err) != stlerr.CodeApply || len(results) != 1 || results[0].LinkID != sibling.ID {
					t.Fatalf("selected retained rejection blocked sibling: %v %v", results, err)
				}
			} else if stlerr.CodeOf(err) != stlerr.CodeState || len(results) != 0 || siblingBackend.applyCount != 0 {
				t.Fatalf("shared retained failure allowed sibling: %v %v", results, err)
			}
			if !errors.Is(err, rootCause) {
				t.Fatal("nested admission cause lost", err)
			}
			after := mustState(t, h.store)
			old, _ := before.Find(link.ID)
			got, _ := after.Find(link.ID)
			op, pending := after.FindQUICCrashOperation(link.ID)
			if !reflect.DeepEqual(old, got) || !pending || !op.Managed.HadCommittedLink || op.Managed.OriginalGeneration != old.QUICGeneration || h.applyCount != applies {
				t.Fatal("late rejection discarded original or journal, or applied host effects")
			}
		})
	}
}
