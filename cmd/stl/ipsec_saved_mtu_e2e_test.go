package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strconv"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const ipsecSavedMTUFinal = 1320

// Called only through the existing disconnected cross-backend CLI fixture.
// The test deliberately removes only its fresh, not-yet-negotiated target's
// scoped resources to simulate ordinary local drift. No global daemon reload,
// key replacement or manipulation of the live sibling Links is needed.
func testIPsecSavedMTULifecycle(ctx context.Context, t *testing.T, opts *runtimeOptions, impl *ipsec.OperationalBackend, keys *ipsec.PSKStore, writer ipsec.ScopedWriter, link domain.Link) {
	t.Helper()
	store := state.NewFileStore(opts.stateRoot)
	want, err := store.Load(ctx)
	if err != nil || len(want.Links) != 6 {
		t.Fatal("six committed fixture Links required")
	}
	record, ok := want.Find(link.ID)
	if !ok {
		t.Fatal("target Link is not committed")
	}
	link = record.Desired
	profile, err := ipsec.NewProfile(link)
	if err != nil {
		t.Fatal("invalid target profile")
	}
	digests := map[domain.LinkID]string{}
	for _, r := range want.Links {
		if r.Desired.Backend == domain.BackendIPsec {
			digest, err := keys.Digest(r.Desired.ID)
			if err != nil {
				t.Fatal("protected fixture PSK unavailable")
			}
			digests[r.Desired.ID] = digest
		}
	}
	if len(digests) != 2 {
		t.Fatal("both target and IPsec sibling required")
	}
	assertState := func() {
		t.Helper()
		got, err := store.Load(ctx)
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatal("committed state or transaction journals changed unexpectedly")
		}
		for id, expected := range digests {
			digest, err := keys.Digest(id)
			if err != nil || digest != expected {
				t.Fatal("original protected credential changed")
			}
		}
	}
	device := func(mtu int) int {
		t.Helper()
		d, err := impl.DiagnosticState(ctx, link)
		if err != nil || !d.ConnectionConfigured || d.SecurityAssociationPresent {
			t.Fatal("fixture requires verified local resources and no negotiated target SA")
		}
		iface, err := net.InterfaceByName(profile.InterfaceName)
		if err != nil || iface.Index != d.IfIndex || (mtu > 0 && iface.MTU != mtu) {
			t.Fatal("owned interface identity or actual MTU differs")
		}
		return iface.Index
	}
	id := string(link.ID)
	run := func(args ...string) (int, []byte) {
		t.Helper()
		var out, errs bytes.Buffer
		code := runWithRuntimeInput(append([]string{"link"}, args...), bytes.NewReader(nil), &out, &errs, opts)
		return code, out.Bytes()
	}
	set := func(mtu int, desiredChanged, resourceChanged bool) {
		t.Helper()
		code, raw := run("set-mtu", id, strconv.Itoa(mtu), "--confirm", id, "--json")
		var result lifecycleResultResponse
		if code != 0 || json.Unmarshal(raw, &result) != nil || result.Operation != "link_set_mtu" ||
			result.LinkID != link.ID || result.Changed != resourceChanged || result.DesiredChanged == nil ||
			*result.DesiredChanged != desiredChanged || result.Removed {
			t.Fatalf("saved IPsec MTU edit failed: code=%d", code)
		}
		link.MTU = domain.MTUPolicy{Mode: domain.MTUManual, Bytes: mtu}
		next := record
		next.Desired = link
		record = expectProviderPublication(t, record, next, result.ProviderIdentity)
		want.Upsert(record)
		assertState()
		device(mtu)
	}
	deny := func(mtu int) {
		t.Helper()
		code, raw := run("set-mtu", id, strconv.Itoa(mtu), "--confirm", id, "--json")
		var failure lifecycleFailureResponse
		if code != 1 || json.Unmarshal(raw, &failure) != nil || failure.Error == nil ||
			failure.Error.ReasonCode != "ipsec_mtu_repair_required" || failure.PartialResult != nil {
			t.Fatalf("reconstruction did not produce typed repair-first rejection: code=%d", code)
		}
		ev := failure.Error.Evidence
		if ev == nil || ev.HostMutation != "not_attempted" || ev.DesiredState != "no_commit_attempted" ||
			ev.Rollback != "not_required" || ev.CredentialProvision != "" {
			t.Fatal("rejection did not prove pre-effect boundary")
		}
		assertState()
	}
	repair := func() {
		t.Helper()
		code, raw := run("repair", id, "--confirm", id, "--json")
		var result lifecycleResultResponse
		if code != 0 || json.Unmarshal(raw, &result) != nil || result.Operation != "link_repair" ||
			result.LinkID != link.ID || !result.Changed || result.Removed {
			t.Fatalf("repair of committed IPsec intent failed: code=%d", code)
		}
		assertState()
		device(link.MTU.Bytes)
	}
	// Healthy policy edit and repeat: retain the exact kernel object.
	index := device(0)
	first := 1300
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		t.Fatal("fixture device unavailable")
	}
	if iface.MTU == first {
		first = 1290
	}
	set(first, true, true)
	set(first, false, false)
	if device(first) != index {
		t.Fatal("healthy MTU edit replaced the interface")
	}
	// Exercise the same retained interface with the common queue transaction.
	initialQueue, err := linux.ReadLinkTXQueueByIndex(ctx, index)
	if err != nil {
		t.Fatal(err)
	}
	editQueue := func(raw string, p domain.TXQueuePolicy, wantEffective uint32) lifecycleResultResponse {
		t.Helper()
		code, data := run("set-tx-queue", id, raw, "--confirm", id, "--json")
		var result lifecycleResultResponse
		if code != 0 || json.Unmarshal(data, &result) != nil || result.TXQueuePolicy == nil || *result.TXQueuePolicy != p ||
			result.LocalActivation == nil || result.LocalActivation.IfIndex != index {
			t.Fatalf("IPsec queue edit failed code=%d response=%s", code, data)
		}
		link.TXQueue = p
		next := record
		next.Desired = link
		record = expectProviderPublication(t, record, next, result.ProviderIdentity)
		want.Upsert(record)
		assertState()
		got, err := linux.ReadLinkTXQueueByIndex(ctx, index)
		if err != nil || got != wantEffective || device(first) != index {
			t.Fatalf("IPsec queue readback differs: %d %v", got, err)
		}
		return result
	}
	originalQueue := link.TXQueue
	for _, n := range []uint32{0, 257} {
		p := domain.TXQueuePolicy{Managed: true, Packets: n}
		raw := strconv.FormatUint(uint64(n), 10)
		editQueue(raw, p, n)
		if repeat := editQueue(raw, p, n); repeat.Changed || repeat.DesiredChanged == nil || *repeat.DesiredChanged {
			t.Fatal("matching IPsec queue edit changed host")
		}
	}
	editQueue(strconv.FormatUint(uint64(initialQueue), 10), domain.TXQueuePolicy{Managed: true, Packets: initialQueue}, initialQueue)
	if !originalQueue.Managed {
		if result := editQueue("unmanaged", originalQueue, initialQueue); result.Changed {
			t.Fatal("unmanaged IPsec queue reset kernel")
		}
	} else {
		editQueue(strconv.FormatUint(uint64(originalQueue.Packets), 10), originalQueue, originalQueue.Packets)
	}
	t.Log("IPSEC_REAL_LOCAL_QUEUE_ZERO_NOOP_UNMANAGED=PASS")
	// Lost VICI configuration, with the XFRM interface still intact.
	if err := writer.UnloadConnection(ctx, profile); err != nil {
		t.Fatal("fixture connection unload failed")
	}
	if err := writer.UnloadShared(ctx, profile); err != nil {
		t.Fatal("fixture shared-secret unload failed")
	}
	checkVICIVacant := func() {
		t.Helper()
		got, err := writer.Inspect(ctx, profile)
		if err != nil || got.ConnectionNamePresent || got.SecretNamePresent {
			t.Fatal("expected target VICI configuration to remain absent")
		}
		iface, err := net.InterfaceByName(profile.InterfaceName)
		if err != nil || iface.Index != index || iface.MTU != first {
			t.Fatal("VICI rejection changed original interface")
		}
	}
	checkVICIVacant()
	deny(1280)
	checkVICIVacant()
	repair()
	if device(first) != index {
		t.Fatal("VICI-only repair replaced the interface")
	}
	set(1280, true, true)
	// Lost XFRM interface, with exact VICI configuration still present.
	removeDevice := func() {
		t.Helper()
		if err := linux.DeleteLinkByIndex(ctx, device(link.MTU.Bytes)); err != nil {
			t.Fatal("fixture interface removal failed")
		}
		if err := impl.XFRM.RequireVacant(ctx, profile); err != nil {
			t.Fatal("fixture XFRM vacancy not verified")
		}
	}
	removeDevice()
	deny(ipsecSavedMTUFinal)
	if err := impl.XFRM.RequireVacant(ctx, profile); err != nil {
		t.Fatal("rejected edit recreated XFRM resources")
	}
	vici, err := writer.Inspect(ctx, profile)
	if err != nil || !vici.ConnectionNamePresent || !vici.SecretNamePresent {
		t.Fatal("rejected edit disturbed existing VICI configuration")
	}
	repair()
	set(ipsecSavedMTUFinal, true, true)
	// An unchanged policy is exact committed intent and may reconstruct.
	removeDevice()
	set(ipsecSavedMTUFinal, false, true)
	t.Log("IPSEC_SAVED_MTU_REPAIR_LIFECYCLE=PASS")
	// The same not-yet-negotiated Link exercises peer-independent Resume
	// through VICI-only and complete reconstruction; every sibling stays live.
	activation := func(verb, wanted string, changed bool) {
		t.Helper()
		code, raw := run(verb, id, "--confirm", id, "--json")
		var result lifecycleResultResponse
		paused := verb == "pause"
		if code != 0 || json.Unmarshal(raw, &result) != nil || result.Operation != "link_"+verb ||
			result.LinkID != link.ID || result.Changed != changed || result.DesiredChanged == nil ||
			*result.DesiredChanged != (record.Paused != paused) ||
			result.LocalActivation == nil || result.LocalActivation.State != wanted {
			t.Fatalf("IPsec reconstruction activation failed: action=%s code=%d", verb, code)
		}
		next := record
		next.Paused = paused
		record = expectProviderPublication(t, record, next, result.ProviderIdentity)
		want.Upsert(record)
		assertState()
	}
	dropVICI := func() {
		t.Helper()
		if err := writer.UnloadConnection(ctx, profile); err != nil {
			t.Fatal("fixture connection unload failed")
		}
		if err := writer.UnloadShared(ctx, profile); err != nil {
			t.Fatal("fixture shared unload failed")
		}
	}
	index = device(ipsecSavedMTUFinal)
	activation("pause", "down", true)
	dropVICI()
	activation("resume", "up", true)
	if device(ipsecSavedMTUFinal) != index {
		t.Fatal("VICI-only Resume replaced the original XFRM device")
	}
	// Reconstruct missing VICI while the original XFRM remains paused.
	// Inject both a lost administrative ACK and a failure before the final
	// State publication; the durable VICI completion must remain recoverable.
	for _, fault := range []string{"admin-ack", "commit", "visible-publication"} {
		activation("pause", "down", true)
		dropVICI()
		var effects []bool
		originalSetter := impl.SetAdmin
		impl.SetAdmin = func(c context.Context, idx int, up bool) error {
			if idx != index {
				return errors.New("fixture attempted wrong XFRM generation")
			}
			effects = append(effects, up)
			if err := originalSetter(c, idx, up); err != nil {
				return err
			}
			if fault == "admin-ack" && len(effects) == 1 {
				return errors.New("fixture lost administrative acknowledgement")
			}
			return nil
		}
		registry, err := backend.NewRegistry(impl)
		if err != nil {
			t.Fatal(err)
		}
		var transactionStore state.Store = store
		if fault != "admin-ack" {
			transactionStore = &ipsecResumePublicationFault{Store: store, id: link.ID, publish: fault == "visible-publication"}
		}
		engine, err := app.New(registry, transactionStore, state.NewLockManager(opts.stateRoot))
		if err != nil {
			t.Fatal(err)
		}
		engine.SetMTUManager(opts.mtuManager)
		_, resumeErr := engine.ActivateSaved(ctx, link.ID, app.ActivationRequest{Action: "resume"})
		impl.SetAdmin = originalSetter
		ev := stlerr.EvidenceOf(resumeErr)
		if resumeErr == nil || ev == nil || ev.HostMutation == "not_attempted" {
			t.Fatalf("mixed Resume fault lacks post-effect evidence: %s", fault)
		}
		after, err := store.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		op, hasJournal := after.FindIPsecReapplyOperation(link.ID)
		current, found := after.Find(link.ID)
		if !found || current.Desired != link {
			t.Fatal("mixed Resume lost exact intent")
		}
		iface, err := net.InterfaceByName(profile.InterfaceName)
		if err != nil || iface.Index != index || iface.MTU != ipsecSavedMTUFinal {
			t.Fatal("mixed Resume changed original device identity or MTU")
		}
		view, err := writer.Inspect(ctx, profile)
		if err != nil || !view.ConnectionNamePresent || !view.SecretNamePresent {
			t.Fatal("mixed Resume discarded completed scoped VICI effects")
		}
		if fault == "visible-publication" {
			if ev.Stage != "state_commit" || ev.DesiredState != "visible_unconfirmed" ||
				current.Paused || hasJournal || iface.Flags&net.FlagUp == 0 || !reflect.DeepEqual(effects, []bool{true}) {
				t.Fatal("visible State publication was rolled back or reported as prior State")
			}
			next := record
			next.Paused = false
			record = expectProviderPublication(t, record, next, current.ProviderIdentity)
			want.Upsert(record)
			assertState()
			continue
		}
		stage, desired := "apply", "no_commit_attempted"
		if fault == "commit" {
			stage, desired = "state_commit", "prior_verified"
		}
		if ev.Stage != stage || ev.DesiredState != desired ||
			stlerr.Public(resumeErr).ReasonCode != "ipsec_paused_reapply_recovery_required" ||
			!current.Paused || !hasJournal || op.Phase != state.IPsecVICIConnectionSeen ||
			op.RetainedIfIndex != index || op.PausedPSKSHA256 != digests[link.ID] ||
			iface.Flags&net.FlagUp != 0 || !reflect.DeepEqual(effects, []bool{true, false}) {
			t.Fatalf("mixed Resume failure did not retain paused original/recovery proof: %s %+v", fault, ev)
		}
		// An unrelated journal/State mutation must not hide behind recovery.
		wantJournal := want
		wantJournal.IPsecReapplyOperations = append([]state.IPsecReapplyOperation(nil), want.IPsecReapplyOperations...)
		wantJournal.IPsecReapplyOperations = append(wantJournal.IPsecReapplyOperations, op)
		if !reflect.DeepEqual(wantJournal, after) {
			t.Fatal("mixed fault changed sibling State")
		}
		code, raw := run("reconcile-ipsec", id, "--confirm", id, "--json")
		var reconciled lifecycleResultResponse
		if code != 0 || json.Unmarshal(raw, &reconciled) != nil || reconciled.Removed ||
			reconciled.DesiredLifecycle != "paused" || reconciled.LocalActivation == nil ||
			reconciled.LocalActivation.State != "down" || reconciled.LocalActivation.IfIndex != index {
			t.Fatalf("exact paused reapply reconciliation failed: %s code=%d", fault, code)
		}
		assertState()
		code, raw = run("connect-ipsec", id, "--confirm", id, "--json")
		var failure lifecycleFailureResponse
		if code != 1 || json.Unmarshal(raw, &failure) != nil || failure.Error == nil ||
			failure.Error.ReasonCode != "link_paused" || failure.Error.Evidence == nil ||
			failure.Error.Evidence.HostMutation != "not_attempted" {
			t.Fatal("paused Connect lacked a truthful pre-effect CLI denial")
		}
		activation("resume", "up", true)
		if device(ipsecSavedMTUFinal) != index {
			t.Fatal("recovered Resume replaced original XFRM")
		}
	}
	t.Log("IPSEC_PAUSED_MIXED_RECONSTRUCTION_FAILURE_RECOVERY=PASS")
	activation("pause", "down", true)
	if err := linux.DeleteLinkByIndex(ctx, index); err != nil {
		t.Fatal("fixture original XFRM deletion failed")
	}
	dropVICI()
	if err := impl.XFRM.RequireVacant(ctx, profile); err != nil {
		t.Fatal("fixture XFRM vacancy unverified")
	}
	activation("pause", "absent", false)
	activation("resume", "up", true)
	device(ipsecSavedMTUFinal)
	t.Log("IPSEC_PAUSED_VICI_AND_XFRM_RECONSTRUCTION=PASS")
}

// Fault only the final paused-to-active publication after the real journal
// has been prepared and advanced; never suppress earlier durability writes.
type ipsecResumePublicationFault struct {
	state.Store
	id      domain.LinkID
	publish bool
}

func (s *ipsecResumePublicationFault) Update(ctx context.Context, fn func(*state.Snapshot) error) error {
	failed := false
	err := s.Store.Update(ctx, func(snapshot *state.Snapshot) error {
		prior, found := snapshot.Find(s.id)
		_, journal := snapshot.FindIPsecReapplyOperation(s.id)
		if err := fn(snapshot); err != nil {
			return err
		}
		now, exists := snapshot.Find(s.id)
		_, remaining := snapshot.FindIPsecReapplyOperation(s.id)
		if found && prior.Paused && journal && exists && !now.Paused && !remaining {
			failed = true
			if !s.publish {
				return errors.New("fixture final State publication denied")
			}
		}
		return nil
	})
	if failed && s.publish && err == nil {
		return &state.PublicationError{Cause: errors.New("fixture visible publication acknowledgement lost")}
	}
	return err
}
