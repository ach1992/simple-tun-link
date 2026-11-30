package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"reflect"
	"strconv"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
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
		record.Desired = link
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
		record.Paused = paused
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
