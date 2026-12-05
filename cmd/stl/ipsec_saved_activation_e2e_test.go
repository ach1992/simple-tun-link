package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// The caller has already checked the disposable namespace, private VICI
// socket and fixed fixture identity. Every action is a separate CLI process
// over the same persisted state and real Linux XFRM generation.
func testIPsecSavedActivation(ctx context.Context, t *testing.T, opts *runtimeOptions, impl *ipsec.OperationalBackend, keys *ipsec.PSKStore, id domain.LinkID, action string) {
	t.Helper()
	store := state.NewFileStore(opts.stateRoot)
	want, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := want.Find(id)
	if !ok {
		t.Fatal("selected committed Link missing")
	}
	profile, err := ipsec.NewProfile(record.Desired)
	if err != nil {
		t.Fatal(err)
	}
	original, err := net.InterfaceByName(profile.InterfaceName)
	if err != nil {
		t.Fatal("fixture requires live original XFRM device")
	}
	digests := map[domain.LinkID]string{}
	for _, r := range want.Links {
		if r.Desired.Backend == domain.BackendIPsec {
			digest, err := keys.Digest(r.Desired.ID)
			if err != nil {
				t.Fatal("original protected credential unavailable")
			}
			digests[r.Desired.ID] = digest
		}
	}
	if len(digests) != 2 {
		t.Fatal("two independent IPsec credentials required")
	}
	run := func(args ...string) (int, []byte) {
		t.Helper()
		var out, errs bytes.Buffer
		code := runWithRuntimeInput(append([]string{"link"}, args...), bytes.NewReader(nil), &out, &errs, opts)
		return code, out.Bytes()
	}
	initialPaused := record.Paused
	commitFault := strings.HasSuffix(action, "-commit-fault")
	fault := strings.HasSuffix(action, "-fault") && !commitFault
	verb := strings.TrimSuffix(strings.TrimSuffix(action, "-commit-fault"), "-fault")
	expectedPaused := initialPaused
	var writes []bool
	impl.SetAdmin = func(c context.Context, index int, up bool) error {
		if index != original.Index {
			return errors.New("fixture attempted activation on wrong device")
		}
		writes = append(writes, up)
		if err := linux.SetLinkAdminByIndex(c, index, up); err != nil {
			return err
		}
		if fault && len(writes) == 1 {
			return errors.New("fixture lost netlink acknowledgement after effect")
		}
		return nil
	}
	switch verb {
	case "pause", "resume", "restart":
		if commitFault {
			registry, err := backend.NewRegistry(impl)
			if err != nil {
				t.Fatal(err)
			}
			engine, err := app.New(registry, &backendtest.PrePublicationFailureStore{Store: store, Reject: true}, state.NewLockManager(opts.stateRoot))
			if err != nil {
				t.Fatal(err)
			}
			engine.SetMTUManager(opts.mtuManager)
			_, err = engine.ActivateSaved(ctx, id, app.ActivationRequest{Action: verb})
			ev := stlerr.EvidenceOf(err)
			if stlerr.CodeOf(err) != stlerr.CodeState || ev == nil || ev.Stage != "state_commit" ||
				ev.DesiredState != "prior_verified" || ev.Rollback != "completed_unverified" ||
				len(writes) != 2 || writes[0] == writes[1] {
				t.Fatal("pre-publication failure did not restore original administrative state")
			}
			break
		}
		code, raw := run(verb, string(id), "--confirm", string(id), "--json")
		if fault {
			var failure lifecycleFailureResponse
			if code != 1 || json.Unmarshal(raw, &failure) != nil || failure.Error == nil || failure.Error.Evidence == nil ||
				failure.Error.Evidence.Stage != "apply" || failure.Error.Evidence.Rollback != "completed_unverified" ||
				failure.Error.Evidence.DesiredState != "no_commit_attempted" {
				t.Fatalf("failed activation did not report completed compensation: exit=%d", code)
			}
			if len(writes) != 2 || writes[0] == writes[1] {
				t.Fatal("lost ACK did not restore original administrative state")
			}
		} else {
			expectedPaused = verb == "pause"
			wantState := "up"
			if expectedPaused {
				wantState = "down"
			}
			wantChanged := initialPaused != expectedPaused || verb == "restart"
			var result lifecycleResultResponse
			if code != 0 || json.Unmarshal(raw, &result) != nil || result.LinkID != id || result.Operation != "link_"+verb ||
				result.Changed != wantChanged || result.DesiredChanged == nil || *result.DesiredChanged != (initialPaused != expectedPaused) ||
				result.LocalActivation == nil || result.LocalActivation.State != wantState || result.LocalActivation.IfIndex != original.Index {
				t.Fatalf("local activation result differs: action=%s exit=%d", verb, code)
			}
			if verb == "restart" && !reflect.DeepEqual(writes, []bool{false, true}) {
				t.Fatal("restart did not execute real down/up")
			}
			if !wantChanged && len(writes) != 0 {
				t.Fatal("idempotent activation issued an unnecessary kernel write")
			}
			next := record
			next.Paused = expectedPaused
			record = expectProviderPublication(t, record, next, result.ProviderIdentity)
			want.Upsert(record)
		}
	case "paused-status":
		code, raw := run("status", string(id), "--json")
		var result linkStatusResponse
		if !initialPaused || code != 0 || json.Unmarshal(raw, &result) != nil || result.Link.ID != id ||
			result.Link.DesiredLifecycle != "paused" || result.LocalActivation == nil || result.LocalActivation.State != "down" ||
			result.LocalActivation.IfIndex != original.Index || result.Connectivity != "not_measured" {
			t.Fatal("fresh CLI failed to observe saved paused intent and actual interface")
		}
	case "paused-denials":
		if !initialPaused {
			t.Fatal("expected paused Link")
		}
		for _, denied := range []string{"repair", "restart", "connect-ipsec"} {
			code, _ := run(denied, string(id), "--confirm", string(id), "--json")
			if code == 0 {
				t.Fatalf("%s activated paused Link", denied)
			}
		}
	default:
		t.Fatal("unknown activation fixture action")
	}
	iface, err := net.InterfaceByName(profile.InterfaceName)
	if err != nil || iface.Index != original.Index || iface.MTU != original.MTU || (iface.Flags&net.FlagUp != 0) == expectedPaused {
		t.Fatal("original XFRM device/MTU or administrative state changed unexpectedly")
	}
	after, err := store.Load(ctx)
	if err != nil || !reflect.DeepEqual(want, after) {
		t.Fatal("committed Link identity, sibling State or journal changed unexpectedly")
	}
	for id, digest := range digests {
		got, err := keys.Digest(id)
		if err != nil || got != digest {
			t.Fatal("original protected credential changed")
		}
	}
	t.Logf("IPSEC_SCOPED_ACTIVATION=PASS encap=%s action=%s", record.Desired.Encapsulation, action)
}
