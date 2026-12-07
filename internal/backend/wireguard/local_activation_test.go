package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func nativeAdminHook(b *Backend, k *fakeKernel, writes *[]bool, failUp *bool) {
	b.setAdmin = func(_ context.Context, index int, up bool) error {
		if !k.target.Exists || index != k.target.IfIndex {
			return errors.New("wrong interface generation")
		}
		*writes = append(*writes, up)
		k.target.Up = up
		if up && *failUp {
			*failUp = false
			return errors.New("synthetic activation ACK loss after effect")
		}
		return nil
	}
}

func TestNativeWireGuardSavedActivation(t *testing.T) {
	b, link, keys, k, _ := fixture(t)
	var writes []bool
	var failUp bool
	nativeAdminHook(b, k, &writes, &failUp)
	backendtest.CheckNativeActivation(t, backendtest.ActivationFixture{
		Backend: b, Link: link, IfIndex: 17, Writes: &writes, FailUp: &failUp,
		IsUp: func() bool { return k.target.Up }, Exists: func() bool { return k.target.Exists },
		LoseInterface: func() { k.target = observedLink{} },
	})
	if public, err := keys.LocalPublicIdentity(link.ID); err != nil || public != link.WireGuard.LocalPublicKey || k.exposedSecret {
		t.Fatal("lifecycle lost or exposed protected identity")
	}
}

func TestNativeWireGuardPausedPortAndHandoffAdmission(t *testing.T) {
	e, b, l, keys, k, _, store := engineFixture(t)
	ctx := context.Background()
	var writes []bool
	var failUp bool
	nativeAdminHook(b, k, &writes, &failUp)
	// Pausing is not dependent on the physical underlay remaining available.
	k.localUnderlay = netip.Addr{}
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
		t.Fatal(err)
	}
	k.localUnderlay = l.Underlay.Local
	if _, err := e.ResumeWireGuardSender(ctx, l, strings.Repeat("a", 64), keys); stlerr.Public(err).ReasonCode != "link_paused" {
		t.Fatalf("handoff retry bypassed pause: %v", err)
	}
	// The configured port is reserved in State, but the kernel releases
	// the live socket. A new external occupant must not be adopted.
	b.collisions = fakeCollisions{conflicts: []linux.ObservedResource{{Claim: domain.ResourceClaim{Kind: domain.ResourceUDPListenPort, Key: strconv.Itoa(int(l.WireGuard.ListenPort))}}}}
	if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "resume"}); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("occupied socket: %v", err)
	}
	if k.target.Up || !reflect.DeepEqual(writes, []bool{false}) {
		t.Fatal("denied resume changed admin state")
	}
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := s.Find(l.ID)
	if !ok || !record.Paused {
		t.Fatal("lost paused intent")
	}
	b.collisions = fakeCollisions{}
	if _, err = e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "resume"}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeWireGuardPausedRemoveCompensation(t *testing.T) {
	for _, scenario := range []string{"commit", "delete_ack_lost", "delete_ack_without_effect", "incomplete_reconstruction", "occupied_while_down"} {
		t.Run(scenario, func(t *testing.T) {
			e, b, l, keys, k, fw, store := engineFixture(t)
			ctx := context.Background()
			var writes []bool
			var failUp bool
			nativeAdminHook(b, k, &writes, &failUp)
			if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
				t.Fatal(err)
			}
			before, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			original := k.target
			upWrites := 0
			setUp := b.setUp
			b.setUp = func(c context.Context, i int) error { upWrites++; return setUp(c, i) }
			deleteLink := b.deleteLink
			if scenario == "delete_ack_lost" || scenario == "delete_ack_without_effect" {
				b.deleteLink = func(c context.Context, i int) error {
					if scenario == "delete_ack_lost" {
						if err := deleteLink(c, i); err != nil {
							return err
						}
					}
					return errors.New("synthetic delete ACK failure")
				}
			} else {
				store.failUpdate = true
			}
			if scenario == "incomplete_reconstruction" {
				add := b.addAddress
				b.addAddress = func(c context.Context, i int, p netip.Prefix) error {
					if err := add(c, i, p); err != nil {
						return err
					}
					return errors.New("synthetic address ACK loss")
				}
			}
			if scenario == "occupied_while_down" {
				b.collisions = fakeCollisions{conflicts: []linux.ObservedResource{{Claim: domain.ResourceClaim{Kind: domain.ResourceUDPListenPort, Key: strconv.Itoa(int(l.WireGuard.ListenPort))}}}}
			}
			result, err := e.Remove(ctx, l.ID)
			ev := stlerr.EvidenceOf(err)
			if err == nil || result.Removed || ev == nil || upWrites != 0 || !reflect.DeepEqual(writes, []bool{false}) || !reflect.DeepEqual(k.target, original) || !fw.exists {
				t.Fatalf("unsafe paused Remove compensation: %+v %v %+v", result, err, ev)
			}
			if scenario == "incomplete_reconstruction" {
				if ev.Rollback != "incomplete" {
					t.Fatalf("false rollback completion: %+v", ev)
				}
			} else if ev.Rollback != "completed_unverified" {
				t.Fatalf("rollback evidence: %+v", ev)
			}
			after, err := store.Load(ctx)
			if scenario == "incomplete_reconstruction" {
				pending, ok := after.FindLocalHostOperation(l.ID)
				if !ok || pending.Phase != state.LocalHostIssuing || pending.Operation != "remove" {
					t.Fatal("incomplete Remove recovery journal missing")
				}
				after.LocalHostOperations = nil
			}
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("changed committed paused intent")
			}
			if pub, err := keys.LocalPublicIdentity(l.ID); err != nil || pub != l.WireGuard.LocalPublicKey || k.exposedSecret {
				t.Fatal("protected key changed")
			}
		})
	}
}

func TestNativeWireGuardActivationRejectsUnownedOrDriftedTarget(t *testing.T) {
	e, b, l, _, k, _, store := engineFixture(t)
	_ = e
	ctx := context.Background()
	s, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := s.Find(l.ID)
	if !ok {
		t.Fatal("missing record")
	}
	k.target.Up = false
	if _, err := b.ObserveLocalActivation(ctx, l, nil); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("missing claims: %v", err)
	}
	original := k.target
	for _, drift := range []func(){
		func() { k.target.Alias = "foreign" },
		func() { k.target.AllowedIPs = "0.0.0.0/0" },
		func() { k.target.PublicKey = l.WireGuard.PeerPublicKey },
	} {
		k.target = original
		drift()
		if _, err := b.ObserveLocalActivation(ctx, l, r.OwnedResources); stlerr.CodeOf(err) != stlerr.CodeConflict {
			t.Fatalf("unverified target: %v", err)
		}
	}
	k.target = observedLink{}
	b.collisions = fakeCollisions{conflicts: []linux.ObservedResource{{Claim: domain.ResourceClaim{Kind: domain.ResourceInterface, Key: original.Name}, Owner: l.ID}}}
	if _, err := b.ObserveLocalActivation(ctx, l, r.OwnedResources); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("foreign name reported absent: %v", err)
	}
	if !domain.BackendWireGuardWSS.SupportsLocalActivation() || !domain.BackendWireGuardQUIC.SupportsLocalActivation() {
		t.Fatal("managed lifecycle qualification boundary changed")
	}
}

func TestNativeWireGuardRemoveRejectsUnreconstructablePeerConfig(t *testing.T) {
	for _, drift := range []string{"mark", "preshared_key"} {
		t.Run(drift, func(t *testing.T) {
			e, b, l, _, k, fw, store := engineFixture(t)
			ctx := context.Background()
			var writes []bool
			var failUp bool
			nativeAdminHook(b, k, &writes, &failUp)
			if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
				t.Fatal(err)
			}
			before, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if drift == "mark" {
				k.target.FwMark = 44
			} else {
				k.presharedDrift = true
			}
			original := k.target
			if _, err = e.Remove(ctx, l.ID); stlerr.CodeOf(err) != stlerr.CodeConflict {
				t.Fatalf("unreconstructable config was admitted: %v", err)
			}
			after, err := store.Load(ctx)
			if err != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(original, k.target) || !fw.exists || k.deletedInterfaces != 0 {
				t.Fatal("denied Remove mutated saved or live resources")
			}
		})
	}
}

// An absent committed paused interface takes the native creation path, not
// ChangeLocalActivation's already-present device path. An activation ACK
// failure is not proof that the newly created interface remains down.
func TestNativeWireGuardAbsentResumeActivationACK(t *testing.T) {
	for _, scenario := range []string{"after_effect", "without_effect", "replaced", "foreign_alias", "config_drift", "inspection_failure", "mark_drift", "preshared_drift"} {
		t.Run(scenario, func(t *testing.T) {
			e, b, l, keys, k, fw, store := engineFixture(t)
			ctx := context.Background()
			var writes []bool
			var failUp bool
			nativeAdminHook(b, k, &writes, &failUp)
			if _, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "pause"}); err != nil {
				t.Fatal(err)
			}
			before, err := store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			rule := fw.rule
			k.target = observedLink{}
			k.others = []observedLink{{Exists: true, IfIndex: 83, Name: "other-wg", Up: true, ListenPort: 65530, PublicKey: l.WireGuard.PeerPublicKey}}
			siblings := append([]observedLink(nil), k.others...)
			setUp := b.setUp
			upAttempts := 0
			var faulted observedLink
			b.setUp = func(c context.Context, i int) error {
				upAttempts++
				if scenario != "without_effect" {
					if err := setUp(c, i); err != nil {
						return err
					}
				}
				switch scenario {
				case "replaced":
					k.target.IfIndex = i + 1
				case "foreign_alias":
					k.target.Alias = "foreign"
					k.target.Owner = ""
				case "config_drift":
					k.target.AllowedIPs = "0.0.0.0/0"
				case "inspection_failure":
					k.publicKeyOverride = "malformed"
				case "mark_drift":
					k.target.FwMark = 37
				case "preshared_drift":
					k.presharedDrift = true
				}
				faulted = k.target
				return errors.New("synthetic native creation activation ACK failure")
			}
			result, err := e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "resume"})
			ev := stlerr.EvidenceOf(err)
			if err == nil || result.DesiredChanged || upAttempts != 1 || ev == nil || ev.Stage != "apply" || ev.HostMutation != "attempted" || ev.DesiredState != "no_commit_attempted" {
				t.Fatalf("incorrect failed Resume evidence: %+v %v %+v", result, err, ev)
			}
			recoverable := scenario == "after_effect" || scenario == "without_effect"
			if recoverable {
				if k.target.Exists || k.deletedInterfaces != 1 || ev.Rollback != "completed_unverified" || stlerr.CodeOf(err) != stlerr.CodeApply {
					t.Fatalf("failed Resume left reconstructed interface: present=%t up=%t deletes=%d evidence=%+v err=%v", k.target.Exists, k.target.Up, k.deletedInterfaces, ev, err)
				}
			} else if k.deletedInterfaces != 0 || !reflect.DeepEqual(k.target, faulted) || ev.Rollback != "incomplete" || stlerr.CodeOf(err) != stlerr.CodeRollback {
				t.Fatalf("unverified reconstruction was mutated or rollback misreported: %+v %v", ev, err)
			}
			after, err := store.Load(ctx)
			if !recoverable {
				pending, ok := after.FindLocalHostOperation(l.ID)
				if !ok || pending.Phase != state.LocalHostIssuing || pending.Operation != "ensure" {
					t.Fatal("incomplete Resume recovery journal missing")
				}
				after.LocalHostOperations = nil
			}
			if err != nil || !reflect.DeepEqual(before, after) || !fw.exists || fw.rule != rule || !reflect.DeepEqual(siblings, k.others) {
				t.Fatal("failed Resume changed committed intent, firewall or sibling resources")
			}
			if pub, err := keys.LocalPublicIdentity(l.ID); err != nil || pub != l.WireGuard.LocalPublicKey || k.exposedSecret {
				t.Fatal("protected identity changed or leaked")
			}
			if !recoverable {
				return
			}
			b.setUp = setUp
			if _, err = e.ActivateSaved(ctx, l.ID, app.ActivationRequest{Action: "resume"}); err != nil {
				t.Fatal("subsequent explicit Resume failed", err)
			}
			after, err = store.Load(ctx)
			saved, ok := after.Find(l.ID)
			original, _ := before.Find(l.ID)
			if err != nil || !ok || saved.Paused || saved.Desired != original.Desired || !reflect.DeepEqual(saved.OwnedResources, original.OwnedResources) || !k.target.matches(l, k.target.Name) || !reflect.DeepEqual(siblings, k.others) {
				t.Fatal("explicit retry did not restore exact active Link")
			}
		})
	}
}
