package gre

import (
	"context"
	"errors"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

type moduleFailureRunner struct {
	fakeRunner
	failureCommand string
	partial        bool
	calls          []string
}

func (r *moduleFailureRunner) Run(ctx context.Context, command string, args ...string) (linux.CommandResult, error) {
	commandLine := strings.Join(args, " ")
	r.calls = append(r.calls, commandLine)
	if commandLine == r.failureCommand {
		if r.partial {
			return linux.CommandResult{Stdout: []byte("[]"), Stderr: []byte("Dump was interrupted; PRIVATE_DIAGNOSTIC")}, nil
		}
		return linux.CommandResult{Stderr: []byte("PSK=MUST_NEVER_LEAK")}, errors.New("failed to inspect kernel inventory")
	}
	return r.fakeRunner.Run(ctx, command, args...)
}

func TestGREMissingKernelModuleReasonRemainsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command string
		module  string
		isKnown bool
	}{
		{name: "FOU module not loaded", command: "-json fou show", module: "fou", isKnown: true},
		{name: "native module not loaded", command: "-details -json link show type gre", module: "ip_gre", isKnown: true},
		{name: "unknown module inventory", command: "-json fou show", module: "", isKnown: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := testLink()
			link.Encapsulation = domain.EncapFOU
			link.GRE.UDPPort = 55072
			runner := &moduleFailureRunner{
				fakeRunner: fakeRunner{link: link}, failureCommand: tc.command,
			}
			backend, err := New(Options{
				Runner:   runner,
				Routes:   fakeRoute{linux.Route{Peer: link.Underlay.Peer, Source: link.Underlay.Local, Device: "eth0"}},
				Firewall: &fakeFirewall{}, Collisions: fakeCollisions{},
				ModuleProbe: func(_ context.Context, module string) bool { return module == tc.module },
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = backend.Inspect(context.Background(), link)
			if err == nil {
				t.Fatal("failed kernel inventory was accepted as empty")
			}
			public := stlerr.Public(err)
			if tc.isKnown && (public.ReasonCode != "kernel_module_not_loaded" || public.Code != stlerr.CodeInspect) {
				t.Fatalf("known unloaded module lost reason: %+v", public)
			}
			if !tc.isKnown && public.ReasonCode == "kernel_module_not_loaded" {
				t.Fatalf("unknown inventory turned into proven missing-module: %+v", public)
			}
			status, err := backend.Capability(context.Background(), link)
			if err != nil || status.Available || (status.ReasonCode == "kernel_module_not_loaded") != tc.isKnown {
				t.Fatalf("capability mismatch: %+v %v", status, err)
			}
			for _, call := range runner.calls {
				if strings.Contains(call, "modprobe") || strings.Contains(call, "add ") ||
					strings.Contains(call, "del ") || strings.Contains(call, "set ") {
					t.Fatalf("read-only inspection mutated host: %q", call)
				}
			}
		})
	}
}

type removalVacancyRunner struct {
	*fakeRunner
	inactive       map[string]bool
	failUnfiltered bool
}

func (r *removalVacancyRunner) KernelResourceFamilyInactive(_ context.Context, family string) bool {
	return r.inactive[family]
}
func (r *removalVacancyRunner) Run(ctx context.Context, bin string, args ...string) (linux.CommandResult, error) {
	if r.failUnfiltered && strings.Join(args, " ") == "-json link show" {
		return linux.CommandResult{}, errors.New("unverified local inventory")
	}
	return r.fakeRunner.Run(ctx, bin, args...)
}
func TestGRERemoveVacantKernelFamilies(t *testing.T) {
	for _, encap := range []domain.Encapsulation{domain.EncapNative, domain.EncapFOU, domain.EncapGUE} {
		t.Run(string(encap), func(t *testing.T) {
			link := testLink()
			link.Encapsulation = encap
			if encap != domain.EncapNative {
				link.GRE.UDPPort = 55072
			}
			name, _ := InterfaceName(link.ID)
			k := &fakeRunner{link: link, name: name}
			fw := &fakeFirewall{}
			b := newTestBackend(t, k, fw, fakeCollisions{})
			ctx := context.Background()
			ensure := core.Request{Operation: core.OperationEnsure, Link: link}
			obs, err := b.Inspect(ctx, link)
			if err != nil {
				t.Fatal(err)
			}
			created, err := b.Plan(ctx, ensure, obs)
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Validate(ctx, ensure, obs, created); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Apply(ctx, ensure, obs, created); err != nil {
				t.Fatal(err)
			}
			k.state = observedLink{}
			k.mappings = nil
			k.failCreateBefore = "-details -json link show type gre"
			k.failFOUInventory = true
			runner := &removalVacancyRunner{fakeRunner: k, inactive: map[string]bool{"ip_gre": true, "fou": true}}
			b.runner = runner
			remove := core.Request{Operation: core.OperationRemove, Link: link, Prior: &link, OwnedResources: created.Resources()}
			scoped := core.WithRemovalObservation(ctx, link.ID)
			if _, err = b.Inspect(ctx, link); err == nil {
				t.Fatal("ordinary inspection accepted failed inventory")
			}
			runner.inactive["ip_gre"] = false
			if _, err = b.Inspect(scoped, link); err == nil {
				t.Fatal("unproven module vacancy accepted")
			}
			runner.inactive["ip_gre"] = true
			runner.failUnfiltered = true
			if _, err = b.Inspect(scoped, link); err == nil {
				t.Fatal("unverified interface inventory accepted")
			}
			runner.failUnfiltered = false
			k.extra = []observedLink{{Exists: true, IfIndex: 81, Name: name}}
			if _, err = b.Inspect(scoped, link); err == nil {
				t.Fatal("foreign interface accepted")
			}
			k.extra = nil
			if encap != domain.EncapNative {
				runner.inactive["fou"] = false
				if _, err = b.Inspect(scoped, link); err == nil {
					t.Fatal("unknown FOU/GUE inventory accepted")
				}
				runner.inactive["fou"] = true
			}
			obs, err = b.Inspect(scoped, link)
			if err != nil {
				t.Fatal(err)
			}
			planned, err := b.Plan(scoped, remove, obs)
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Validate(scoped, remove, obs, planned); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Apply(scoped, remove, obs, planned); err != nil {
				t.Fatal(err)
			}
			if _, err = b.Verify(scoped, remove); err != nil {
				t.Fatal(err)
			}
			if fw.present || k.state.Exists || len(k.mappings) != 0 {
				t.Fatal("owned resources remain")
			}
			if _, err = b.ObserveLocalRecovery(scoped, link); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGRERemovalRejectsPartialInventory(t *testing.T) {
	for _, cmd := range []string{"-details -json link show type gre", "-json fou show"} {
		t.Run(cmd, func(t *testing.T) {
			link := testLink()
			link.Encapsulation = domain.EncapFOU
			link.GRE.UDPPort = 55072
			runner := &moduleFailureRunner{fakeRunner: fakeRunner{link: link}, failureCommand: cmd, partial: true}
			b, err := New(Options{Runner: runner, Routes: fakeRoute{linux.Route{Peer: link.Underlay.Peer, Source: link.Underlay.Local, Device: "eth0"}}, Firewall: &fakeFirewall{}, Collisions: fakeCollisions{}, ModuleProbe: func(context.Context, string) bool { return false }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = b.Inspect(core.WithRemovalObservation(context.Background(), link.ID), link)
			if err == nil {
				t.Fatal("partial kernel inventory accepted as complete")
			}
			if strings.Contains(err.Error(), "PRIVATE_DIAGNOSTIC") {
				t.Fatal("raw inventory diagnostic leaked")
			}
		})
	}
}

// An empty type-filtered dump does not prove the name/owner is absent.
type filteredVacancyRunner struct {
	*fakeRunner
	unfiltered string
}

func (r filteredVacancyRunner) Run(ctx context.Context, bin string, args ...string) (linux.CommandResult, error) {
	if strings.Join(args, " ") == "-json link show" {
		return linux.CommandResult{Stdout: []byte(r.unfiltered)}, nil
	}
	return r.fakeRunner.Run(ctx, bin, args...)
}
func TestGRERemoveVerifyRequiresUnfilteredVacancy(t *testing.T) {
	l := testLink()
	name, _ := InterfaceName(l.ID)
	alias, _ := linux.OwnerTag(l.ID)
	for _, row := range []string{`[{"ifindex":81,"ifname":"renamed-tunnel","ifalias":"` + alias + `"}]`, `[{"ifindex":81,"ifname":"` + name + `","ifalias":"` + alias + `"}]`} {
		k := &fakeRunner{link: l, name: name}
		b := newTestBackend(t, k, &fakeFirewall{}, fakeCollisions{})
		b.runner = filteredVacancyRunner{fakeRunner: k, unfiltered: row}
		ctx := core.WithRemovalObservation(context.Background(), l.ID)
		req := core.Request{Operation: core.OperationRemove, Link: l, Prior: &l}
		if _, err := b.Verify(ctx, req); err == nil {
			t.Fatal("owned local interface was reported absent")
		}
	}
}
