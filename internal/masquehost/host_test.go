package masquehost

import (
	"errors"
	"maps"
	"strings"
	"testing"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

func TestProvisionalMASQUEAgentTunCannotAdoptForeignResource(t *testing.T) {
	cases := []struct {
		name     string
		observed masquebackend.HostObservation
		mayWait  bool
	}{
		{"expected unit running, new TUN alias not yet set",
			masquebackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true, InterfaceExists: true, InterfaceOwned: false}, true},
		{"untrusted foreign unit", masquebackend.HostObservation{UnitExists: true, UnitOwned: false, UnitActive: true, InterfaceExists: true}, false},
		{"owner service stopped", masquebackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: false, InterfaceExists: true}, false},
		{"interface exists without original service", masquebackend.HostObservation{InterfaceExists: true}, false},
		{"already owned interface", masquebackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true, InterfaceExists: true, InterfaceOwned: true}, false},
		{"no interface yet", masquebackend.HostObservation{UnitExists: true, UnitOwned: true, UnitActive: true}, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := provisionalMASQUEAgentTun(test.observed); got != test.mayWait {
				t.Fatalf("provisional TUN owner classification = %t; want %t", got, test.mayWait)
			}
		})
	}
}

func TestMASQUEUnitExactCommandAndVacancy(t *testing.T) {
	id := domain.LinkID("lnk_0123456789abcdef0123456789abcdef")
	link := domain.Link{ID: id, MASQUE: domain.MASQUEOptions{Role: "listen"}}
	h, err := New("/var/lib/simple-tun-link", "/usr/local/bin/stl")
	if err != nil {
		t.Fatal(err)
	}
	name := unitName(id)
	args, _ := h.helperArgs(link)
	argv := h.executable + " " + strings.Join(args, " ")
	command := func(flag string) string {
		return "{ path=" + h.executable + " ; argv[]=" + argv + " ; " + flag + " ; start_time=[x] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	}
	v := map[string]string{
		"Id": name, "Names": name, "LoadState": "loaded", "Transient": "yes", "FragmentPath": "/run/systemd/transient/" + name,
		"Description": unitDescription(id), "UnitFileState": "transient", "NeedDaemonReload": "no", "Type": "exec",
		"Restart": "on-failure", "CollectMode": "inactive-or-failed", "KillMode": "control-group", "NoNewPrivileges": "yes",
		"UMask": "0077", "PrivateNetwork": "no", "RemainAfterExit": "no", "ActiveState": "inactive", "SubState": "dead",
		"ExecStart": command("ignore_errors=no"), "ExecStartEx": command("flags="),
	}
	if exists, owned, active, err := h.verifyUnitProperties(link, v); err != nil || !exists || !owned || active {
		t.Fatalf("exact unit rejected: %v", err)
	}
	current := maps.Clone(v)
	current["Description"] += " " + strings.Repeat("a", 32)
	if _, owned, _, err := h.verifyUnitProperties(link, current); err != nil || !owned {
		t.Fatal("valid generated transient definition rejected")
	}
	for _, suffix := range []string{" foreign", " " + strings.Repeat("0", 32), " " + strings.Repeat("a", 32) + " extra"} {
		foreign := maps.Clone(v)
		foreign["Description"] += suffix
		if _, owned, _, _ := h.verifyUnitProperties(link, foreign); owned {
			t.Fatal("foreign definition description accepted")
		}
	}
	for _, key := range []string{"ExecStart", "ExecStartEx", "ExecStop", "DropInPaths", "Names", "FragmentPath"} {
		bad := maps.Clone(v)
		bad[key] += " foreign"
		if _, owned, _, _ := h.verifyUnitProperties(link, bad); owned {
			t.Fatalf("foreign %s accepted", key)
		}
	}
	pending := maps.Clone(v)
	pending["NeedDaemonReload"] = "yes"
	if exists, owned, active, err := h.verifyUnitProperties(link, pending); !exists || owned || active || !errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
		t.Fatal("loaded reload ambiguity did not preserve refusal", err)
	}
	pending["NoNewPrivileges"] = "no"
	if _, owned, _, err := h.verifyUnitProperties(link, pending); owned || errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
		t.Fatal("actual protection mismatch concealed by reload flag", err)
	}
	pending = maps.Clone(v)
	delete(pending, "NeedDaemonReload")
	if _, owned, _, err := h.verifyUnitProperties(link, pending); owned || err != nil {
		t.Fatal("missing flag did not retain historical refusal", err)
	}
	vac := map[string]string{"Id": name, "Names": name, "LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead", "MainPID": "0", "ExecMainPID": "0", "FragmentPath": "", "ControlGroup": "", "Transient": "no"}
	if exists, _, _, err := h.verifyUnitProperties(link, vac); err != nil || exists {
		t.Fatalf("actual omitted ExecStart vacancy rejected: %v", err)
	}
	delete(vac, "MainPID")
	if _, _, _, err := h.verifyUnitProperties(link, vac); err == nil {
		t.Fatal("incomplete vacancy accepted")
	}
}

func TestPinnedProcessLifetimeEvidence(t *testing.T) {
	unavailable := errors.New("lifetime observation unavailable")
	for _, tc := range []struct {
		name   string
		exited bool
		err    error
		reason string
	}{
		{"alive", false, nil, ""},
		{"exited", true, nil, "pinned_process_exited"},
		{"unavailable", false, unavailable, "pinned_process_lifetime_unverified"},
		{"inconclusive exit", true, unavailable, "pinned_process_lifetime_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if reason := processLifetimeFailure(tc.exited, tc.err); reason != tc.reason {
				t.Fatalf("lifetime evidence: want %q, got %q", tc.reason, reason)
			}
		})
	}
}
