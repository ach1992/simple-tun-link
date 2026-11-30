package masquehost

import (
	"maps"
	"strings"
	"testing"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"golang.org/x/sys/unix"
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
	vac := map[string]string{"Id": name, "Names": name, "LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead", "MainPID": "0", "ExecMainPID": "0", "FragmentPath": "", "ControlGroup": "", "Transient": "no"}
	if exists, _, _, err := h.verifyUnitProperties(link, vac); err != nil || exists {
		t.Fatalf("actual omitted ExecStart vacancy rejected: %v", err)
	}
	delete(vac, "MainPID")
	if _, _, _, err := h.verifyUnitProperties(link, vac); err == nil {
		t.Fatal("incomplete vacancy accepted")
	}
}

func TestMASQUETunFDInfoMustNameExactInterface(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"pos:\t0\nflags:\t04002\niff:\tstlm0123456789a\n", true},
		{"iff:\tstlm0123456789b\n", false},
		{"iff:\tstlm0123456789a\niff:\tstlm0123456789a\n", false},
		{"pos:\t0\n", false},
	} {
		if got := tunFDInfoMatches([]byte(tc.raw), "stlm0123456789a"); got != tc.ok {
			t.Fatalf("fdinfo match %v != %v", got, tc.ok)
		}
	}
}

func TestMASQUEExactExecutableAcrossAtomicUpdate(t *testing.T) {
	const path = "/usr/local/bin/stl"
	installed := unix.Stat_t{Mode: unix.S_IFREG | 0755, Uid: 0, Dev: 1, Ino: 2, Nlink: 1}
	old := installed
	old.Ino, old.Nlink = 1, 0
	if !matchesRunningExecutable(path, path, installed, installed) ||
		!matchesRunningExecutable(path, path+" (deleted)", old, installed) {
		t.Fatal("canonical current or atomically replaced running binary rejected")
	}
	for _, name := range []string{path, "/tmp/stl (deleted)", path + "-other (deleted)"} {
		if matchesRunningExecutable(path, name, old, installed) {
			t.Fatalf("unrelated inode or path %q accepted", name)
		}
	}
	old.Nlink = 1
	if matchesRunningExecutable(path, path+" (deleted)", old, installed) {
		t.Fatal("linked replacement masqueraded as unlinked original")
	}
	old.Nlink, old.Uid = 0, 1000
	if matchesRunningExecutable(path, path+" (deleted)", old, installed) {
		t.Fatal("untrusted original executable accepted")
	}
}
