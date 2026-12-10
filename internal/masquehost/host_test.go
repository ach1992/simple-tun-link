package masquehost

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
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

func testLoadedMASQUEUnit(t *testing.T, h *Host, link domain.Link) map[string]string {
	t.Helper()
	name := unitName(link.ID)
	args, err := h.helperArgs(link)
	if err != nil {
		t.Fatal(err)
	}
	argv := h.executable + " " + strings.Join(args, " ")
	command := func(flag string) string {
		return "{ path=" + h.executable + " ; argv[]=" + argv + " ; " + flag + " ; start_time=[x] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	}
	return map[string]string{
		"Id": name, "Names": name, "LoadState": "loaded", "Transient": "yes", "FragmentPath": "/run/systemd/transient/" + name,
		"Description": unitDescription(link.ID), "UnitFileState": "transient", "NeedDaemonReload": "no", "Type": "exec",
		"Restart": "on-failure", "CollectMode": "inactive-or-failed", "KillMode": "control-group", "NoNewPrivileges": "yes",
		"UMask": "0077", "PrivateNetwork": "no", "RemainAfterExit": "no", "ActiveState": "inactive", "SubState": "dead",
		"ExecStart": command("ignore_errors=no"), "ExecStartEx": command("flags="),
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
	v := testLoadedMASQUEUnit(t, h, link)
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

// The fixture drives the production post-reference lifecycle functions with
// actual verifyUnitProperties results, without issuing host/systemd commands.
// A fake lease records dispatch and release, not ownership admission.
type reloadLifecycleLease struct {
	jobs                      []string
	creates, checks, releases int
}

func (l *reloadLifecycleLease) Job(_ context.Context, op string) error {
	l.jobs = append(l.jobs, op)
	return nil
}
func (l *reloadLifecycleLease) Create(context.Context, systemdunit.TransientService) error {
	l.creates++
	return nil
}
func (l *reloadLifecycleLease) Check(context.Context) error   { l.checks++; return nil }
func (l *reloadLifecycleLease) Release(context.Context) error { l.releases++; return nil }

func reloadLifecycleFixture(t *testing.T) (*Host, domain.Link, masquebackend.HostObservation, func(string) (masquebackend.HostObservation, error)) {
	t.Helper()
	link := domain.Link{ID: "lnk_0123456789abcdef0123456789abcdef", Backend: domain.BackendMASQUE, MASQUE: domain.MASQUEOptions{Role: "listen"}}
	h, err := New("/var/lib/simple-tun-link", "/usr/local/bin/stl")
	if err != nil {
		t.Fatal(err)
	}
	props := testLoadedMASQUEUnit(t, h, link)
	generation := strings.Repeat("a", 32)
	props["Description"] += " " + generation
	expected := masquebackend.HostObservation{UnitExists: true, UnitOwned: true, UnitGeneration: generation, UnitState: "inactive/dead"}
	read := func(kind string) (masquebackend.HostObservation, error) {
		v := maps.Clone(props)
		switch kind {
		case "pending":
			v["NeedDaemonReload"] = "yes"
		case "foreign":
			v["NeedDaemonReload"] = "yes"
			v["NoNewPrivileges"] = "no"
		case "lookalike":
			return masquebackend.HostObservation{}, errors.New("PRIVATE-CAUSE-MUST-NOT-LEAK NeedDaemonReload=yes")
		case "unknown":
			return masquebackend.HostObservation{}, errors.New("PRIVATE-CAUSE-MUST-NOT-LEAK")
		case "vacant":
			return masquebackend.HostObservation{}, nil
		case "owned":
		default:
			t.Fatalf("unknown observation kind %q", kind)
		}
		exists, owned, active, err := h.verifyUnitProperties(link, v)
		out := expected
		out.UnitExists, out.UnitOwned, out.UnitActive = exists, owned, active
		if err != nil {
			// An adapter may carry private cause context; only the known
			// canonical sentinel can survive these public diagnostic boundaries.
			err = errors.Join(err, errors.New("PRIVATE-CAUSE-MUST-NOT-LEAK"))
		}
		return out, err
	}
	if current, err := read("owned"); err != nil || !current.SameRuntime(expected) {
		t.Fatal("invalid lifecycle fixture", err)
	}
	return h, link, expected, read
}

func TestReferencedLifecyclePreservesReloadBeforeDispatch(t *testing.T) {
	for _, operation := range []string{"start", "stop"} {
		for _, kind := range []string{"pending", "lookalike", "unknown", "foreign"} {
			t.Run(operation+"/"+kind, func(t *testing.T) {
				h, link, expected, read := reloadLifecycleFixture(t)
				lease := &reloadLifecycleLease{}
				observe := func(context.Context, domain.Link) (masquebackend.HostObservation, *systemdunit.ProcessPin, error) {
					o, e := read(kind)
					return o, nil, e
				}
				inspect := func(context.Context, domain.Link) (masquebackend.HostObservation, error) { return read(kind) }
				var undo core.Rollback
				var err error
				if operation == "start" {
					_, undo, err = h.startReferenced(t.Context(), link, expected, lease, inspect)
				} else {
					undo, err = h.stopReferenced(t.Context(), link, expected, lease, observe, inspect)
				}
				if err == nil || undo != nil || !strings.Contains(err.Error(), "generation changed before "+operation) ||
					errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) != (kind == "pending") ||
					errors.Is(err, core.ErrIndeterminateHostEffect) || strings.Contains(err.Error(), "PRIVATE-CAUSE") ||
					len(lease.jobs) != 0 || lease.creates != 0 || lease.checks != 0 || lease.releases != 0 {
					t.Fatalf("invalid pre-dispatch result: err=%v undo=%t lease=%+v", err, undo != nil, lease)
				}
			})
		}
	}
}

func TestReferencedStopCollectionRetainsEstablishedReloadDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		polls                            []string
		wantReload, success, replacement bool
	}{
		{name: "pending", polls: []string{"pending"}, wantReload: true},
		{name: "pending_then_read_failure", polls: []string{"pending", "unknown"}, wantReload: true},
		{name: "text_only", polls: []string{"lookalike"}},
		{name: "pending_then_verified_fresh", polls: []string{"pending", "owned"}},
		{name: "pending_then_verified_absence", polls: []string{"pending", "vacant"}, success: true},
		{name: "pending_then_foreign", polls: []string{"pending", "foreign"}, replacement: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, link, expected, read := reloadLifecycleFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lease := &reloadLifecycleLease{}
			observe := func(context.Context, domain.Link) (masquebackend.HostObservation, *systemdunit.ProcessPin, error) {
				o, e := read("owned")
				return o, nil, e
			}
			calls := 0
			inspect := func(context.Context, domain.Link) (masquebackend.HostObservation, error) {
				calls++
				if calls == 1 {
					// Successful retained-reference Stop readback.
					return read("owned")
				}
				if calls-2 >= len(tc.polls) {
					// A ready ticker can win the select over cancellation.
					// Permit that read-only poll, not another host dispatch.
					if ctx.Err() == nil {
						t.Fatal("unexpected collection read before cancellation")
					}
					return read(tc.polls[len(tc.polls)-1])
				}
				kind := tc.polls[calls-2]
				if calls == len(tc.polls)+1 {
					// Exercise the existing bounded-wait exit without a long timer.
					cancel()
				}
				return read(kind)
			}
			undo, err := h.stopReferenced(ctx, link, expected, lease, observe, inspect)
			if !slices.Equal(lease.jobs, []string{"Stop"}) || lease.releases != 1 || lease.creates != 0 || lease.checks != 0 || calls < len(tc.polls)+1 {
				t.Fatalf("dispatch/release/poll contract changed: %+v reads=%d", lease, calls)
			}
			if tc.success {
				if err != nil || undo == nil {
					t.Fatalf("verified vacancy not accepted: %v", err)
				}
				return
			}
			if err == nil || undo != nil || !errors.Is(err, core.ErrIndeterminateHostEffect) || errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) != tc.wantReload || strings.Contains(err.Error(), "PRIVATE-CAUSE") {
				t.Fatalf("collection failure lost uncertainty or typed diagnostic: %v", err)
			}
			if tc.replacement {
				if !strings.Contains(err.Error(), "replacement observed") || errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			} else if !strings.Contains(err.Error(), "collection unverified") || !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}
