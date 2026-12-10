package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

type masqueSessionDiagnosticFixture struct {
	backend.Backend
	report masquebackend.SessionDiagnostics
	err    error
}

func (*masqueSessionDiagnosticFixture) Kind() domain.Backend { return domain.BackendMASQUE }
func (f *masqueSessionDiagnosticFixture) DiagnoseSession(context.Context, domain.Link) (masquebackend.SessionDiagnostics, error) {
	return f.report, f.err
}
func (f *masqueSessionDiagnosticFixture) DiagnosticState(context.Context, domain.Link) (masquebackend.HostObservation, error) {
	return masquebackend.HostObservation{}, f.err
}

func TestMASQUESessionCLIShowsUnavailableSeparatelyFromZero(t *testing.T) {
	request := masqueInputTestRequest()
	link, _, err := request.makePair(request.LinkID)
	if err != nil {
		t.Fatal(err)
	}
	link.MASQUE.MaterialSHA256 = strings.Repeat("a", 64)
	if err := link.Validate(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := state.NewFileStore(root).Update(context.Background(), func(snapshot *state.Snapshot) error {
		snapshot.Upsert(state.LinkRecord{Desired: link, MASQUELastEffectNonce: strings.Repeat("c", 64)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	zero, three, seventeen := uint64(0), uint64(3), uint64(17)
	for _, tc := range []struct {
		name                     string
		loaded                   bool
		restarts, status         *uint64
		textRestarts, textStatus string
	}{
		{"observed zero", true, &zero, &zero, "0", "0"},
		{"observed nonzero", true, &three, &seventeen, "3", "17"},
		{"partially unavailable", true, nil, &zero, "unavailable", "0"},
		{"absent", false, nil, nil, "unavailable", "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &masqueSessionDiagnosticFixture{report: masquebackend.SessionDiagnostics{SchemaVersion: 1, LinkID: link.ID, Transport: "h2", Role: "dial", UnitLoaded: tc.loaded, RestartCount: tc.restarts, ExitStatus: tc.status}}
			code, out, stderr := readCLI(t, root, []backend.Backend{fixture}, "link", "diagnose-masque", string(link.ID))
			if code != 0 || stderr != "" || !strings.Contains(out, "restarts="+tc.textRestarts+" ") || !strings.Contains(out, "exit status="+tc.textStatus+"\n") {
				t.Fatalf("unexpected human report: %d %q %q", code, out, stderr)
			}
			code, out, stderr = readCLI(t, root, []backend.Backend{fixture}, "link", "diagnose-masque", string(link.ID), "--json")
			if code != 0 || stderr != "" {
				t.Fatalf("unexpected JSON command: %d %q %q", code, out, stderr)
			}
			var got map[string]json.RawMessage
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]*uint64{"restart_count": tc.restarts, "exit_status": tc.status} {
				expected, _ := json.Marshal(want)
				if string(got[key]) != string(expected) {
					t.Errorf("%s=%s; want %s", key, got[key], expected)
				}
			}
		})
	}
}

func TestMASQUESessionReloadDiagnosticPreservesErrorCodeAndRedactsCause(t *testing.T) {
	request := masqueInputTestRequest()
	link, _, err := request.makePair(request.LinkID)
	if err != nil {
		t.Fatal(err)
	}
	link.MASQUE.MaterialSHA256 = strings.Repeat("a", 64)
	root := t.TempDir()
	if err := state.NewFileStore(root).Update(context.Background(), func(snapshot *state.Snapshot) error {
		snapshot.Upsert(state.LinkRecord{Desired: link, MASQUELastEffectNonce: strings.Repeat("c", 64)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const secret = "PRIVATE-CAUSE-MUST-NOT-LEAK"
	for _, known := range []bool{false, true} {
		cause := error(errors.New(secret + " NeedDaemonReload=yes"))
		if known {
			cause = errors.Join(systemdunit.ErrDefinitionReloadUnverified, cause)
		}
		fixture := &masqueSessionDiagnosticFixture{err: cause}
		for _, command := range []string{"diagnose-masque", "status", "diagnose"} {
			for _, jsonOutput := range []bool{false, true} {
				args := []string{"link", command, string(link.ID)}
				if jsonOutput {
					args = append(args, "--json")
				}
				code, out, stderr := readCLI(t, root, []backend.Backend{fixture}, args...)
				public := out + stderr
				if code == 0 || !strings.Contains(public, "inspect_failed") ||
					strings.Contains(public, systemdunit.DefinitionReloadCommand) != known ||
					strings.Contains(public, secret) {
					t.Fatalf("%s known=%t: unexpected diagnostic: %d %q %q", command, known, code, out, stderr)
				}
			}
		}
	}
}
