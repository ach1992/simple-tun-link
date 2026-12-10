package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	ipsecbackend "github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"golang.org/x/sys/unix"
)

type deniedIPsecAdmission struct{ err error }

func (a deniedIPsecAdmission) Authorize(context.Context) error { return a.err }

func TestIPsecStaleExecutableDoctorAndSelectedPreparation(t *testing.T) {
	private := "DO_NOT_PRINT_PSK_OR_RAW_PROCESS_PATH"
	for _, tc := range []struct {
		name       string
		cause      error
		registered bool
		want       bool
	}{
		{"initial denied registration", fmt.Errorf("%s: %w", private, ipsecbackend.ErrNativeExecutableStale), false, true},
		{"fresh admitted backend recheck denied", fmt.Errorf("%s: %w", private, ipsecbackend.ErrNativeExecutableStale), true, true},
		{"generic unknown", errors.New(private), true, false},
		{"textual lookalike", errors.New(ipsecbackend.ErrNativeExecutableStale.Error() + " " + private), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "uncreated-state")
			probe := &ipsecCLIProbe{daemonPresent: true}
			opts := &runtimeOptions{stateRoot: root, probeRunner: probe}
			if tc.registered {
				opts.backends = []backend.Backend{&ipsecbackend.OperationalBackend{OperationalOptions: ipsecbackend.OperationalOptions{Admission: deniedIPsecAdmission{tc.cause}}}}
			} else {
				opts.ipsecAdmissionFailure = tc.cause
			}
			var out, errOut bytes.Buffer
			if rc := runWithRuntime([]string{"doctor", "ipsec", "--json"}, &out, &errOut, opts); rc != 4 || errOut.Len() != 0 {
				t.Fatalf("doctor rc=%d", rc)
			}
			var report diagnostics.IPsecHostReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.ActivationAllowed || report.SchemaVersion != 1 {
				t.Fatal("invalid blocked report")
			}
			if tc.want {
				if len(report.Checks) != 1 || report.Checks[0].ReasonCode != diagnostics.IPsecStaleExecutableReason || report.Checks[0].Status != "blocked" || len(probe.calls) != 0 {
					t.Fatalf("specific failed admission lost: %+v", report)
				}
			} else if len(report.Checks) != 11 {
				t.Fatalf("generic inspection changed: %+v", report)
			}
			checkOutput := func(s string) {
				t.Helper()
				if strings.Contains(s, private) || strings.Contains(s, diagnostics.IPsecStaleExecutableRestart) != tc.want {
					t.Fatal("unsafe or missing classified guidance")
				}
			}
			checkOutput(out.String())
			out.Reset()
			if rc := runWithRuntime([]string{"doctor", "ipsec"}, &out, &errOut, opts); rc != 4 {
				t.Fatalf("doctor human rc=%d", rc)
			}
			checkOutput(out.String())
			if tc.want {
				for _, need := range []string{"deleted charon-systemd executable", "interrupt every IPsec Link", "Independently verify service ownership", "pending recovery operations", "Only if appropriate", "sudo stl doctor ipsec --json"} {
					if !strings.Contains(out.String(), need) {
						t.Fatalf("missing recovery boundary: %s", need)
					}
				}
				out.Reset()
				in := strings.NewReader("")
				prepared := menuPrepareSelectedPackagesWithOps(in, bufio.NewReader(in), &out, &errOut, tunnelOption{backend: domain.BackendIPsec, mode: domain.EncapESP}, opts, menuPackagePreparationOps{
					preview: func(context.Context, tunnelOption) (selectedPackagePreview, error) {
						return selectedPackagePreview{}, nil
					},
					canPrepare: func(io.Reader, io.Writer) bool {
						t.Fatal("stale executable should not enter new service preparation")
						return false
					},
					install: func(context.Context, io.Writer, io.Writer, ...string) error {
						t.Fatal("unexpected package mutation")
						return nil
					},
				})
				if prepared.canContinue {
					t.Fatal("failed admission allowed selected operation")
				}
				checkOutput(out.String())
				out.Reset()
				// A direct selected Create must also stop before collecting a
				// new Link or generating a PSK.
				in = strings.NewReader("")
				if rc := menuCreateIPsec(in, bufio.NewReader(in), &out, &errOut, opts, domain.EncapESP); rc != 4 {
					t.Fatalf("guided Create exit %d", rc)
				}
				checkOutput(out.String())
			}
			if _, err := os.Lstat(root); !os.IsNotExist(err) {
				t.Fatal("doctor or selected admission wrote State")
			}
		})
	}
}

func TestIPsecStaleExecutableCreateStatusDiagnoseAndLifecycleEvidence(t *testing.T) {
	private := t.TempDir()
	if err := os.Chmod(private, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(private, "private-state")
	opts := &runtimeOptions{stateRoot: root, ipsecAdmissionFailure: ipsecbackend.ErrNativeExecutableStale}
	const id = "lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	var out, errs bytes.Buffer
	request := `{"schema_version":1,"link_id":"` + id + `","underlay":{"local":"192.0.2.1","peer":"192.0.2.2"},"addresses":{"local":"10.88.90.0/31","peer":"10.88.90.1/31"},"encapsulation":"esp"}`
	output := filepath.Join(filepath.Dir(root), "offer")
	if code := runWithRuntimeInput([]string{"link", "create-ipsec", "--stdin", "--output", output, "--json"}, strings.NewReader(request), &out, &errs, opts); code != 4 || errs.Len() != 0 {
		t.Fatalf("create exit %d: %s %s", code, out.String(), errs.String())
	}
	var f lifecycleFailureResponse
	if json.Unmarshal(out.Bytes(), &f) != nil || f.Error == nil || f.Error.Code != stlerr.CodeUnsupported || f.Error.ReasonCode != diagnostics.IPsecStaleExecutableReason || f.Outcome != "unconfirmed" || !strings.Contains(f.Error.NextStep, diagnostics.IPsecStaleExecutableRestart) {
		t.Fatalf("create classification lost: %s", out.String())
	}
	for _, p := range []string{root, output} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			t.Fatal("denied create staged protected state or handoff")
		}
	}
	out.Reset()
	errs.Reset()
	// The validated recipient path must deny before even parsing/staging
	// the already-reviewed private handoff again.
	if code := executeIPsecRecipientImport("private-placeholder", "confirmation", domain.LinkID(id), true, &out, &errs, opts); code != 4 {
		t.Fatalf("recipient admission exit %d", code)
	}
	var recipient lifecycleFailureResponse
	if json.Unmarshal(out.Bytes(), &recipient) != nil || recipient.Error == nil ||
		recipient.Error.ReasonCode != diagnostics.IPsecStaleExecutableReason ||
		strings.Contains(out.String(), "private-placeholder") {
		t.Fatal("recipient pre-admission classification or redaction failed")
	}
	if _, e := os.Lstat(root); !os.IsNotExist(e) {
		t.Fatal("denied recipient staged protected State")
	}
	link := fixtureReadLink(id, "10.80.90.0/31", "10.80.90.1/31", "ipsec")
	link.Encapsulation = domain.EncapESP
	storeReadLinks(t, root, link)
	before, e := os.ReadFile(filepath.Join(root, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	for _, op := range []string{"status", "diagnose"} {
		out.Reset()
		errs.Reset()
		if code := runWithRuntime([]string{"link", op, id, "--json"}, &out, &errs, opts); code != 4 || errs.Len() != 0 {
			t.Fatalf("%s exit %d", op, code)
		}
		var f linkReadErrorResponse
		if json.Unmarshal(out.Bytes(), &f) != nil || f.Error == nil || f.Error.ReasonCode != diagnostics.IPsecStaleExecutableReason || f.Error.Code != stlerr.CodeUnsupported || f.Error.ObjectID != id || !strings.Contains(f.Error.NextStep, diagnostics.IPsecStaleExecutableRestart) {
			t.Fatalf("%s classification lost: %s", op, out.String())
		}
	}
	after, e := os.ReadFile(filepath.Join(root, "state.json"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("diagnosis changed saved State")
	}
	// A later failure must retain its existing uncertain-effect evidence,
	// not be reclassified as a refusal before dispatch.
	evidence := &stlerr.OperationEvidence{Stage: "apply", HostMutation: "attempted", DesiredState: "no_commit_attempted", Rollback: "unavailable"}
	for _, tc := range []struct {
		cause error
		want  bool
	}{
		{fmt.Errorf("PRIVATE_CAUSE: %w", ipsecbackend.ErrNativeExecutableStale), true},
		{errors.New(ipsecbackend.ErrNativeExecutableStale.Error() + " PRIVATE_CAUSE"), false},
	} {
		out.Reset()
		errs.Reset()
		lifecycleFailureWithEvidence(&out, &errs, true, stlerr.CodeApply, "link_resume", nil, "operation incomplete", evidence, tc.cause)
		var f lifecycleFailureResponse
		if json.Unmarshal(out.Bytes(), &f) != nil || f.Error == nil || f.Error.Code != stlerr.CodeApply || f.Error.ReasonCode == "ipsec_native_executable_stale" || f.Error.Evidence == nil || *f.Error.Evidence != *evidence || f.Outcome != "unconfirmed" || !f.ReconciliationRequired || strings.Contains(f.Error.NextStep, diagnostics.IPsecStaleExecutableRestart) != tc.want || strings.Contains(out.String(), "PRIVATE_CAUSE") {
			t.Fatalf("effect evidence or redaction changed: %s", out.String())
		}
	}
}

func TestIPsecStaleExecutableManualCommandNarrowPTY(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	master, slave := openMenuPTY(t)
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 40}); err != nil {
		t.Fatal(err)
	}
	check, _ := diagnostics.IPsecStaleExecutableCheck(ipsecbackend.ErrNativeExecutableStale)
	menuProse(slave, check.NextStep)
	got := readMenuPTYUntil(t, master, "admission check.")
	if !strings.Contains(got, "\n"+diagnostics.IPsecStaleExecutableRestart+"\r\n") && !strings.Contains(got, "\n"+diagnostics.IPsecStaleExecutableRestart+"\n") {
		t.Fatalf("manual command split or decorated: %q", got)
	}
}

// Both the initial registration refusal and a later failed observation must
// stay isolated from other backends and never issue an IPsec probe.
func TestIPsecStaleExecutableBatchAndLateReadAdmission(t *testing.T) {
	for _, registered := range []bool{false, true} {
		t.Run(fmt.Sprint(registered), func(t *testing.T) {
			root, impl, probe, links := fixtureHealthCenter(t)
			opts := &runtimeOptions{stateRoot: root, backends: impl, probeRunner: probe}
			if registered {
				opts.backends = append(opts.backends, &ipsecbackend.OperationalBackend{OperationalOptions: ipsecbackend.OperationalOptions{Admission: deniedIPsecAdmission{fmt.Errorf("PRIVATE_CAUSE: %w", ipsecbackend.ErrNativeExecutableStale)}}})
			} else {
				opts.ipsecAdmissionFailure = ipsecbackend.ErrNativeExecutableStale
			}
			before, err := os.ReadFile(filepath.Join(root, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			var out, errs bytes.Buffer
			rc := runWithRuntime([]string{"link", "diagnose", "--all", "--json"}, &out, &errs, opts)
			var report healthCenterResponse
			if rc == 0 || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &report) != nil ||
				report.Total != 4 || report.Observed != 3 || report.Blocked != 1 || report.Unknown != 0 {
				t.Fatalf("batch isolation failed: code=%d report=%+v", rc, report)
			}
			for _, check := range report.Checks {
				if check.Link.ID == links[3].ID {
					if check.Status != "blocked" || check.ReasonCode != diagnostics.IPsecStaleExecutableReason ||
						check.Observed != nil || !strings.Contains(check.NextStep, diagnostics.IPsecStaleExecutableRestart) {
						t.Fatal("batch lost denied IPsec reason")
					}
				}
			}
			for _, op := range []string{"status", "diagnose"} {
				out.Reset()
				errs.Reset()
				rc := runWithRuntime([]string{"link", op, string(links[3].ID), "--json"}, &out, &errs, opts)
				want := 4
				if registered {
					want = 1
				}
				var result linkReadErrorResponse
				if rc != want || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil ||
					result.Error == nil || result.Error.ReasonCode != diagnostics.IPsecStaleExecutableReason ||
					!strings.Contains(result.Error.NextStep, diagnostics.IPsecStaleExecutableRestart) || strings.Contains(out.String(), "PRIVATE_CAUSE") {
					t.Fatalf("%s lost exact read-only denial: rc=%d output=%s", op, rc, out.String())
				}
			}
			after, err := os.ReadFile(filepath.Join(root, "state.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("read-only batch or individual diagnostics changed State")
			}
		})
	}
}
