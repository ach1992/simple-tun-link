package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type replacementCLITarget struct{ *lifecycleFakeBackend }

func (b *replacementCLITarget) ValidateReplacementTarget(ctx context.Context, req backend.Request, o backend.Observation, p backend.Plan, _ *backend.AddressRelease) error {
	if b.present[req.Link.ID] {
		return errors.New("successor occupied")
	}
	return b.Validate(ctx, req, o, p)
}
func (b *replacementCLITarget) VerifyReplacementVacancy(_ context.Context, link domain.Link) error {
	if b.present[link.ID] {
		return errors.New("successor present")
	}
	return nil
}

func replacementMenuFixture(t *testing.T) (interruptedMenuMASQUEFixture, domain.Link) {
	t.Helper()
	f := newMenuMASQUEFixture(t, false)
	f.options.backends = append(f.options.backends, &replacementCLITarget{newLifecycleFake()})
	s, err := f.store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	old, ok := s.Find(f.id)
	if !ok {
		t.Fatal("missing original")
	}
	next, _ := makeLifecycleDesired(t, "a", "10.70.20.0/31")
	next.Addresses = domain.LinkAddresses{Local: netip.PrefixFrom(old.Desired.Addresses.Local.Addr(), 30), Peer: netip.PrefixFrom(old.Desired.Addresses.Peer.Addr(), 30)}
	return f, next
}

func TestReplacementCLIStagePairCutoverAndFinalize(t *testing.T) {
	for _, commit := range []bool{false, true} {
		name := "rollback"
		if commit {
			name = "commit"
		}
		t.Run(name, func(t *testing.T) {
			f, next := replacementMenuFixture(t)
			id := string(f.id)
			run := func(input string, wantSuccess bool, args ...string) replacementResponse {
				t.Helper()
				var out, stderr bytes.Buffer
				code := runWithRuntimeInput(append(append([]string{"link", "replace"}, args...), "--json"), strings.NewReader(input), &out, &stderr, f.options)
				if (code == 0) != wantSuccess || strings.Contains(out.String()+stderr.String(), "PRIVATE KEY") {
					t.Fatalf("replacement %v code=%d: %s %s", args, code, out.String(), stderr.String())
				}
				var r replacementResponse
				if err := json.Unmarshal(out.Bytes(), &r); err != nil {
					t.Fatal(err)
				}
				return r
			}
			raw := desiredRequestJSON(t, next, desiredLinkSchemaVersion)
			p := run(raw, true, "preview", id, "--stdin")
			if p.Confirmation == "" || p.Successor.ID != next.ID || p.PeerConnectivity != "not_measured" || p.LocalVerified {
				t.Fatal("inaccurate preview")
			}
			run(raw, false, "stage", id, "--stdin", "--confirm", "stale")
			r := run(raw, true, "stage", id, "--stdin", "--confirm", p.Confirmation)
			if r.Phase != state.ReplacementStaged || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
				t.Fatal("stage cut original")
			}
			offer := run("", true, "peer-setup", id)
			decoded, err := pairing.DecodeSetupLink(offer.SetupLink)
			if err != nil || decoded.IsSensitive() || decoded.ReceiverLink().ID != next.ID || decoded.ReceiverLink().Addresses.Local != next.Addresses.Peer {
				t.Fatal("pairing did not invert exact successor")
			}
			status := run("", true, "status", id)
			if status.SetupLink != "" || status.Phase != state.ReplacementStaged {
				t.Fatal("unexpected status")
			}
			r = run("", true, "cutover", id, "--confirm", p.Confirmation)
			if r.Phase != state.ReplacementTrial || !r.LocalVerified || r.PeerConnectivity != "not_measured" || f.host.observed.RuntimeReady {
				t.Fatal("inaccurate cutover")
			}
			if _, err := os.Stat(f.offerPath); err != nil {
				t.Fatal("original offer lost before commit", err)
			}
			run("", false, "commit", id, "--confirm", p.Confirmation)
			run("", true, "verify", id, "--confirm", p.Confirmation)
			if commit {
				f.retirement.fail = errors.New("injected retirement failure")
				run("", false, "commit", id, "--confirm", p.Confirmation, "--peer-confirmed")
				r = run("", true, "status", id)
				if r.Phase != state.ReplacementCommitting || r.Original.DesiredLifecycle != "removed" {
					t.Fatal("lost committed decision")
				}
				f.retirement.fail = nil
				r = run("", true, "continue", id, "--confirm", p.Confirmation)
				if !r.Completed || r.Successor.DesiredLifecycle != "active" {
					t.Fatal("finalization lost successor")
				}
				if _, err := os.Stat(f.offerPath); !os.IsNotExist(err) {
					t.Fatal("exact original offer not retired")
				}
			} else {
				r = run("", true, "rollback", id, "--confirm", p.Confirmation)
				if !r.Completed || r.Successor.DesiredLifecycle != "discarded" || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
					t.Fatal("rollback did not preserve original")
				}
				if _, err := os.Stat(f.offerPath); err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range []string{f.cliOutput, f.unrelatedPath} {
				if _, err := os.Stat(path); err != nil {
					t.Fatal("unrelated/operator-owned file lost", err)
				}
			}
			s, err := f.store.Load(context.Background())
			if err != nil || len(s.Replacements) != 0 {
				t.Fatal("journal not settled", err)
			}
		})
	}
}

func TestReplacementMenuStageCancelThroughPTY(t *testing.T) {
	f, next := replacementMenuFixture(t)
	offer, err := pairing.NewQuickOffer(pairing.Invert(next), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := offer.EncodeSetupLink()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	tty, done := startManageTTY(t, f.options, 110)
	tty.expect("Choose a task:")
	tty.send("3")
	tty.expect("Choose")
	tty.send(string(f.id))
	tty.expect("Replace transport")
	tty.send("14")
	tty.expect("Choose [1]:")
	tty.send("2")
	tty.expect("Paste successor Setup Link:")
	tty.send(raw)
	tty.expect("Type STAGE to confirm")
	tty.send("STAGE")
	tty.expect("Successor staged. No tunnel cutover was performed.")
	tty.expect("Choose an action:")
	tty.send("5")
	tty.expect("Type ROLLBACK to confirm")
	tty.send("ROLLBACK")
	tty.expect("Press Enter")
	tty.send("")
	tty.expect("Choose a task:")
	tty.send("8")
	manageTTYDone(t, done, 0)
	s, err := f.store.Load(context.Background())
	if err != nil || len(s.Replacements) != 0 || !f.host.observed.RuntimeReady || f.retirement.calls != 0 {
		t.Fatal("TTY cancel changed original", err)
	}
}
