package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// Independently declare the operator-facing action sequence. Do not derive
// expectations from the production choice list or dispatch numeric IDs.
type expectedMenuRow struct {
	action, title, token string
}

func assertVisibleNumberedChoices(t *testing.T, choices numberedMenuChoices, want []expectedMenuRow) {
	t.Helper()
	var out bytes.Buffer
	choices.render(&out, "Return")
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != len(want)+1 || len(choices) != len(want) {
		t.Fatalf("wrong visible choice count: want %d, screen:\n%s", len(want), out.String())
	}
	seen := map[string]bool{}
	for i, row := range want {
		number := strconv.Itoa(i + 1)
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, number+"  "+row.title+" ") {
			t.Fatalf("row %d: want %q, got %q", i+1, number+"  "+row.title, line)
		}
		choice, ok := choices.resolve(number)
		if !ok || choice.action != row.action || choice.title != row.title || choice.confirmation != row.token || seen[choice.action] {
			t.Fatalf("number %s resolved to %+v, want %+v", number, choice, row)
		}
		seen[choice.action] = true
	}
	if !strings.HasPrefix(strings.TrimSpace(lines[len(want)]), "0  Back ") {
		t.Fatalf("missing final Back: %q", lines[len(want)])
	}
	for _, invalid := range []string{"", "0", "-1", "+1", "01", "1x", strconv.Itoa(len(want) + 1), "99999999999999999999999", "not an action"} {
		if got, ok := choices.resolve(invalid); ok {
			t.Fatalf("unlisted input %q resolved to %+v", invalid, got)
		}
	}
}

func TestSelectedTunnelVisibleNumbering(t *testing.T) {
	status := expectedMenuRow{"status", "Local status", ""}
	traffic := expectedMenuRow{"traffic", "Live traffic", ""}
	common := []expectedMenuRow{
		{"diagnose", "Check connection", ""},
		{"share", "Share Setup Link", "SHOW"},
		{"details", "Connection details", ""},
		{"remove", "Remove this tunnel", "REMOVE"},
		{"delete-handoff", "Delete receiver link", "DELETE"},
	}
	repair := expectedMenuRow{"repair", "Repair tunnel", "REPAIR"}
	mtu := expectedMenuRow{"mtu", "Edit MTU", "APPLY"}
	queue := expectedMenuRow{"tx-queue", "Edit TX Queue", "APPLY"}
	replace := expectedMenuRow{"replace", "Replace transport", "STAGE"}
	pause := expectedMenuRow{"pause", "Pause tunnel", "PAUSE"}
	restart := expectedMenuRow{"restart", "Restart tunnel", "RESTART"}
	resume := expectedMenuRow{"resume", "Resume tunnel", "RESUME"}
	reapply := expectedMenuRow{"pause", "Reapply pause", "PAUSE"}
	connect := expectedMenuRow{"connect-ipsec", "Connect IPsec", "CONNECT"}
	rpFilter := expectedMenuRow{"fix-rp-filter", "Fix rp_filter", "NETWORK"}
	for _, b := range []domain.Backend{domain.BackendGRE, domain.BackendIPIP, domain.BackendL2TPv3, domain.BackendWireGuard, domain.BackendWireGuardWSS, domain.BackendWireGuardQUIC, domain.BackendMASQUE, domain.BackendIPsec, domain.BackendSpoof} {
		for _, paused := range []bool{false, true} {
			for _, tty := range []bool{false, true} {
				for _, replacement := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/paused=%t/tty=%t/replacement=%t", b, paused, tty, replacement), func(t *testing.T) {
						want := []expectedMenuRow{status}
						if tty && !paused {
							want = append(want, traffic)
						}
						want = append(want, common...)
						switch {
						case b == domain.BackendSpoof:
							if paused {
								want = append(want, rpFilter, resume, reapply, queue)
							} else {
								want = append(want, rpFilter, repair, pause, restart, queue)
							}
						case paused:
							want = append(want, mtu, resume, reapply, queue)
						default:
							if b == domain.BackendIPsec {
								want = append(want, connect)
							}
							want = append(want, repair, mtu, pause, restart, queue)
						}
						if replacement {
							want = append(want, replace)
						}
						choices := selectedTunnelChoices(state.LinkRecord{Desired: domain.Link{Backend: b}, Paused: paused}, tty, replacement)
						assertVisibleNumberedChoices(t, choices, want)
						for shortcut, action := range map[string]string{"S": "status", "d": "diagnose", "E": "share", "i": "details", "R": "remove"} {
							if got, ok := choices.resolve(shortcut); !ok || got.action != action {
								t.Fatalf("shortcut %q resolved to %+v, want %s", shortcut, got, action)
							}
						}
					})
				}
			}
		}
	}
}

func TestReplacementProgressVisibleNumbering(t *testing.T) {
	rollback := expectedMenuRow{"rollback", "Roll back", "ROLLBACK"}
	for _, tc := range []struct {
		phase state.ReplacementPhase
		want  []expectedMenuRow
	}{
		{state.ReplacementStaged, []expectedMenuRow{
			{"peer-setup", "Share successor Setup Link", ""},
			{"cutover", "Cut over this server", "CUTOVER"},
			{"rollback", "Cancel staged replacement", "ROLLBACK"},
		}},
		{state.ReplacementTrial, []expectedMenuRow{
			{"verify", "Verify local successor", ""},
			{"check", "Check successor connection", ""},
			{"commit", "Commit replacement", "COMMIT"},
			rollback,
			{"continue", "Continue / repair trial", "CONTINUE"},
		}},
		{state.ReplacementSwitching, []expectedMenuRow{
			{"continue", "Continue cutover", "CONTINUE"},
			rollback,
		}},
		{state.ReplacementCommitting, []expectedMenuRow{{"continue", "Continue recorded decision", "CONTINUE"}}},
		{state.ReplacementRollingBack, []expectedMenuRow{{"continue", "Continue recorded decision", "CONTINUE"}}},
		{"unknown", nil},
	} {
		t.Run(string(tc.phase), func(t *testing.T) {
			assertVisibleNumberedChoices(t, replacementProgressChoices(tc.phase), tc.want)
		})
	}
}
