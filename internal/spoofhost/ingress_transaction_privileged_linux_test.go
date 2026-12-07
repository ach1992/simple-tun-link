//go:build linux

package spoofhost

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// Real iptables effects only inside an explicitly isolated network namespace.
// No carrier traffic, host firewall changes, or public listeners are used.
func TestPrivilegedSpoofIngressRollback(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("STL_SPOOF_STARTUP_ACCEPTANCE") != "1" {
		t.Skip("requires root and an explicitly disposable network namespace")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self == initial {
		t.Fatal("requires network namespace separate from PID 1")
	}
	ctx := context.Background()
	baseline, err := runIngress(ctx, "-S", "INPUT")
	if err != nil || strings.TrimSpace(baseline) != "-P INPUT ACCEPT" {
		t.Fatalf("expected pristine INPUT chain: %q %v", baseline, err)
	}
	link := ingressFixture(t, "udp")
	link.Spoof.IngressInterface = "lo"
	rules, err := ingressRules(link)
	if err != nil || len(rules) < 2 {
		t.Fatalf("fixture rules: %v", err)
	}
	sibling := []string{"-i", "lo", "-m", "comment", "--comment", "stl-test-unrelated", "-j", "DROP"}
	if _, err = runIngress(ctx, append([]string{"-A", "INPUT"}, sibling...)...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, r := range rules {
			args, _, e := r.args(link)
			if e == nil {
				_, _ = runIngress(ctx, append([]string{"-D", "INPUT"}, args...)...)
			}
		}
		_, _ = runIngress(ctx, append([]string{"-D", "INPUT"}, sibling...)...)
		got, e := runIngress(ctx, "-S", "INPUT")
		if e != nil || got != baseline {
			t.Errorf("fixture cleanup differs from baseline: %v", e)
		}
	})
	args, _, err := rules[0].args(link)
	if err != nil {
		t.Fatal(err)
	}
	// Original managed exception follows unrelated DROP; undo must not promote it.
	if _, err = runIngress(ctx, append([]string{"-A", "INPUT"}, args...)...); err != nil {
		t.Fatal(err)
	}
	before, err := runIngress(ctx, "-S", "INPUT")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"delete", "add", "success"} {
		t.Run(mode, func(t *testing.T) {
			injected := false
			run := func(c context.Context, a ...string) (string, error) {
				out, e := runIngress(c, a...)
				if e == nil && !injected && ((mode == "delete" && a[0] == "-D") || (mode == "add" && a[0] == "-I")) {
					injected = true
					return out, errors.New("injected lost acknowledgement after real kernel effect")
				}
				return out, e
			}
			undo, e := applyIngressChanges(ctx, run, link, rules[:2], func(r managedIngress) (bool, error) { return r != rules[0], nil })
			if mode == "success" {
				if e != nil || undo == nil {
					t.Fatalf("apply: %v", e)
				}
				if e = undo(ctx); e != nil {
					t.Fatalf("undo: %v", e)
				}
			} else if !injected || e == nil {
				t.Fatalf("post-effect failure not exercised: %v", e)
			}
			after, e := runIngress(ctx, "-S", "INPUT")
			if e != nil || after != before {
				t.Fatalf("original exact INPUT ordering not restored: %q %v", after, e)
			}
		})
	}
}
