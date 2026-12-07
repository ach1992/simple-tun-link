package spoofhost

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Models an independently observable exact iptables rule set. Dispatch
// failures can happen before or after the actual effect, including in undo.
type ingressTxnFixture struct {
	rules []string
	fail  func(string, string) (bool, bool)
}

func (f *ingressTxnFixture) run(ctx context.Context, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(args) < 2 {
		return "", errors.New("invalid fixture command")
	}
	op := args[0]
	if op == "-S" {
		return "-P INPUT DROP\n" + strings.Join(f.rules, "\n"), nil
	}
	offset := 2
	if op == "-I" {
		offset = 3
	}
	row := "-A INPUT " + strings.Join(args[offset:], " ")
	index := slices.Index(f.rules, row)
	if op == "-C" {
		if index >= 0 {
			return "", nil
		}
		return "", errors.New("rule absent")
	}
	before, after := false, false
	if f.fail != nil {
		before, after = f.fail(op, row)
	}
	if before {
		return "", errors.New("injected pre-effect error")
	}
	switch op {
	case "-I":
		position, err := strconv.Atoi(args[2])
		if err != nil || position < 1 || position > len(f.rules)+1 {
			return "", errors.New("invalid rule position")
		}
		f.rules = slices.Insert(f.rules, position-1, row)
	case "-D":
		if index < 0 {
			return "", errors.New("rule absent")
		}
		f.rules = slices.Delete(f.rules, index, index+1)
	default:
		return "", errors.New("unexpected fixture operation")
	}
	if after {
		return "", errors.New("injected post-effect error")
	}
	return "", nil
}

func TestIngressTransactionCompensatesBothRemovedAndAddedRules(t *testing.T) {
	l := ingressFixture(t, "auto")
	rules, err := ingressRules(l)
	if err != nil {
		t.Fatal(err)
	}
	rules = rules[:3]
	row := func(r managedIngress) string {
		args, _, err := r.args(l)
		if err != nil {
			t.Fatal(err)
		}
		return "-A INPUT " + strings.Join(args, " ")
	}
	a, b, c := row(rules[0]), row(rules[1]), row(rules[2])
	sibling := "-A INPUT -i unrelated -j DROP"
	for _, mode := range []string{"success-undo", "add-before", "add-after", "delete-after", "undo-failure"} {
		t.Run(mode, func(t *testing.T) {
			f := &ingressTxnFixture{rules: []string{sibling, a}}
			f.fail = func(op, r string) (bool, bool) {
				switch mode {
				case "add-before":
					return op == "-I" && r == c, false
				case "add-after":
					return false, op == "-I" && r == c
				case "delete-after":
					return false, op == "-D" && r == a
				case "undo-failure":
					return op == "-D" && r == b, op == "-I" && r == c
				}
				return false, false
			}
			undo, err := applyIngressChanges(context.Background(), f.run, l, rules, func(r managedIngress) (bool, error) { return r != rules[0], nil })
			if mode == "success-undo" {
				if err != nil || undo == nil || slices.Contains(f.rules, a) || !slices.Contains(f.rules, b) || !slices.Contains(f.rules, c) {
					t.Fatalf("unexpected apply: %v, %v", f.rules, err)
				}
				if err := undo(context.Background()); err != nil {
					t.Fatal(err)
				}
				if err := undo(context.Background()); err != nil {
					t.Fatalf("repeat compensation: %v", err)
				}
			} else if err == nil {
				t.Fatal("fault not reported")
			}
			if mode == "undo-failure" {
				if stlerr.CodeOf(err) != stlerr.CodeRollback || !slices.Contains(f.rules, b) || slices.Contains(f.rules, a) || slices.Contains(f.rules, c) || !slices.Contains(f.rules, sibling) {
					t.Fatalf("incomplete rollback evidence lost or other rule affected: %v %v", err, f.rules)
				}
			} else if !slices.Equal(f.rules, []string{sibling, a}) {
				t.Fatalf("original rules not restored: %v", f.rules)
			}
		})
	}
}

func TestIngressRollbackAcceptsOnlyVerifiedLostACK(t *testing.T) {
	l := ingressFixture(t, "udp")
	rules, err := ingressRules(l)
	if err != nil {
		t.Fatal(err)
	}
	f := &ingressTxnFixture{}
	undo, err := applyIngressChanges(context.Background(), f.run, l, rules, func(managedIngress) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	f.fail = func(op, row string) (bool, bool) { return false, op == "-D" }
	if err := undo(context.Background()); err != nil || len(f.rules) != 0 {
		t.Fatalf("verified rollback incorrectly failed: %v %v", err, f.rules)
	}
}

func TestIngressTransactionRejectsInvalidInventoryAfterCheckFailure(t *testing.T) {
	l := ingressFixture(t, "auto")
	rules, err := ingressRules(l)
	if err != nil || len(rules) == 0 {
		t.Fatal("fixture rules", err)
	}
	for _, listing := range []string{"", "-A INPUT -j ACCEPT", "-P FORWARD ACCEPT", "-P INPUT ACCEPT\n-A FORWARD -j DROP", "-P INPUT INVALID", "-P INPUT ACCEPT\n-A INPUT -i eth9 -j DROP"} {
		run := func(_ context.Context, args ...string) (string, error) {
			if args[0] == "-S" {
				return listing, nil
			}
			if args[0] == "-C" {
				return "", errors.New("fixture exact check failed")
			}
			t.Fatalf("read-only observation mutated INPUT: %v", args)
			return "", nil
		}
		got, _, err := inspectIngressRule(context.Background(), run, l, rules[0])
		valid := strings.HasPrefix(listing, "-P INPUT ACCEPT\n-A INPUT ")
		if got || (err == nil) != valid {
			t.Fatalf("listing=%q present=%t err=%v", listing, got, err)
		}
	}
}
