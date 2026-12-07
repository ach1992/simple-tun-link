package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const firewallWaitSeconds = "5"

// InboundFirewallRule is the narrow host-firewall surface needed by tunnel
// backends: permit one peer/protocol tuple (and, for UDP, one destination port)
// on one concrete underlay interface. STL does not manage general firewall
// policy, forwarding, NAT, or arbitrary user rules.
type InboundFirewallRule struct {
	Peer            netip.Addr
	Local           netip.Addr
	InputInterface  string
	Protocol        uint8
	DestinationPort uint16
}

func (r InboundFirewallRule) Validate() error {
	if !r.Peer.IsValid() || r.Peer.IsUnspecified() || r.Peer.IsMulticast() {
		return fmt.Errorf("firewall peer must be a concrete unicast address")
	}
	if !r.Local.IsValid() || r.Local.IsUnspecified() || r.Local.IsMulticast() {
		return fmt.Errorf("firewall local address must be a concrete unicast address")
	}
	if r.Local.BitLen() != r.Peer.BitLen() {
		return fmt.Errorf("firewall local and peer addresses must use the same family")
	}
	if err := validateFirewallInterface(r.InputInterface); err != nil {
		return err
	}
	if r.Protocol == 0 {
		return fmt.Errorf("firewall IP protocol is required")
	}
	if r.Protocol == 17 {
		if r.DestinationPort == 0 {
			return fmt.Errorf("UDP firewall rule requires a destination port")
		}
	} else if r.DestinationPort != 0 {
		return fmt.Errorf("destination port is only valid for UDP firewall rules")
	}
	return nil
}

func validateFirewallInterface(name string) error {
	if name == "" || len(name) > 15 {
		return fmt.Errorf("firewall input interface must be a valid Linux interface name")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_', r == '-', r == '.', r == ':':
		default:
			return fmt.Errorf("firewall input interface contains unsupported characters")
		}
	}
	return nil
}

// IPTablesFirewall applies only exact INPUT allow rules. It uses the xtables
// compatibility commands because current Debian/Ubuntu installations may map
// those commands to either the legacy or nftables backend while retaining the
// same narrow rule semantics. All mutation remains argv-based and ownership is
// carried in an exact comment marker.
type IPTablesFirewall struct {
	Runner          Runner
	Locks           *state.LockManager
	IPTablesBinary  string
	IP6TablesBinary string
}

// InboundFirewallClaim returns the exact secret-free ownership claim for one
// STL-managed inbound rule so backend resource plans and firewall mutation use
// the same identity.
func InboundFirewallClaim(id domain.LinkID, rule InboundFirewallRule) (domain.ResourceClaim, error) {
	if err := id.Validate(); err != nil {
		return domain.ResourceClaim{}, err
	}
	if err := rule.Validate(); err != nil {
		return domain.ResourceClaim{}, err
	}
	return firewallClaim(id, rule), nil
}

// HasInbound is a read-only exact ownership check for the rule managed by
// EnsureInbound/RemoveInbound.
func (f IPTablesFirewall) HasInbound(ctx context.Context, id domain.LinkID, rule InboundFirewallRule) (bool, error) {
	if err := id.Validate(); err != nil {
		return false, err
	}
	if err := rule.Validate(); err != nil {
		return false, err
	}
	if f.Runner == nil {
		return false, fmt.Errorf("firewall runner is required")
	}
	return f.ruleExists(ctx, f.binary(rule.Peer), firewallRuleArgs(id, rule))
}

// HasOwnedInbound reports whether the INPUT chain still contains any rule
// carrying this Link's STL ownership marker. Backends use it to fail closed
// when route changes prevent reconstructing the exact original rule.
func (f IPTablesFirewall) HasOwnedInbound(ctx context.Context, id domain.LinkID, ipv6 bool) (bool, error) {
	if err := id.Validate(); err != nil {
		return false, err
	}
	if f.Runner == nil {
		return false, fmt.Errorf("firewall runner is required")
	}
	binary := f.IPTablesBinary
	if ipv6 {
		binary = f.IP6TablesBinary
	}
	if binary == "" {
		if ipv6 {
			binary = "ip6tables"
		} else {
			binary = "iptables"
		}
	}
	result, err := f.Runner.Run(ctx, binary, "-w", firewallWaitSeconds, "-S", "INPUT")
	if err != nil {
		return false, fmt.Errorf("list INPUT firewall rules: %w", err)
	}
	if err := ValidateInputInventory(string(result.Stdout)); err != nil {
		return false, err
	}
	prefix := "stl:" + string(id) + ":"
	for _, line := range strings.Split(string(result.Stdout), "\n") {
		fields, _ := InputInventoryFields(line)
		if strings.HasPrefix(InputComment(fields), prefix) {
			return true, nil
		}
	}
	return false, nil
}

// EnsureInbound ensures one exact STL-owned allow rule. New rules are appended
// so pre-existing administrator policy keeps precedence. The returned undo
// removes only a rule added by this call. No chain flush, policy change, or
// unrelated rule mutation is ever performed.
func (f IPTablesFirewall) EnsureInbound(ctx context.Context, id domain.LinkID, rule InboundFirewallRule) (func(context.Context) error, bool, error) {
	if err := f.validateMutation(id, rule, true); err != nil {
		return nil, false, err
	}
	claim := firewallClaim(id, rule)
	release, err := f.Locks.Acquire(ctx, []domain.ResourceClaim{claim})
	if err != nil {
		return nil, false, err
	}
	defer release()

	undoLocked, changed, err := f.EnsureInboundLocked(ctx, id, rule)
	if err != nil {
		return nil, false, err
	}
	undo := func(undoCtx context.Context) error {
		if err := undoCtx.Err(); err != nil {
			return err
		}
		undoRelease, err := f.Locks.Acquire(undoCtx, []domain.ResourceClaim{claim})
		if err != nil {
			return err
		}
		defer undoRelease()
		return undoLocked(undoCtx)
	}
	return undo, changed, nil
}

// EnsureInboundLocked performs the exact mutation without acquiring the
// firewall resource lock. It is for callers such as the canonical Engine that
// already hold InboundFirewallClaim for the full apply/rollback transaction.
// The returned undo likewise assumes that same ownership lock remains held.
func (f IPTablesFirewall) EnsureInboundLocked(ctx context.Context, id domain.LinkID, rule InboundFirewallRule) (func(context.Context) error, bool, error) {
	if err := f.validateMutation(id, rule, false); err != nil {
		return nil, false, err
	}
	binary := f.binary(rule.Peer)
	args := firewallRuleArgs(id, rule)
	exists, err := f.ruleExists(ctx, binary, args)
	if err != nil {
		return nil, false, err
	}
	if exists {
		return func(context.Context) error { return nil }, false, nil
	}

	if err := f.appendExact(ctx, binary, args); err != nil {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		rollbackErr := f.restoreRuleAbsent(c, binary, args)
		return nil, false, errors.Join(err, wrapFirewallError("restore pre-add firewall state", rollbackErr))
	}

	verified, verifyErr := f.ruleExists(ctx, binary, args)
	if verifyErr != nil || !verified {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		rollbackErr := f.restoreRuleAbsent(c, binary, args)
		if verifyErr != nil {
			return nil, false, errors.Join(
				fmt.Errorf("verify STL firewall rule: %w", verifyErr),
				wrapFirewallError("restore pre-add firewall state", rollbackErr),
			)
		}
		return nil, false, errors.Join(
			fmt.Errorf("verify STL firewall rule: rule not found after add"),
			wrapFirewallError("restore pre-add firewall state", rollbackErr),
		)
	}

	undo := func(undoCtx context.Context) error {
		if err := undoCtx.Err(); err != nil {
			return err
		}
		return f.restoreRuleAbsent(undoCtx, binary, args)
	}
	return undo, true, nil
}

// RemoveInbound removes only the exact STL-owned rule identified by the same
// Link ID and canonical rule fields used at creation time. If the delete
// command or its verification is ambiguous, the operation reports failure and
// attempts to restore the exact pre-operation owned rule.
func (f IPTablesFirewall) RemoveInbound(ctx context.Context, id domain.LinkID, rule InboundFirewallRule) (bool, error) {
	if err := f.validateMutation(id, rule, true); err != nil {
		return false, err
	}
	claim := firewallClaim(id, rule)
	release, err := f.Locks.Acquire(ctx, []domain.ResourceClaim{claim})
	if err != nil {
		return false, err
	}
	defer release()
	_, changed, err := f.RemoveInboundLocked(ctx, id, rule)
	return changed, err
}

// RemoveInboundLocked is the caller-held-lock counterpart of RemoveInbound.
// The caller must hold InboundFirewallClaim throughout mutation and any
// compensation so Engine resource locking is never recursively reacquired.
func (f IPTablesFirewall) RemoveInboundLocked(ctx context.Context, id domain.LinkID, rule InboundFirewallRule) (func(context.Context) error, bool, error) {
	if err := f.validateMutation(id, rule, false); err != nil {
		return nil, false, err
	}
	binary, args := f.binary(rule.Peer), firewallRuleArgs(id, rule)
	exists, listing, err := f.inspectRule(ctx, binary, args)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	marker, err := firewallMarkerFromArgs(args)
	if err != nil {
		return nil, false, err
	}
	position, others := InputRulePosition(listing, marker)
	if position <= 0 {
		return nil, false, fmt.Errorf("original INPUT rule ordering unverified")
	}
	undo := func(c context.Context) error { return f.restoreRulePresent(c, binary, args, position, others, listing) }
	fail := func(original error) (func(context.Context) error, bool, error) {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return nil, false, errors.Join(original, wrapFirewallError("restore pre-delete firewall state", undo(c)))
	}
	if err := f.deleteExact(ctx, binary, args); err != nil {
		return fail(err)
	}
	stillExists, verifyErr := f.ruleExists(ctx, binary, args)
	if verifyErr != nil {
		return fail(verifyErr)
	}
	if stillExists {
		return fail(fmt.Errorf("STL firewall rule still exists after exact delete"))
	}
	return undo, true, nil
}

func (f IPTablesFirewall) validateMutation(id domain.LinkID, rule InboundFirewallRule, requireLocks bool) error {
	if err := id.Validate(); err != nil {
		return err
	}
	if err := rule.Validate(); err != nil {
		return err
	}
	if f.Runner == nil {
		return fmt.Errorf("firewall runner is required")
	}
	if requireLocks && f.Locks == nil {
		return fmt.Errorf("firewall lock manager is required")
	}
	return nil
}

func (f IPTablesFirewall) binary(peer netip.Addr) string {
	if peer.Is6() {
		if f.IP6TablesBinary != "" {
			return f.IP6TablesBinary
		}
		return "ip6tables"
	}
	if f.IPTablesBinary != "" {
		return f.IPTablesBinary
	}
	return "iptables"
}

// ruleExists treats only a successful -C as positive proof of exact presence.
// Any -C failure is ambiguous across supported xtables implementations, so a
// successful read-only INPUT listing must independently prove that the STL
// ownership marker is absent before this function can report absence.
func (f IPTablesFirewall) ruleExists(ctx context.Context, binary string, ruleArgs []string) (bool, error) {
	exists, _, err := f.inspectRule(ctx, binary, ruleArgs)
	return exists, err
}

// Every transaction uses the same complete inventory and exact check. A
// unique marker plus a successful -C establishes exact presence, while a
// failed check and a valid marker-free inventory establish absence.
func (f IPTablesFirewall) inspectRule(ctx context.Context, binary string, ruleArgs []string) (bool, string, error) {
	marker, err := firewallMarkerFromArgs(ruleArgs)
	if err != nil {
		return false, "", err
	}
	_, checkErr := f.Runner.Run(ctx, binary, append([]string{"-w", firewallWaitSeconds, "-C", "INPUT"}, ruleArgs...)...)
	result, listErr := f.Runner.Run(ctx, binary, "-w", firewallWaitSeconds, "-S", "INPUT")
	if listErr != nil {
		return false, "", errors.Join(checkErr, fmt.Errorf("list INPUT firewall rules: %w", listErr))
	}
	listing := string(result.Stdout)
	if err := ValidateInputInventory(listing); err != nil {
		return false, "", errors.Join(checkErr, err)
	}
	count := InputMarkerCount(listing, marker)
	if checkErr == nil && count == 1 {
		return true, listing, nil
	}
	if checkErr != nil && count == 0 {
		return false, listing, nil
	}
	return false, "", errors.Join(checkErr, fmt.Errorf("STL firewall exact check and unique ownership inventory disagree"))
}

func (f IPTablesFirewall) appendExact(ctx context.Context, binary string, ruleArgs []string) error {
	appendArgs := append([]string{"-w", firewallWaitSeconds, "-A", "INPUT"}, ruleArgs...)
	if _, err := RunLocalEffect(ctx, f.Runner, "firewall", binary, appendArgs...); err != nil {
		return fmt.Errorf("append STL firewall rule: %w", err)
	}
	return nil
}

func (f IPTablesFirewall) deleteExact(ctx context.Context, binary string, ruleArgs []string) error {
	deleteArgs := append([]string{"-w", firewallWaitSeconds, "-D", "INPUT"}, ruleArgs...)
	if _, err := RunLocalEffect(ctx, f.Runner, "firewall", binary, deleteArgs...); err != nil {
		return fmt.Errorf("remove STL firewall rule: %w", err)
	}
	return nil
}

// restoreRuleAbsent reconciles an ambiguous add/verification failure back to
// the pre-add state. An exact delete is safe because absence was established
// before the attempted add and the rule carries this operation's ownership
// marker. A delete error is tolerated only when read-only inspection
// independently proves the owned marker is absent afterward.
func (f IPTablesFirewall) restoreRuleAbsent(ctx context.Context, binary string, ruleArgs []string) error {
	exists, err := f.ruleExists(ctx, binary, ruleArgs)
	if err != nil || !exists {
		return err
	}
	deleteErr := f.deleteExact(ctx, binary, ruleArgs)
	exists, inspectErr := f.ruleExists(ctx, binary, ruleArgs)
	if inspectErr != nil {
		return errors.Join(deleteErr, fmt.Errorf("verify STL firewall rollback: %w", inspectErr))
	}
	if exists {
		return errors.Join(deleteErr, fmt.Errorf("STL firewall rule remains after rollback"))
	}
	return nil
}

// Restore the original exact position only if all other rules still match
// the pre-delete observation. Never guess an insertion point or modify a
// foreign rule. A lost ACK is accepted only after exact ordered readback.
func (f IPTablesFirewall) restoreRulePresent(ctx context.Context, binary string, ruleArgs []string, position int, others []string, original string) error {
	exists, listing, err := f.inspectRule(ctx, binary, ruleArgs)
	if err != nil {
		return err
	}
	marker, err := firewallMarkerFromArgs(ruleArgs)
	if err != nil {
		return err
	}
	currentPosition, currentOthers := InputRulePosition(listing, marker)
	if !slices.Equal(others, currentOthers) || (exists && currentPosition != position) {
		return fmt.Errorf("original INPUT rule ordering cannot be verified; preserve current rules")
	}
	if exists {
		if strings.TrimSpace(listing) != strings.TrimSpace(original) {
			return fmt.Errorf("original INPUT rule contents changed")
		}
		return nil
	}
	args := append([]string{"-w", firewallWaitSeconds, "-I", "INPUT", strconv.Itoa(position)}, ruleArgs...)
	_, writeErr := RunLocalEffect(ctx, f.Runner, "firewall", binary, args...)
	exists, listing, err = f.inspectRule(ctx, binary, ruleArgs)
	if err == nil && exists && strings.TrimSpace(listing) == strings.TrimSpace(original) {
		return nil
	}
	return errors.Join(writeErr, err, fmt.Errorf("original INPUT rule ordering not restored"))
}

func firewallRuleArgs(id domain.LinkID, rule InboundFirewallRule) []string {
	bits := 32
	if rule.Peer.Is6() {
		bits = 128
	}
	args := []string{
		"-i", rule.InputInterface,
		"-s", netip.PrefixFrom(rule.Peer, bits).String(),
		"-d", netip.PrefixFrom(rule.Local, bits).String(),
		"-p", strconv.Itoa(int(rule.Protocol)),
	}
	if rule.Protocol == 17 {
		args = append(args, "-m", "udp", "--dport", strconv.Itoa(int(rule.DestinationPort)))
	}
	args = append(args,
		"-m", "comment", "--comment", firewallMarker(id, rule),
		"-j", "ACCEPT",
	)
	return args
}

func firewallMarkerFromArgs(ruleArgs []string) (string, error) {
	for i := 0; i+1 < len(ruleArgs); i++ {
		if ruleArgs[i] == "--comment" {
			if ruleArgs[i+1] == "" {
				break
			}
			return ruleArgs[i+1], nil
		}
	}
	return "", fmt.Errorf("STL firewall rule is missing ownership marker")
}

func firewallClaim(id domain.LinkID, rule InboundFirewallRule) domain.ResourceClaim {
	return domain.ResourceClaim{Kind: domain.ResourceFirewall, Key: firewallMarker(id, rule)}
}

func firewallMarker(id domain.LinkID, rule InboundFirewallRule) string {
	canonical := strings.Join([]string{
		rule.Peer.String(),
		rule.Local.String(),
		rule.InputInterface,
		strconv.Itoa(int(rule.Protocol)),
		strconv.Itoa(int(rule.DestinationPort)),
	}, "|")
	sum := sha256.Sum256([]byte(canonical))
	return "stl:" + string(id) + ":" + hex.EncodeToString(sum[:8])
}

func wrapFirewallError(operation string, err error) error {
	if err == nil {
		return nil
	}
	// The outer backend may successfully compensate its own interface
	// even though this independent host effect remains unverified.
	return stlerr.Wrap(stlerr.CodeRollback, "firewall", "", "", operation+" failed", err)
}
