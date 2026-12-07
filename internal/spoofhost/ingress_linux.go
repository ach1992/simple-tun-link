//go:build linux

package spoofhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	spoofcarrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// managedIngress is an operator-opt-in, Link-owned INPUT allow; default firewall
// policy and every unrelated rule remain untouched. We use the IPv4 iptables
// compatibility CLI, which may be backed by iptables-nft or legacy. This does
// not claim to override independent nftables chains, provider ACLs or rp_filter.
type managedIngress struct {
	endpoint netip.AddrPort
	protocol string
	private  bool // decrypted peer -> local TUN INPUT, not an outer receiver
}

func ingressRules(link domain.Link) ([]managedIngress, error) {
	if !link.Spoof.ManageIngress {
		return nil, nil
	}
	if link.Spoof.IngressInterface == "" {
		return nil, errors.New("managed Spoof ingress requires explicit --ingress-device")
	}
	local := receiveBindEndpoint(link)
	other, err := domain.ParseSpoofAlternates(link.Spoof.BindAlternates, local)
	if err != nil {
		return nil, err
	}
	endpoints := append([]netip.AddrPort{local}, other...)
	names := []string{"udp", "icmp", "tcp", "gre", "ipip", "proto58", "l2tpv3"}
	outer := link.Spoof.OuterProtocol
	if outer != "" && outer != "auto" {
		names = []string{outer}
	}
	// Both protocol-58 wire variants use the same IPv4 protocol number, so
	// only one narrowly-scoped underlying allow is necessary.
	if outer == "proto58-echo" {
		names = []string{"proto58"}
	}
	out := make([]managedIngress, 0, len(endpoints)*len(names)+1)
	for _, ep := range endpoints {
		for _, profile := range names {
			out = append(out, managedIngress{endpoint: ep, protocol: profile})
		}
	}
	// A host-wide INPUT DROP can permit an authenticated outer handshake
	// while silently dropping its decrypted private IPv4 packets as they
	// enter the local TUN. Inspect and, only when blocked, admit the exact
	// peer -> local private pair through this Link-owned TUN interface.
	out = append(out, managedIngress{protocol: "private", private: true})
	return out, nil
}
func (r managedIngress) args(link domain.Link) ([]string, string, error) {
	if r.private {
		if r.protocol != "private" || !link.Addresses.Local.Addr().Is4() || !link.Addresses.Peer.Addr().Is4() {
			return nil, "", errors.New("Spoof private TUN ingress requires exact IPv4 peers")
		}
		name, err := spoofcarrier.TunnelName(link.ID)
		if err != nil {
			return nil, "", err
		}
		local, peer := link.Addresses.Local.Addr().String(), link.Addresses.Peer.Addr().String()
		args := []string{"-i", name, "-s", peer + "/32", "-d", local + "/32"}
		canonical := string(link.ID) + "|private|" + name + "|" + peer + "|" + local
		digest := sha256.Sum256([]byte(canonical))
		marker := "stl:spoof:" + string(link.ID) + ":" + hex.EncodeToString(digest[:8])
		args = append(args, "-m", "comment", "--comment", marker, "-j", "ACCEPT")
		return args, marker, nil
	}
	if !r.endpoint.Addr().Is4() || r.endpoint.Port() == 0 {
		return nil, "", errors.New("invalid managed Spoof receiver")
	}
	args := []string{"-i", link.Spoof.IngressInterface, "-d", r.endpoint.Addr().String() + "/32"}
	protocol := r.protocol
	if protocol == "proto58-echo" {
		protocol = "proto58"
	}
	switch protocol {
	case "udp":
		args = append(args, "-p", "udp", "--dport", strconv.Itoa(int(r.endpoint.Port())))
	case "tcp":
		args = append(args, "-p", "tcp", "--dport", strconv.Itoa(int(r.endpoint.Port())))
	case "icmp":
		args = append(args, "-p", "icmp", "--icmp-type", "echo-reply")
	case "gre":
		args = append(args, "-p", "47")
	case "ipip":
		args = append(args, "-p", "4")
	case "proto58":
		args = append(args, "-p", "58")
	case "l2tpv3":
		args = append(args, "-p", "115")
	default:
		return nil, "", fmt.Errorf("unsupported Spoof ingress profile %q", r.protocol)
	}
	canonical := string(link.ID) + "|" + link.Spoof.IngressInterface + "|" + r.endpoint.String() + "|" + protocol
	digest := sha256.Sum256([]byte(canonical))
	marker := "stl:spoof:" + string(link.ID) + ":" + hex.EncodeToString(digest[:8])
	args = append(args, "-m", "comment", "--comment", marker, "-j", "ACCEPT")
	return args, marker, nil
}
func readOwnedMarkerCount(output, marker string) int {
	count := 0
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "--comment" && strings.Trim(fields[i+1], "\"'") == marker {
				count++
			}
		}
	}
	return count
}

// PreflightIngressPrerequisites is read-only. It runs before writing a
// confidential Setup Code so unavailable firewall backends do not create
// a misleading half-provisioned Link.
func PreflightIngressPrerequisites(ctx context.Context, link domain.Link) error {
	if err := validateReceiveBindings(link); err != nil {
		return err
	}
	if !link.Spoof.ManageIngress {
		return nil
	}
	if _, err := ingressRules(link); err != nil {
		return err
	}
	if err := validateIngressDevice(link); err != nil {
		return err
	}
	if _, err := ingressExecutable(); err != nil {
		return err
	}
	if _, err := runIngress(ctx, "-S", "INPUT"); err != nil {
		return fmt.Errorf("managed Spoof INPUT inspection prerequisite: %w", err)
	}
	return nil
}

func ingressExecutable() (string, error) {
	for _, path := range []string{"/usr/sbin/iptables", "/sbin/iptables"} {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	return "", errors.New("managed Spoof ingress needs iptables (iptables-nft or legacy); install the supported host firewall CLI or disable explicit --manage-ingress")
}
func runIngress(ctx context.Context, args ...string) (string, error) {
	executable, err := ingressExecutable()
	if err != nil {
		return "", err
	}
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Never run a shell or infer untrusted rule names; fixed INPUT only.
	command := exec.CommandContext(c, executable, append([]string{"-w", "5"}, args...)...)
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	bytes, err := command.CombinedOutput()
	if len(bytes) > 2*1024*1024 {
		return "", errors.New("Spoof iptables inventory exceeded bounded diagnostic buffer")
	}
	if err != nil {
		return "", fmt.Errorf("iptables %v: %w: %s", args, err, strings.TrimSpace(string(bytes)))
	}
	return string(bytes), nil
}

type ingressRunner func(context.Context, ...string) (string, error)

func checkIngress(ctx context.Context, link domain.Link, r managedIngress) (bool, error) {
	return checkIngressWith(ctx, runIngress, link, r)
}

func checkIngressWith(ctx context.Context, run ingressRunner, link domain.Link, r managedIngress) (bool, error) {
	present, _, err := inspectIngressRule(ctx, run, link, r)
	return present, err
}

func inspectIngressRule(ctx context.Context, run ingressRunner, link domain.Link, r managedIngress) (bool, string, error) {
	args, marker, err := r.args(link)
	if err != nil {
		return false, "", err
	}
	_, checkErr := run(ctx, append([]string{"-C", "INPUT"}, args...)...)
	listing, inspectErr := run(ctx, "-S", "INPUT")
	if inspectErr != nil {
		return false, "", fmt.Errorf("inspect exact Spoof INPUT firewall: %w", inspectErr)
	}
	count := readOwnedMarkerCount(listing, marker)
	if count > 1 {
		return false, "", fmt.Errorf("multiple rules with exact Spoof Link firewall ownership marker %s", marker)
	}
	if checkErr == nil {
		if count != 1 {
			return false, "", fmt.Errorf("Spoof firewall check succeeded but exact ownership marker absent %s", marker)
		}
		return true, listing, nil
	}
	if count != 0 {
		return false, "", fmt.Errorf("Spoof firewall ownership marker exists but exact rule could not be verified: %s: %w", marker, checkErr)
	}
	return false, listing, nil
}
func inspectIngress(ctx context.Context, link domain.Link) (exists, ready bool, err error) {
	rules, err := ingressRules(link)
	if err != nil {
		return false, false, err
	}
	if len(rules) == 0 {
		return false, true, nil
	}
	snapshot, err := runIngress(ctx, "-S", "INPUT")
	if err != nil {
		return false, false, fmt.Errorf("inspect current INPUT policy: %w", err)
	}
	ready = true
	for _, r := range rules {
		required, e := needsIngressException(snapshot, link, r)
		if e != nil {
			return exists, false, e
		}
		present, e := checkIngress(ctx, link, r)
		if e != nil {
			return exists, false, e
		}
		exists = exists || present
		if required != present {
			ready = false
		}
	}
	return exists, ready, nil
}
func validateIngressDevice(link domain.Link) error {
	if !link.Spoof.ManageIngress {
		return nil
	}
	network, err := net.InterfaceByName(link.Spoof.IngressInterface)
	if err != nil || network.Flags&net.FlagUp == 0 {
		return errors.New("Spoof selected ingress device missing or DOWN")
	}
	return validateReceiveBindings(link)
}

// ingressChange records the observed pre-effect state of every rule we
// attempt to change, including an operation that returns an ambiguous ACK.
// The same transaction compensates both additions and removals.
type ingressChange struct {
	rule         managedIngress
	prior        bool
	priorListing string
}

// Capture the position of a removed original relative to the INPUT policy
// and all other rules. Never promote a previously blocked exception to rule
// one merely because compensation had to recreate it.
func ingressPosition(listing, marker string) (int, []string) {
	position, index := 0, 0
	var others []string
	for _, line := range strings.Split(strings.TrimSpace(listing), "\n") {
		if strings.HasPrefix(line, "-A INPUT ") {
			index++
			if readOwnedMarkerCount(line, marker) == 1 {
				position = index
				continue
			}
		}
		others = append(others, line)
	}
	return position, others
}

func ensureIngress(ctx context.Context, link domain.Link) (func(context.Context) error, error) {
	rules, err := ingressRules(link)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return func(context.Context) error { return nil }, nil
	}
	if err := validateIngressDevice(link); err != nil {
		return nil, err
	}
	snapshot, err := runIngress(ctx, "-S", "INPUT")
	if err != nil {
		return nil, fmt.Errorf("inspect INPUT policy before deciding Spoof rule changes: %w", err)
	}
	return applyIngressChanges(ctx, runIngress, link, rules, func(r managedIngress) (bool, error) {
		return needsIngressException(snapshot, link, r)
	})
}

func removeIngress(ctx context.Context, link domain.Link) (func(context.Context) error, error) {
	rules, err := ingressRules(link)
	if err != nil {
		return nil, err
	}
	return applyIngressChanges(ctx, runIngress, link, rules, func(managedIngress) (bool, error) { return false, nil })
}

// applyIngressChanges runs under the caller's canonical Link/resource lock.
// A failed command is not proof of absence or presence; remember its prior
// exact rule before dispatch and independently read it back during undo.
func applyIngressChanges(ctx context.Context, run ingressRunner, link domain.Link, rules []managedIngress, wanted func(managedIngress) (bool, error)) (func(context.Context) error, error) {
	var changes []ingressChange
	undo := func(c context.Context) error {
		var failures []error
		for i := len(changes) - 1; i >= 0; i-- {
			change := changes[i]
			current, listing, err := inspectIngressRule(c, run, link, change.rule)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			position := 1
			if change.prior {
				_, marker, markerErr := change.rule.args(link)
				if markerErr != nil {
					failures = append(failures, markerErr)
					continue
				}
				originalPosition, originalOthers := ingressPosition(change.priorListing, marker)
				currentPosition, currentOthers := ingressPosition(listing, marker)
				if originalPosition == 0 || !slices.Equal(originalOthers, currentOthers) ||
					(current && originalPosition != currentPosition) {
					failures = append(failures, errors.New("original INPUT rule ordering cannot be verified; preserve current rules"))
					continue
				}
				position = originalPosition
			}
			if current == change.prior {
				continue
			}
			if err = writeIngressPresence(c, run, link, change.rule, change.prior, true, position); err != nil {
				failures = append(failures, err)
				continue
			}
			if change.prior {
				_, verifiedListing, verifyErr := inspectIngressRule(c, run, link, change.rule)
				if verifyErr != nil || strings.TrimSpace(verifiedListing) != strings.TrimSpace(change.priorListing) {
					failures = append(failures, errors.Join(verifyErr, errors.New("original INPUT rule ordering was not restored")))
				}
			}
		}
		return errors.Join(failures...)
	}
	fail := func(original error) (func(context.Context) error, error) {
		// Reuse the Engine's bounded independent cleanup semantics even
		// when an internal adapter must compensate before returning Apply.
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := undo(c); err != nil {
			return nil, stlerr.Wrap(stlerr.CodeRollback, "spoof_ingress", string(link.ID), "spoof", "managed Spoof ingress rollback incomplete", errors.Join(original, err))
		}
		return nil, original
	}
	for _, r := range rules {
		required, err := wanted(r)
		if err != nil {
			return fail(err)
		}
		present, listing, err := inspectIngressRule(ctx, run, link, r)
		if err != nil {
			return fail(err)
		}
		if present == required {
			continue
		}
		changes = append(changes, ingressChange{rule: r, prior: present, priorListing: listing})
		if err := writeIngressPresence(ctx, run, link, r, required, false, 1); err != nil {
			return fail(err)
		}
	}
	return undo, nil
}

// Only exact Link-owned INPUT rules are mutated. Rollback tolerates a lost
// ACK only if independent readback proves the requested compensation. Apply
// itself still reports a command failure, so it never publishes a false success.
func writeIngressPresence(ctx context.Context, run ingressRunner, link domain.Link, r managedIngress, present, compensating bool, position int) error {
	args, _, err := r.args(link)
	if err != nil {
		return err
	}
	prefix := []string{"-D", "INPUT"}
	if present {
		prefix = []string{"-I", "INPUT", strconv.Itoa(position)}
	}
	_, commandErr := run(ctx, append(prefix, args...)...)
	if commandErr != nil && !compensating {
		return commandErr
	}
	actual, readErr := checkIngressWith(ctx, run, link, r)
	if readErr == nil && actual == present {
		return nil
	}
	return errors.Join(commandErr, readErr, fmt.Errorf("exact Spoof INPUT rule presence not verified: wanted=%t", present))
}
