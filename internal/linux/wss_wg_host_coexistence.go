package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// WSSWGFirewallEvidence is a point-in-time, read-only host firewall inventory
// for the candidate STL-managed WSS/WireGuard ingress. The owning Host
// runtime obtains successful, bounded readbacks of:
//   - nft -j list ruleset
//   - iptables -V and ip6tables -V
//   - iptables-legacy-save and ip6tables-legacy-save (without -c)
//
// A nil legacy snapshot means collection failed or was not attempted; a
// non-nil empty byte slice means the command succeeded with empty stdout.
// Never log these inventories: foreign rules may contain private data.
type WSSWGFirewallEvidence struct {
	NFTRuleset   []byte
	IPTablesV4   string
	IPTablesV6   string
	LegacySaveV4 []byte
	LegacySaveV6 []byte
}

// WGFirewallEvidence is the exact same bounded IPv4/IPv6+nft evidence
// required by both per-Link WSS and QUIC kernel WG ingress candidates.
// Keep the original WSS name as an alias for source compatibility.
type WGFirewallEvidence = WSSWGFirewallEvidence

func verifiedWGGuardSpecs(wss []WSSWGIngressPlan, quic []QUICWGIngressPlan) []wgIngressSpec {
	guards := make([]wgIngressSpec, 0, len(wss)+len(quic))
	for _, p := range wss {
		guards = append(guards, p.spec())
	}
	for _, p := range quic {
		guards = append(guards, p.spec())
	}
	return guards
}

// An exclusion list is only a promise from an independently attested
// committed sibling: the caller must have matched State claims, exact
// journal nonce and the complete current live nft object. This helper
// validates the supplied actual nft readback before any exclusion; it
// cannot itself certify original creation/ownership from table names.
func checkNewWGSiblingGuards(target wgIngressSpec, guards []wgIngressSpec) error {
	if err := target.validate(); err != nil {
		return err
	}
	// Exclusive WG UDP listen ports are host-wide, not per carrier or nft
	// table. Include the proposed NEW guard in the same uniqueness census
	// so two separately attested siblings cannot silently share one port.
	// This gate runs before any Probe host query or nft exclusion.
	ports := map[uint16]struct{}{target.listenPort: {}}
	for _, guard := range guards {
		if err := guard.validate(); err != nil {
			return err
		}
		if guard.tableName() == target.tableName() {
			return fmt.Errorf("new kernel WG ingress cannot exclude its own table identity")
		}
		if _, duplicate := ports[guard.listenPort]; duplicate {
			return fmt.Errorf("kernel WG ingress UDP port overlaps the proposed guard or a separately guarded sibling")
		}
		ports[guard.listenPort] = struct{}{}
	}
	return nil
}

// CheckWSSWGFirewallCoexistenceWithVerifiedSiblings adds separately
// attested QUIC guard siblings without changing any original WSS API.
func (p WSSWGIngressPlan) CheckWSSWGFirewallCoexistenceWithVerifiedSiblings(
	e WGFirewallEvidence, wss []WSSWGIngressPlan, quic []QUICWGIngressPlan,
) error {
	guards := verifiedWGGuardSpecs(wss, quic)
	if err := checkNewWGSiblingGuards(p.spec(), guards); err != nil {
		return err
	}
	return p.spec().checkWGFirewallCoexistence(e, guards)
}

// CheckQUICWGFirewallCoexistence verifies a NEW QUIC guard's host-wide
// nft/legacy policy: no foreign early hook is adopted as an owned sibling.
func (p QUICWGIngressPlan) CheckQUICWGFirewallCoexistence(e WGFirewallEvidence) error {
	return p.spec().checkWGFirewallCoexistence(e, nil)
}

// CheckQUICWGFirewallCoexistenceWithVerifiedSiblings excludes only exact
// original WSS/QUIC guard snapshots positively attested by the caller.
// It deliberately refuses self-exclusion for a proposed NEW QUIC guard.
func (p QUICWGIngressPlan) CheckQUICWGFirewallCoexistenceWithVerifiedSiblings(
	e WGFirewallEvidence, wss []WSSWGIngressPlan, quic []QUICWGIngressPlan,
) error {
	guards := verifiedWGGuardSpecs(wss, quic)
	if err := checkNewWGSiblingGuards(p.spec(), guards); err != nil {
		return err
	}
	return p.spec().checkWGFirewallCoexistence(e, guards)
}

// CheckWSSWGFirewallCoexistence rejects known and unknown host firewall
// interference with the requested per-Link WG ingress guard. A nil
// error means only that the supplied snapshots exhibit no classified
// conflict. It does NOT grant activation, prove effective packet isolation,
// certify snapshot freshness, reserve ports, or establish table ownership.
// The owning Engine coordinates resource locks and a durable journal,
// actual host capabilities, exclusive apply, readback, drift, compensation
// and independent Owner security/host-effects approval.
func (p WSSWGIngressPlan) CheckWSSWGFirewallCoexistence(e WSSWGFirewallEvidence) error {
	return p.checkWSSWGFirewallCoexistence(e, nil)
}

// Existing-guard admission never skips host-wide inspection. The complete
// ruleset must still contain exactly our verified guard; only that precise
// table's rules may be excluded from foreign-hook analysis. Names/markers
// alone do not establish ownership: callers must separately hold committed
// exact owner claims before selecting this path.
func (p WSSWGIngressPlan) CheckWSSWGFirewallCoexistenceWithOwnedGuard(e WSSWGFirewallEvidence) error {
	return p.checkWSSWGFirewallCoexistence(e, []WSSWGIngressPlan{p})
}

// Only callers that have independently matched each candidate's protected
// State claim, original nonce and current complete nft table may provide
// these guards. This exclusion is NOT table-name based trust.
func (p WSSWGIngressPlan) CheckWSSWGFirewallCoexistenceWithVerifiedGuards(
	e WSSWGFirewallEvidence, guards []WSSWGIngressPlan,
) error {
	return p.checkWSSWGFirewallCoexistence(e, guards)
}

func (p WSSWGIngressPlan) checkWSSWGFirewallCoexistence(e WSSWGFirewallEvidence, guards []WSSWGIngressPlan) error {
	return p.spec().checkWGFirewallCoexistence(e, verifiedWGGuardSpecs(guards, nil))
}

func (p wgIngressSpec) checkWGFirewallCoexistence(e WGFirewallEvidence, guards []wgIngressSpec) error {
	if err := p.validate(); err != nil {
		return err
	}
	seen := map[string]bool{}
	protectedPorts := map[uint16]struct{}{p.listenPort: {}}
	for _, owned := range guards {
		if err := owned.validate(); err != nil {
			return err
		}
		if seen[owned.tableName()] {
			return fmt.Errorf("duplicate kernel WG ingress guard attestation")
		}
		seen[owned.tableName()] = true
		protectedPorts[owned.listenPort] = struct{}{}
		filtered, err := owned.filterVerifiedWGOwnGuard(e.NFTRuleset)
		if err != nil {
			return wgFirewallInventoryError("verified sibling guard readback", err)
		}
		e.NFTRuleset = filtered
	}
	if err := p.checkWGNFTCoexistence(e.NFTRuleset, protectedPorts); err != nil {
		if stlerr.Public(err).ReasonCode == "wg_firewall_pre_guard_conflict" {
			return err
		}
		return wgFirewallInventoryError("nft ruleset validation", err)
	}
	for _, entry := range []struct {
		family  string
		version string
		legacy  []byte
	}{
		{"IPv4", e.IPTablesV4, e.LegacySaveV4},
		{"IPv6", e.IPTablesV6, e.LegacySaveV6},
	} {
		// The active frontend version does NOT exclude dormant legacy hooks.
		// Inspect both families' legacy rules in addition to the nft dump.
		version := strings.TrimSpace(entry.version)
		prefix := "iptables v1."
		if entry.family == "IPv6" {
			prefix = "ip6tables v1."
		}
		if len(strings.Fields(version)) != 3 || strings.ContainsAny(version, "\r\n") ||
			!strings.HasPrefix(version, prefix) || !strings.HasSuffix(version, " (nf_tables)") {
			return wgFirewallInventoryError(entry.family+" iptables backend", fmt.Errorf("WSS WG %s iptables backend is unknown or not nf_tables", entry.family))
		}
		if err := inspectWSSWGLegacySave(entry.legacy); err != nil {
			return wgFirewallInventoryError(entry.family+" legacy iptables policy", fmt.Errorf("WSS WG %s legacy iptables coexistence is unverified: %w", entry.family, err))
		}
	}
	return nil
}

func inspectWSSWGLegacySave(saved []byte) error {
	if saved == nil {
		return fmt.Errorf("successful legacy readback was not supplied")
	}
	// The command's successful exit is required independently. An empty
	// successful snapshot is legitimate when no legacy tables are loaded.
	inTable := false
	for _, raw := range strings.Split(string(saved), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "*") && !inTable:
			name := strings.TrimPrefix(line, "*")
			if name == "" || strings.ContainsAny(name, " \t\r*") {
				return fmt.Errorf("malformed legacy table header")
			}
			inTable = true
		case line == "COMMIT" && inTable:
			inTable = false
		case strings.HasPrefix(line, ":") && inTable:
			// Accept only completely empty, permissive built-in chains.
			// Non-ACCEPT policy or -A/-N rules may affect the future guard.
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[1] != "ACCEPT" ||
				!strings.HasPrefix(fields[2], "[") || !strings.HasSuffix(fields[2], "]") {
				return fmt.Errorf("legacy firewall contains a nontrivial chain or policy")
			}
			for _, c := range fields[0][1:] {
				if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
					return fmt.Errorf("malformed legacy chain name")
				}
			}
			if len(fields[0]) == 1 {
				return fmt.Errorf("empty legacy chain name")
			}
			counts := strings.Split(strings.Trim(fields[2], "[]"), ":")
			if len(counts) != 2 {
				return fmt.Errorf("malformed legacy chain counters")
			}
			for _, count := range counts {
				if _, err := strconv.ParseUint(count, 10, 64); err != nil {
					return fmt.Errorf("malformed legacy chain counter")
				}
			}
		default:
			return fmt.Errorf("legacy firewall contains rules or unrecognized policy")
		}
	}
	if inTable {
		return fmt.Errorf("legacy firewall snapshot is incomplete")
	}
	return nil
}

// ProbeWSSWGFirewallCoexistence performs only fixed, bounded, read-only
// firewall queries. It does not acquire locks, run nft transactions, create
// rules, or authorize applying a guard. The Engine must later re-check the
// host under its own admission locks and durable intent before any effects.
// The trusted caller must use a trusted execution PATH/binary provenance.
func (p WSSWGIngressPlan) ProbeWSSWGFirewallCoexistence(ctx context.Context, runner BoundedRunner) error {
	return p.probeWSSWGFirewallCoexistence(ctx, runner, nil)
}
func (p WSSWGIngressPlan) ProbeWSSWGFirewallCoexistenceWithOwnedGuard(ctx context.Context, runner BoundedRunner) error {
	return p.probeWSSWGFirewallCoexistence(ctx, runner, []WSSWGIngressPlan{p})
}
func (p WSSWGIngressPlan) ProbeWSSWGFirewallCoexistenceWithVerifiedGuards(
	ctx context.Context, runner BoundedRunner, guards []WSSWGIngressPlan,
) error {
	return p.probeWSSWGFirewallCoexistence(ctx, runner, guards)
}
func (p WSSWGIngressPlan) probeWSSWGFirewallCoexistence(
	ctx context.Context, runner BoundedRunner, guards []WSSWGIngressPlan,
) error {
	return p.spec().probeWGFirewallCoexistence(ctx, runner, verifiedWGGuardSpecs(guards, nil))
}

// ProbeQUICWGFirewallCoexistence reads only bounded, fixed host inventory
// commands; no host or firewall mutation, grant, State write or effect.
func (p QUICWGIngressPlan) ProbeQUICWGFirewallCoexistence(
	ctx context.Context, runner BoundedRunner,
) error {
	return p.spec().probeWGFirewallCoexistence(ctx, runner, nil)
}

func (p QUICWGIngressPlan) ProbeQUICWGFirewallCoexistenceWithVerifiedSiblings(
	ctx context.Context, runner BoundedRunner, wss []WSSWGIngressPlan, quic []QUICWGIngressPlan,
) error {
	guards := verifiedWGGuardSpecs(wss, quic)
	if err := checkNewWGSiblingGuards(p.spec(), guards); err != nil {
		return err
	}
	return p.spec().probeWGFirewallCoexistence(ctx, runner, guards)
}

func (p WSSWGIngressPlan) ProbeWSSWGFirewallCoexistenceWithVerifiedSiblings(
	ctx context.Context, runner BoundedRunner, wss []WSSWGIngressPlan, quic []QUICWGIngressPlan,
) error {
	guards := verifiedWGGuardSpecs(wss, quic)
	if err := checkNewWGSiblingGuards(p.spec(), guards); err != nil {
		return err
	}
	return p.spec().probeWGFirewallCoexistence(ctx, runner, guards)
}

func (p wgIngressSpec) probeWGFirewallCoexistence(
	ctx context.Context, runner BoundedRunner, guards []wgIngressSpec,
) error {
	if err := p.validate(); err != nil {
		return err
	}
	if runner == nil || ctx == nil {
		return fmt.Errorf("kernel WG host firewall probe requires context and a bounded runner")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	read := func(stage, executable string, cap int, args ...string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("kernel WG host firewall probe canceled before %s readback", stage)
		}
		result, err := runner.RunBounded(ctx, CaptureLimits{Stdout: cap, Stderr: 64 << 10}, executable, args...)
		if err != nil {
			// Never include raw stdout/stderr: firewall comments may contain
			// foreign application credentials or private host metadata.
			cause := safeWSSWGReadbackFailure(stage, executable, err)
			return nil, wgFirewallInventoryError(cause.Error(), cause)
		}
		if len(bytes.TrimSpace(result.Stderr)) != 0 {
			cause := fmt.Errorf("WSS WG %s readback reported unexpected stderr", stage)
			return nil, wgFirewallInventoryError(cause.Error(), cause)
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("kernel WG host firewall %s observation canceled", stage)
		}
		return result.Stdout, nil
	}
	var e WSSWGFirewallEvidence
	var err error
	if e.NFTRuleset, err = read("nft", "nft", 8<<20, "-j", "list", "ruleset"); err != nil {
		return err
	}
	if version, versionErr := read("iptables version", "iptables", 512, "-V"); versionErr != nil {
		return versionErr
	} else {
		e.IPTablesV4 = string(version)
	}
	if version, versionErr := read("ip6tables version", "ip6tables", 512, "-V"); versionErr != nil {
		return versionErr
	} else {
		e.IPTablesV6 = string(version)
	}
	if e.LegacySaveV4, err = read("IPv4 legacy", "iptables-legacy-save", 2<<20); err != nil {
		return err
	}
	if e.LegacySaveV6, err = read("IPv6 legacy", "ip6tables-legacy-save", 2<<20); err != nil {
		return err
	}
	// Normalize a verified successful empty stdout to distinguish it
	// from a missing/failed legacy snapshot in the pure verifier.
	e.LegacySaveV4 = append([]byte{}, e.LegacySaveV4...)
	e.LegacySaveV6 = append([]byte{}, e.LegacySaveV6...)
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.checkWGFirewallCoexistence(e, guards)
}

// safeWSSWGReadbackFailure never formats or unwraps untrusted runner error
// text. It preserves only explicit safe sentinel classifications and a
// reconstructed CommandError using the *fixed* executable name, verified
// boolean flags and numeric status; no arbitrary cause, stderr or argv.
func safeWSSWGReadbackFailure(stage, executable string, err error) error {
	switch {
	case errors.Is(err, ErrOutputLimit):
		return fmt.Errorf("WSS WG %s readback exceeded output limit: %w", stage, ErrOutputLimit)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("WSS WG %s readback timed out: %w", stage, context.DeadlineExceeded)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("WSS WG %s readback canceled: %w", stage, context.Canceled)
	}
	var commandErr *CommandError
	if errors.As(err, &commandErr) && commandErr != nil {
		clean := &CommandError{
			Command:  executable,
			ExitCode: commandErr.ExitCode,
			TimedOut: commandErr.TimedOut,
			Canceled: commandErr.Canceled,
		}
		return fmt.Errorf("WSS WG %s readback failed: %w", stage, clean)
	}
	return fmt.Errorf("WSS WG %s readback failed (unclassified)", stage)
}

// checkWSSWGUniqueJSONMembers rejects duplicate ASCII object members and
// ASCII case aliases at every depth. Non-ASCII member names are unsupported
// nft JSON identifiers: rejecting them before encoding/json v1 decoding also
// prevents Unicode simple-fold aliases from hiding security-relevant fields.
// UTF-8 field values remain valid. Input size and recursion depth are bounded.
// ValidateWSSWGJSONMembers provides the same strict, bounded parser for
// table-inventory readback. A duplicate/case-alias JSON member never
// establishes absence or ownership.
func ValidateWSSWGJSONMembers(raw []byte) error { return checkWSSWGUniqueJSONMembers(raw) }

func checkWSSWGUniqueJSONMembers(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := walkWSSWGJSON(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("WSS WG nft JSON has trailing content")
	}
	return nil
}

func walkWSSWGJSON(d *json.Decoder, depth int) error {
	if depth > 128 {
		return fmt.Errorf("WSS WG nft JSON nesting exceeds inspection depth")
	}
	tok, err := d.Token()
	if err != nil {
		return fmt.Errorf("WSS WG nft JSON token is invalid")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for d.More() {
			keyToken, err := d.Token()
			if err != nil {
				return fmt.Errorf("WSS WG nft JSON object key is invalid")
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("WSS WG nft JSON object key is not a string")
			}
			for _, r := range key {
				if r > 0x7f {
					return fmt.Errorf("WSS WG nft JSON has an unsupported non-ASCII object member")
				}
			}
			identity := strings.ToLower(key)
			if _, exists := seen[identity]; exists {
				return fmt.Errorf("WSS WG nft JSON has a duplicate object member")
			}
			seen[identity] = struct{}{}
			if err := walkWSSWGJSON(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("WSS WG nft JSON object is unterminated")
		}
	case '[':
		for d.More() {
			if err := walkWSSWGJSON(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("WSS WG nft JSON array is unterminated")
		}
	default:
		return fmt.Errorf("WSS WG nft JSON has an unexpected delimiter")
	}
	return nil
}

type wssWGHostChain struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Hook   string          `json:"hook"`
	Prio   json.RawMessage `json:"prio"`
	Policy string          `json:"policy"`
}

type wssWGHostRule struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Expr   []json.RawMessage `json:"expr"`
}

func wssWGChainKey(family, table, name string) string {
	return family + "\x00" + table + "\x00" + name
}

// CheckWSSWGNFTCoexistence evaluates a full "nft -j list ruleset"
// snapshot, not the existing per-table readback checked by VerifyNFTJSON.
// Rejecting a chain is deliberately conservative: it needs an explicit
// compatibility review, not a global flush, override or foreign adoption.
// Common later-priority INPUT ACCEPT rules cannot bypass the earlier DROP.
// filterVerifiedWSSWGOwnGuard removes only the structurally exact,
// complete own table from host-policy analysis. The included nft ruleset
// must independently identify all three objects; if any are missing,
// altered or duplicated the entire admission fails closed.
func (p WSSWGIngressPlan) filterVerifiedWSSWGOwnGuard(raw []byte) ([]byte, error) {
	return p.spec().filterVerifiedWGOwnGuard(raw)
}

func (p wgIngressSpec) filterVerifiedWGOwnGuard(raw []byte) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 8<<20 {
		return nil, fmt.Errorf("missing bounded WSS host ruleset")
	}
	if err := checkWSSWGUniqueJSONMembers(raw); err != nil {
		return nil, err
	}
	var dump wssNFTDump
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&dump); err != nil || dump.Nftables == nil {
		return nil, fmt.Errorf("invalid WSS full ruleset")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("trailing WSS full ruleset")
	}
	remaining := wssNFTDump{Nftables: []map[string]json.RawMessage{}}
	own := wssNFTDump{Nftables: []map[string]json.RawMessage{}}
	for _, item := range dump.Nftables {
		if len(item) != 1 {
			return nil, fmt.Errorf("ambiguous WSS nft ruleset object")
		}
		for kind, value := range item {
			if kind == "metainfo" {
				remaining.Nftables = append(remaining.Nftables, item)
				own.Nftables = append(own.Nftables, item)
				continue
			}
			matching := false
			switch kind {
			case "table", "chain", "rule":
				var identity struct {
					Family string `json:"family"`
					Name   string `json:"name"`
					Table  string `json:"table"`
				}
				if err := json.Unmarshal(value, &identity); err != nil {
					return nil, fmt.Errorf("invalid WSS nft object identity")
				}
				matching = identity.Family == "inet" && (identity.Name == p.tableName() || identity.Table == p.tableName())
			}
			if matching {
				own.Nftables = append(own.Nftables, item)
			} else {
				remaining.Nftables = append(remaining.Nftables, item)
			}
		}
	}
	ownRaw, err := json.Marshal(own)
	if err != nil {
		return nil, err
	}
	if err := p.VerifyNFTJSON(ownRaw); err != nil {
		return nil, fmt.Errorf("owned WSS guard differs in full host ruleset: %w", err)
	}
	return json.Marshal(remaining)
}

func (p WSSWGIngressPlan) CheckWSSWGNFTCoexistence(raw []byte) error {
	return p.spec().CheckWGNFTCoexistence(raw)
}

func (p wgIngressSpec) CheckWGNFTCoexistence(raw []byte) error {
	return p.checkWGNFTCoexistence(raw, map[uint16]struct{}{p.listenPort: {}})
}

func (p wgIngressSpec) checkWGNFTCoexistence(raw []byte, protectedPorts map[uint16]struct{}) error {
	if err := p.validate(); err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > 8<<20 {
		return fmt.Errorf("WSS WG nft ruleset snapshot absent or exceeds bounded inspection size")
	}
	if err := checkWSSWGUniqueJSONMembers(raw); err != nil {
		return err
	}
	var dump wssNFTDump
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&dump); err != nil || dump.Nftables == nil {
		return fmt.Errorf("WSS WG nft ruleset JSON is invalid")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("WSS WG nft ruleset has trailing data")
	}
	metadata := 0
	tables := map[string]bool{}
	chains := map[string]wssWGHostChain{}
	rules := map[string][]wssWGHostRule{}
	for _, item := range dump.Nftables {
		if len(item) != 1 {
			return fmt.Errorf("WSS WG nft ruleset entry has unexpected shape")
		}
		for kind, data := range item {
			switch kind {
			case "metainfo":
				metadata++
				var info struct {
					Version           string `json:"version"`
					ReleaseName       string `json:"release_name"`
					JSONSchemaVersion int    `json:"json_schema_version"`
				}
				if metadata != 1 ||
					decodeWSSNFTObject(data, &info) != nil ||
					info.Version == "" || info.JSONSchemaVersion != 1 {
					return fmt.Errorf("WSS WG nft metadata is absent, malformed or unsupported")
				}
			case "table":
				var t struct {
					Family string `json:"family"`
					Name   string `json:"name"`
				}
				if json.Unmarshal(data, &t) != nil || t.Family == "" || t.Name == "" {
					return fmt.Errorf("WSS WG nft table is invalid")
				}
				if t.Family == "inet" && t.Name == p.tableName() {
					return fmt.Errorf("WSS WG ingress table name already exists; never adopt by name")
				}
				key := wssWGChainKey(t.Family, t.Name, "")
				if tables[key] {
					return fmt.Errorf("WSS WG nft table identity is duplicated")
				}
				tables[key] = true
			case "chain":
				var c wssWGHostChain
				if json.Unmarshal(data, &c) != nil ||
					c.Family == "" || c.Table == "" || c.Name == "" {
					return fmt.Errorf("WSS WG nft chain is invalid")
				}
				key := wssWGChainKey(c.Family, c.Table, c.Name)
				if _, exists := chains[key]; exists {
					return fmt.Errorf("WSS WG nft chain identity is duplicated")
				}
				chains[key] = c
			case "rule":
				var r wssWGHostRule
				if json.Unmarshal(data, &r) != nil ||
					r.Family == "" || r.Table == "" || r.Chain == "" || len(r.Expr) == 0 {
					return fmt.Errorf("WSS WG nft rule is invalid")
				}
				key := wssWGChainKey(r.Family, r.Table, r.Chain)
				rules[key] = append(rules[key], r)
			case "set", "element", "map", "counter", "quota", "limit", "ct helper", "ct timeout", "ct expectation", "secmark":
				// Only rules referenced from hazardous hooks can affect input.
				if !json.Valid(data) {
					return fmt.Errorf("WSS WG nft auxiliary object is invalid")
				}
			default:
				// Flowtables and unrecognized object types need separate
				// traffic-path analysis before a runtime admission decision.
				return fmt.Errorf("WSS WG nft ruleset has unsupported object kind")
			}
		}
	}
	if metadata != 1 {
		return fmt.Errorf("WSS WG nft ruleset must contain exactly one valid metadata object")
	}
	for key, c := range chains {
		if !tables[wssWGChainKey(c.Family, c.Table, "")] {
			return fmt.Errorf("WSS WG nft chain has no containing table")
		}
		if c.Hook == "" {
			if len(c.Prio) != 0 || c.Policy != "" {
				return fmt.Errorf("WSS WG nft unhooked chain has conflicting base-chain properties")
			}
			continue
		}
		switch c.Hook {
		case "ingress", "prerouting", "input", "output", "forward", "postrouting":
		default:
			return fmt.Errorf("WSS WG nft has unknown hooked chain")
		}
		if len(c.Prio) == 0 {
			return fmt.Errorf("WSS WG nft base-chain priority cannot be inspected")
		}
		var priority int
		if json.Unmarshal(c.Prio, &priority) != nil {
			return fmt.Errorf("WSS WG nft base-chain priority is unsupported")
		}
		if c.Policy != "accept" && c.Policy != "drop" {
			return fmt.Errorf("WSS WG nft base-chain policy is unsupported")
		}
		// Any rule at ingress/prerouting may transform the path before
		// input. Earlier-or-equal priority input chains are opaque too.
		// A later input ACCEPT cannot cancel an earlier DROP.
		earlier := c.Hook == "ingress" || c.Hook == "prerouting" ||
			(c.Hook == "input" && priority <= wssWGIngressPriority)
		if earlier && (c.Policy != "accept" || len(rules[key]) != 0) {
			// NAT prerouting precedes the input guard regardless of its
			// numeric priority. Admit only a fully understood rule graph
			// whose translations cannot match any protected UDP port.
			if c.Hook == "prerouting" && c.Type == "nat" && c.Policy == "accept" &&
				(c.Family == "ip" || c.Family == "ip6" || c.Family == "inet") &&
				wgDisjointPreroutingNAT(key, chains, rules, protectedPorts) {
				continue
			}
			return newWGPreGuardConflict(c, priority)
		}
	}
	for key := range rules {
		if _, ok := chains[key]; !ok {
			return fmt.Errorf("WSS WG nft rule refers to an unknown chain")
		}
	}
	return nil
}
