package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/hostidentity"
)

// LocalHostOperation is an immutable pre-effect reservation. It describes
// the attempted operation and its prior committed owner; it is NOT ownership
// of a kernel object, firewall rule or transient service.
const (
	LocalHostPrepared    = "prepared"
	LocalHostIssuing     = "issuing"
	LocalNativeEffectsV1 = "native-ack-v1"
	LocalSpoofEffectsV1  = "spoof-ack-v1"
)

type LocalHostOperation struct {
	Phase          string                 `json:"phase"`
	Intent         domain.Link            `json:"intent"`
	Operation      string                 `json:"operation"`
	Nonce          string                 `json:"nonce"`
	PriorDigest    string                 `json:"prior_digest,omitempty"`
	Resources      []domain.ResourceClaim `json:"resources"`
	BaselineDigest string                 `json:"baseline_digest"`
	PriorIfIndex   int                    `json:"prior_ifindex,omitempty"`
	HostBootID     string                 `json:"host_boot_id,omitempty"`
	// A versioned dispatch protocol is only recorded by the qualified
	// production wiring. Accounting does not require a trusted boot ID;
	// receipts without one (and older journals) have no kernel recovery authority.
	EffectProtocol  string `json:"effect_protocol,omitempty"`
	EffectSequence  uint64 `json:"effect_sequence,omitempty"`
	EffectStage     string `json:"effect_stage,omitempty"`
	EffectActive    bool   `json:"effect_active,omitempty"`
	EffectUncertain bool   `json:"effect_uncertain,omitempty"`
	// True only when admission proved the original committed native
	// interface and no recorded call could replace its generation.
	RetainedOnly bool `json:"retained_only,omitempty"`
	// Files and enablement survive a kernel boot. Record the first
	// persistence baseline and keep unresolved receipts independent of
	// subsequent native effects. "unknown" carries no recovery authority.
	PersistenceBefore    string `json:"persistence_before,omitempty"`
	PersistenceUncertain bool   `json:"persistence_uncertain,omitempty"`
}

func SupportsLocalHostRecovery(b domain.Backend) bool {
	return b.SupportsNativeRemoveMTURestore() || b == domain.BackendSpoof
}

// LocalOwnerDigest binds the reservation to the entire original canonical
// committed record, including its actual claims and saved provider identity.
func LocalOwnerDigest(r LinkRecord, present bool) string {
	if !present {
		return ""
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (op LocalHostOperation) MatchesPrior(r LinkRecord, present bool) bool {
	return (!present || r.Desired.ID == op.Intent.ID) &&
		op.PriorDigest == LocalOwnerDigest(r, present) && (op.PriorDigest != "" || !present)
}
func (s Snapshot) FindLocalHostOperation(id domain.LinkID) (LocalHostOperation, bool) {
	for _, op := range s.LocalHostOperations {
		if op.Intent.ID == id {
			return op, true
		}
	}
	return LocalHostOperation{}, false
}
func (s *Snapshot) DeleteLocalHostOperation(id domain.LinkID) bool {
	for i, op := range s.LocalHostOperations {
		if op.Intent.ID == id {
			s.LocalHostOperations = slices.Delete(s.LocalHostOperations, i, i+1)
			return true
		}
	}
	return false
}
func canonicalLocalHostOperations(ops []LocalHostOperation) []LocalHostOperation {
	for i := range ops {
		ops[i].Resources = normalizeClaims(ops[i].Resources)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Intent.ID < ops[j].Intent.ID })
	return ops
}
func cloneLocalHostOperations(ops []LocalHostOperation) []LocalHostOperation {
	out := slices.Clone(ops)
	for i := range out {
		out[i].Resources = slices.Clone(out[i].Resources)
	}
	return out
}
func validLocalDigest(s string, bytes int) bool {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != bytes || hex.EncodeToString(raw) != s {
		return false
	}
	for _, v := range raw {
		if v != 0 {
			return true
		}
	}
	return false
}

// EffectsSettled reports usable original-kernel settlement evidence, not
// ownership or successful desired-state publication. A missing original
// boot witness or ambiguous acknowledgement cannot grant recovery authority.
func (op LocalHostOperation) EffectsSettled() bool {
	return hostidentity.ValidBootID(op.HostBootID) && op.EffectProtocol != "" && !op.EffectActive && !op.EffectUncertain
}

func validLocalEffectStage(stage string) bool {
	switch stage {
	case "interface_create", "receive_mapping", "l2tp_kernel", "wireguard_config", "firewall", "route_netlink", "restore_persistence", "restore_persistence_undo", "spoof_runtime", "local_admin", "local_mtu", "local_tx_queue", "local_neighbor":
		return true
	}
	return false
}

// Only indexed mutations which cannot create/delete a device, and the
// shared restore-unit writer, preserve the original native generation.
func LocalEffectPreservesGeneration(stage string) bool {
	switch stage {
	case "local_admin", "local_mtu", "local_tx_queue", "local_neighbor", "restore_persistence", "restore_persistence_undo":
		return true
	}
	return false
}

func LocalEffectIsPersistence(stage string) bool {
	return stage == "restore_persistence" || stage == "restore_persistence_undo"
}

func validLocalEffectProgress(op LocalHostOperation) bool {
	if op.PersistenceBefore != "" && (op.EffectProtocol == "" || op.EffectSequence == 0 ||
		op.PersistenceBefore != "unknown" && !validLocalDigest(op.PersistenceBefore, 32)) {
		return false
	}
	if op.PersistenceUncertain && op.PersistenceBefore == "" {
		return false
	}
	if LocalEffectIsPersistence(op.EffectStage) && op.PersistenceBefore != "" && op.EffectActive && !op.PersistenceUncertain {
		return false
	}

	if op.RetainedOnly && (!hostidentity.ValidBootID(op.HostBootID) || op.EffectProtocol != LocalNativeEffectsV1 || op.PriorDigest == "" || op.PriorIfIndex <= 0 ||
		op.EffectSequence > 0 && !LocalEffectPreservesGeneration(op.EffectStage)) {
		return false
	}
	switch op.EffectProtocol {
	case "":
		return op.EffectSequence == 0 && op.EffectStage == "" && !op.EffectActive && !op.EffectUncertain
	case LocalNativeEffectsV1:
		if !op.Intent.Backend.SupportsNativeRemoveMTURestore() {
			return false
		}
	case LocalSpoofEffectsV1:
		if op.Intent.Backend != domain.BackendSpoof {
			return false
		}
	default:
		return false
	}
	if op.HostBootID != "" && !hostidentity.ValidBootID(op.HostBootID) {
		return false
	}
	if op.EffectSequence == 0 {
		return op.EffectStage == "" && !op.EffectActive && !op.EffectUncertain
	}
	return op.Phase == LocalHostIssuing && validLocalEffectStage(op.EffectStage)
}

func localEffectTransition(old, next LocalHostOperation) bool {
	if old.Phase != LocalHostIssuing || next.Phase != LocalHostIssuing || old.EffectProtocol == "" {
		return false
	}
	if old.EffectSequence == next.EffectSequence && old.EffectActive && !next.EffectActive {
		if old.EffectStage != next.EffectStage || old.EffectUncertain && !next.EffectUncertain {
			return false
		}
	} else if old.EffectSequence < ^uint64(0) && next.EffectSequence == old.EffectSequence+1 && next.EffectActive {
		if next.EffectUncertain != (old.EffectUncertain || old.EffectActive) || next.RetainedOnly != (old.RetainedOnly && LocalEffectPreservesGeneration(next.EffectStage)) {
			return false
		}
	} else {
		return false
	}
	if old.EffectSequence == next.EffectSequence && old.RetainedOnly != next.RetainedOnly {
		return false
	}
	if old.EffectSequence == next.EffectSequence {
		if old.PersistenceBefore != next.PersistenceBefore {
			return false
		}
		if !LocalEffectIsPersistence(old.EffectStage) && old.PersistenceUncertain != next.PersistenceUncertain {
			return false
		}
		if LocalEffectIsPersistence(old.EffectStage) && old.PersistenceBefore != "" && !old.PersistenceUncertain {
			return false
		}
	} else if LocalEffectIsPersistence(next.EffectStage) {
		if next.PersistenceBefore == "" || !next.PersistenceUncertain ||
			old.PersistenceBefore != "" && old.PersistenceBefore != next.PersistenceBefore {
			return false
		}
	} else if old.PersistenceBefore != next.PersistenceBefore || old.PersistenceUncertain != next.PersistenceUncertain {
		return false
	}
	old.PersistenceBefore, old.PersistenceUncertain = next.PersistenceBefore, next.PersistenceUncertain

	old.RetainedOnly = next.RetainedOnly
	old.EffectSequence, old.EffectStage = next.EffectSequence, next.EffectStage
	old.EffectActive, old.EffectUncertain = next.EffectActive, next.EffectUncertain
	return reflect.DeepEqual(old, next)
}

func validateLocalHostOperations(s Snapshot) error {
	seen := map[domain.LinkID]bool{}
	for _, op := range s.LocalHostOperations {
		id := op.Intent.ID
		if seen[id] || !SupportsLocalHostRecovery(op.Intent.Backend) || op.Intent.Validate() != nil ||
			!validLocalDigest(op.Nonce, 16) || !validLocalDigest(op.BaselineDigest, 32) ||
			op.PriorIfIndex < 0 || len(op.Resources) == 0 ||
			(op.Phase != LocalHostPrepared && op.Phase != LocalHostIssuing) || !validLocalEffectProgress(op) ||
			(op.HostBootID != "" && !hostidentity.ValidBootID(op.HostBootID)) {
			return fmt.Errorf("invalid local host recovery journal")
		}
		seen[id] = true
		old, present := s.Find(id)
		if !op.MatchesPrior(old, present) || present && old.Desired.Backend != op.Intent.Backend ||
			(!present && op.Operation != "ensure") ||
			(op.Operation != "ensure" && op.Operation != "remove" && op.Operation != "pause") ||
			(op.Operation == "pause" && !op.Intent.Backend.SupportsLocalActivation()) {
			return fmt.Errorf("local host recovery journal does not match its original committed owner")
		}
		for _, claim := range op.Resources {
			if claim.Validate() != nil {
				return fmt.Errorf("invalid local host recovery resource")
			}
		}
		for _, claim := range old.OwnedResources {
			if !slices.Contains(op.Resources, claim) {
				return fmt.Errorf("local recovery reservation omitted prior ownership")
			}
		}
		if pending, ok := s.FindPendingSender(id); ok && (present || pending.Link != op.Intent || op.Operation != "ensure") {
			return fmt.Errorf("local recovery journal conflicts with sender reservation")
		}
		if _, ok := s.FindPendingIPsec(id); ok {
			return fmt.Errorf("local recovery journal conflicts with IPsec reservation")
		}
		if replacement, ok := s.FindReplacement(id); ok && id == replacement.Successor.ID {
			if replacement.Phase == ReplacementStaged || op.Intent != replacement.Successor ||
				!slices.Equal(op.Resources, replacement.SuccessorClaims) {
				return fmt.Errorf("local recovery journal conflicts with replacement successor")
			}
		}
		if _, ok := s.FindWSSCrashOperation(id); ok {
			return fmt.Errorf("conflicting WSS recovery journal")
		}
		if _, ok := s.FindQUICCrashOperation(id); ok {
			return fmt.Errorf("conflicting QUIC recovery journal")
		}
		if _, ok := s.FindMASQUEOperation(id); ok {
			return fmt.Errorf("conflicting MASQUE recovery journal")
		}
	}
	return nil
}

// No ordinary State writer may change a pending reservation or its bound
// prior owner. Engine consumption is atomic with the exact intended
// publication, or leaves the prior owner intact after verified recovery.
// These structural checks are not a substitute for the Engine host proof.
func validateLocalHostTransition(previous map[domain.LinkID]LinkRecord, old []LocalHostOperation, next Snapshot) error {
	for _, op := range old {
		id := op.Intent.ID
		current, exists := next.FindLocalHostOperation(id)
		if exists {
			if !reflect.DeepEqual(op, current) {
				if localEffectTransition(op, current) {
					continue
				}
				if op.Phase != LocalHostPrepared || current.Phase != LocalHostIssuing {
					return fmt.Errorf("local host recovery journal changed")
				}
				op.Phase = LocalHostIssuing
				if !reflect.DeepEqual(op, current) {
					return fmt.Errorf("local host recovery journal changed during dispatch")
				}
			}
			continue
		}
		record, present := next.Find(id)
		if op.MatchesPrior(record, present) {
			continue
		}
		if op.Phase != LocalHostIssuing {
			return fmt.Errorf("undispatched local operation cannot publish new State")
		}
		if op.Operation == "remove" && !present {
			continue
		}
		if (op.Operation == "ensure" || op.Operation == "pause") && present && record.Desired == op.Intent && record.Paused == (op.Operation == "pause") {
			valid := true
			for _, c := range record.OwnedResources {
				if !slices.Contains(op.Resources, c) {
					valid = false
					break
				}
			}
			if valid {
				continue
			}
		}
		return fmt.Errorf("local host recovery journal consumed with unrelated State")
	}
	for _, op := range next.LocalHostOperations {
		var already bool
		for _, prior := range old {
			if prior.Intent.ID == op.Intent.ID {
				already = true
				break
			}
		}
		if already {
			continue
		}
		record, present := previous[op.Intent.ID]
		if op.Phase != LocalHostPrepared || !op.MatchesPrior(record, present) {
			return fmt.Errorf("local host recovery journal did not bind original State")
		}
	}
	return nil
}
