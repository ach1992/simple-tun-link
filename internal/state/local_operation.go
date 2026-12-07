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
	LocalHostPrepared = "prepared"
	LocalHostIssuing  = "issuing"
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
func validateLocalHostOperations(s Snapshot) error {
	seen := map[domain.LinkID]bool{}
	for _, op := range s.LocalHostOperations {
		id := op.Intent.ID
		if seen[id] || !SupportsLocalHostRecovery(op.Intent.Backend) || op.Intent.Validate() != nil ||
			!validLocalDigest(op.Nonce, 16) || !validLocalDigest(op.BaselineDigest, 32) ||
			op.PriorIfIndex < 0 || len(op.Resources) == 0 ||
			(op.Phase != LocalHostPrepared && op.Phase != LocalHostIssuing) ||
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
