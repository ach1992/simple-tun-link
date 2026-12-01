package diagnostics

import (
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// TXQueueStatus is a point-in-time local packet-count observation. A nil
// effective value is unknown, not zero; this is not qdisc backlog or goodput.
type TXQueueStatus struct {
	Saved            domain.TXQueuePolicy `json:"saved"`
	EffectivePackets *uint32              `json:"effective_packets"`
	State            string               `json:"state"`
}

func (s TXQueueStatus) Summary() string {
	saved := "unmanaged"
	if s.Saved.Managed {
		saved = fmt.Sprintf("%d packets", s.Saved.Packets)
	}
	effective := "unknown"
	if s.EffectivePackets != nil {
		effective = fmt.Sprintf("%d packets", *s.EffectivePackets)
	}
	return fmt.Sprintf("saved %s; effective %s (%s)", saved, effective, s.State)
}
