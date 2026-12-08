package backend

// ManagedWGDiagnostic is owner-bound local evidence for a composed WireGuard carrier.
type ManagedWGDiagnostic struct {
	LocalActivation     *LocalActivation `json:"local_activation,omitempty"`
	ObservedTXQueue     *uint32          `json:"observed_tx_queue,omitempty"`
	Interface           string           `json:"interface"`
	IfIndex             int              `json:"ifindex"`
	KernelPresent       bool             `json:"kernel_present"`
	GuardActive         bool             `json:"guard_active"`
	HelperActive        bool             `json:"helper_active"`
	HelperLoaded        bool             `json:"helper_loaded"`
	LatestHandshakeUnix *int64           `json:"latest_handshake_unix,omitempty"`
	RXBytes             *uint64          `json:"rx_bytes,omitempty"`
	TXBytes             *uint64          `json:"tx_bytes,omitempty"`
}
