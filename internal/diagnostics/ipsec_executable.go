package diagnostics

import (
	"errors"

	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
)

const IPsecStaleExecutableReason = "ipsec_native_executable_stale"
const IPsecStaleExecutableRestart = "sudo systemctl restart simple-tun-link-ipsec.service"

// IPsecStaleExecutableCheck projects only the canonical typed observation.
// A failed executable check is not a full owner or service readiness proof.
func IPsecStaleExecutableCheck(err error) (IPsecHostCheck, bool) {
	if !errors.Is(err, ipsec.ErrNativeExecutableStale) {
		return IPsecHostCheck{}, false
	}
	return IPsecHostCheck{
		Name: "operational_runtime", Status: "blocked",
		ReasonCode: IPsecStaleExecutableReason,
		Summary:    "The process reported by the STL IPsec unit still uses a deleted charon-systemd executable instead of the currently installed file. This can happen after a package upgrade. IPsec admission remains blocked.",
		NextStep:   "Restarting this service can interrupt every IPsec Link on this host. Independently verify service ownership and installed package integrity, review all active IPsec sessions and pending recovery operations, and arrange maintenance first. Only if appropriate, manually run:\n" + IPsecStaleExecutableRestart + "\nThen run sudo stl doctor ipsec --json, review saved and pending Links, and reconcile before retrying. Reopen the menu for a fresh admission check.",
	}, true
}
