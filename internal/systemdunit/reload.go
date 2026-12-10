package systemdunit

import "errors"

// ErrDefinitionReloadUnverified describes an otherwise matching unit report
// whose definition freshness is not established. NeedDaemonReload can reflect
// an unrelated manager-wide change or a real selected-unit change. Neither
// a running process nor the current on-disk fragment alone distinguishes them.
// This is diagnostic evidence only; it grants no authority to mutate a unit.
var ErrDefinitionReloadUnverified = errors.New("systemd NeedDaemonReload=yes: unit definition freshness is unverified; pending changes may be manager-wide or unit-specific")

// DefinitionReloadCommand is displayed for manual administrator action only.
const DefinitionReloadCommand = "sudo systemctl daemon-reload"

// DefinitionReloadGuidance is not an authorization for STL to reload the
// manager or to replay an uncertain operation.
const DefinitionReloadGuidance = "Systemd reports pending unit-definition changes; review the pending changes on this host. If appropriate, manually run:\n" + DefinitionReloadCommand + "\nThis reloads the entire systemd manager. Verify the selected Link and reconcile any pending STL operation before retrying if safe."

// VerifyDefinitionReloadStatus preserves the strict loaded-definition
// requirement. Only an explicit native "no" is accepted. Call after the
// applicable independent identity and security checks so a genuine mismatch
// is not disguised as a reload ambiguity.
func VerifyDefinitionReloadStatus(value string) error {
	switch value {
	case "no":
		return nil
	case "yes":
		return ErrDefinitionReloadUnverified
	default:
		return errors.New("systemd NeedDaemonReload status missing or unverified")
	}
}
