//go:build linux

package spoofhost

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/linux"
)

func (h *Host) ObserveLocalRecovery(ctx context.Context, link domain.Link) (core.LocalRecoverySnapshot, error) {
	obs, err := h.Inspect(ctx, link)
	if err != nil {
		return core.LocalRecoverySnapshot{}, err
	}
	return h.observeLocalRecoveryFrom(ctx, link, obs)
}

func (h *Host) observeLocalRecoveryFrom(ctx context.Context, link domain.Link, obs spoofbackend.HostObservation) (core.LocalRecoverySnapshot, error) {
	if obs.UnitExists && !obs.UnitOwned || obs.InterfaceExists && !obs.InterfaceOwned {
		return core.LocalRecoverySnapshot{}, fmt.Errorf("Spoof recovery host ownership differs")
	}
	name, err := carrier.TunnelName(link.ID)
	if err != nil {
		return core.LocalRecoverySnapshot{}, err
	}
	data, err := h.run(ctx, "ip", "-json", "link", "show")
	if err != nil {
		return core.LocalRecoverySnapshot{}, err
	}
	var rows []struct {
		Index int    `json:"ifindex"`
		Name  string `json:"ifname"`
		Alias string `json:"ifalias"`
	}
	if !strings.HasPrefix(strings.TrimSpace(string(data)), "[") || json.Unmarshal(data, &rows) != nil {
		return core.LocalRecoverySnapshot{}, fmt.Errorf("invalid Spoof recovery interface inventory")
	}
	seenNames := map[string]bool{}
	seenIndices := map[int]bool{}
	found := false
	for _, row := range rows {
		if row.Index <= 0 || row.Name == "" || seenNames[row.Name] || seenIndices[row.Index] {
			return core.LocalRecoverySnapshot{}, fmt.Errorf("incomplete Spoof recovery interface inventory")
		}
		seenNames[row.Name], seenIndices[row.Index] = true, true
		if row.Name == name || row.Alias == "stl:spoof:"+string(link.ID) {
			if row.Name != name || row.Index != obs.InterfaceIndex || row.Alias != "stl:spoof:"+string(link.ID) || !obs.InterfaceOwned {
				return core.LocalRecoverySnapshot{}, fmt.Errorf("renamed or foreign Spoof recovery interface")
			}
			found = true
		}
	}
	if found != obs.InterfaceExists {
		return core.LocalRecoverySnapshot{}, fmt.Errorf("Spoof interface changed during recovery observation")
	}
	var rules []string
	// Only explicitly managed ingress can have been changed by this Link.
	if link.Spoof.ManageIngress {
		listing, err := runIngress(ctx, "-S", "INPUT")
		if err != nil {
			return core.LocalRecoverySnapshot{}, err
		}
		if err := linux.ValidateInputInventory(listing); err != nil {
			return core.LocalRecoverySnapshot{}, err
		}
		prefix := "stl:spoof:" + string(link.ID) + ":"
		for _, line := range strings.Split(listing, "\n") {
			fields, _ := linux.InputInventoryFields(line)
			if strings.HasPrefix(linux.InputComment(fields), prefix) {
				rules = append(rules, line)
			}
		}
		if (len(rules) > 0) != obs.FirewallExists {
			return core.LocalRecoverySnapshot{}, fmt.Errorf("unexpected Spoof ingress owner markers")
		}
	}
	// A queued systemd job may outlive a CLI even without an active unit.
	raw, err := h.run(ctx, "systemctl", "--system", "show", UnitName(link.ID), "--property=Job", "--no-pager", "--all")
	if err != nil {
		return core.LocalRecoverySnapshot{}, err
	}
	props, err := parseProperties(raw)
	job, found := props["Job"]
	if err != nil || !found || job != "" {
		return core.LocalRecoverySnapshot{}, fmt.Errorf("Spoof original systemd job is not proven settled")
	}
	index := obs.InterfaceIndex
	obs.InterfaceIndex, obs.HelperPID, obs.HelperInvocationID = 0, 0, ""
	return core.MakeLocalRecoverySnapshot(!obs.UnitExists && !obs.InterfaceExists && !obs.UnitActive && len(rules) == 0, index, struct {
		Runtime spoofbackend.HostObservation
		Rules   []string
	}{obs, rules})
}
