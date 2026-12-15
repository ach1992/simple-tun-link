package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// VerifyLocalInterfaceVacancy checks the unfiltered local interface inventory,
// not just one link kind. A disappeared name is insufficient if the known
// original index or its exact owner marker is visible under another identity.
// This is a local readback, not proof about objects in other namespaces.
func VerifyLocalInterfaceVacancy(ctx context.Context, runner Runner, ipBinary, name string, owner domain.LinkID, index int) error {
	tag, err := OwnerTag(owner)
	if err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || runner == nil || name == "" || index < 0 {
		return fmt.Errorf("invalid local interface vacancy query")
	}
	result, err := runner.Run(ctx, ipBinary, "-json", "link", "show")
	if err != nil {
		return fmt.Errorf("inspect unfiltered local interface inventory: %w", err)
	}
	var rows []struct {
		Index int    `json:"ifindex"`
		Name  string `json:"ifname"`
		Alias string `json:"ifalias"`
	}
	raw := bytes.TrimSpace(result.Stdout)
	if ctx.Err() != nil || len(result.Stderr) != 0 || len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &rows) != nil {
		return fmt.Errorf("invalid local interface inventory")
	}
	seenIndex := make(map[int]bool)
	seenName := make(map[string]bool)
	for _, row := range rows {
		if row.Index <= 0 || row.Name == "" || seenIndex[row.Index] || seenName[row.Name] {
			return fmt.Errorf("incomplete or duplicate local interface identity")
		}
		seenIndex[row.Index], seenName[row.Name] = true, true
		if row.Name == name || row.Alias == tag || index > 0 && row.Index == index {
			return fmt.Errorf("local interface name, owner or original index remains occupied")
		}
	}
	return nil
}
