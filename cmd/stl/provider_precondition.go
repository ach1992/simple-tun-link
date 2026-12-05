package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"

	"github.com/ach1992/simple-tun-link/internal/app"
)

// Extract optional provider flags without changing the established command
// grammar, confirmation requirements or the no-precondition path.
func parseSavedPrecondition(args []string) ([]string, *app.SavedPrecondition, error) {
	if len(args) == 0 {
		return args, nil, nil
	}
	var guard app.SavedPrecondition
	clean := make([]string, 0, len(args))
	clean = append(clean, args[0])
	seen := map[string]bool{}
	for i := 1; i < len(args); i++ {
		flag := args[i]
		switch flag {
		case "--expected-revision", "--expected-incarnation", "--expected-absent", "--expected-dependents":
			if seen[flag] {
				return nil, nil, fmt.Errorf("duplicate saved-intent precondition")
			}
			seen[flag] = true
			if flag == "--expected-absent" {
				guard.Absent = true
				continue
			}
			i++
			if i == len(args) || args[i] == "" {
				return nil, nil, fmt.Errorf("missing saved-intent precondition value")
			}
			if flag == "--expected-dependents" {
				switch args[0] {
				case "pause", "restart", "set-mtu", "set-tx-queue":
				default:
					return nil, nil, fmt.Errorf("dependent-set guard is not applicable to this operation")
				}
				ids := []domain.LinkID{}
				if args[i] != "none" {
					for _, value := range strings.Split(args[i], ",") {
						id := domain.LinkID(value)
						if id.Validate() != nil {
							return nil, nil, fmt.Errorf("invalid dependent Link ID")
						}
						ids = append(ids, id)
					}
				}
				slices.Sort(ids)
				if len(slices.Compact(slices.Clone(ids))) != len(ids) {
					return nil, nil, fmt.Errorf("duplicate dependent Link ID")
				}
				guard.ExpectedDependents = &ids
			} else if flag == "--expected-revision" {
				guard.Revision = args[i]
			} else {
				guard.Incarnation = args[i]
			}
		default:
			clean = append(clean, flag)
		}
	}
	if len(seen) == 0 {
		return args, nil, nil
	}
	if !guard.Validate() || (guard.Absent && args[0] != "ensure" && args[0] != "create-wireguard") ||
		(args[0] == "create-wireguard" && !guard.Absent) {
		return nil, nil, fmt.Errorf("invalid saved-intent precondition")
	}
	return clean, &guard, nil
}
