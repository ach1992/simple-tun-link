package diagnostics

import (
	"context"
	"errors"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Route preflight only observes kernel routing; neither failure nor success
// establishes the condition of the remote endpoint.
func routePreflightFailure(link domain.Link, private bool, cause error) error {
	detail := "Cannot verify the local underlay route for the saved source and peer."
	reason := "diagnostic_underlay_route_unverified"
	next := "Check local source address, policy routing and underlay route to the peer; then retry diagnosis."
	if private {
		detail = "Cannot verify the private peer route through the owned Link interface."
		reason = "diagnostic_private_route_unverified"
		next = "Check the selected Link address, interface and private peer route; then retry diagnosis."
	}
	e := stlerr.Wrap(stlerr.CodeInspect, "diagnostic_preflight", string(link.ID), string(link.Backend), detail, cause)
	e.ReasonCode, e.NextStep = reason, next
	return e
}

// RoutePreflightError retains only authored public guidance through backend
// wrappers. Cancellation has precedence, and raw kernel output stays private.
func RoutePreflightError(err error) *stlerr.Error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if public, ok := e.(*stlerr.Error); ok && public.Operation == "diagnostic_preflight" {
			switch public.ReasonCode {
			case "diagnostic_underlay_route_unverified", "diagnostic_private_route_unverified":
				return stlerr.WithGuidance(public)
			}
		}
	}
	return nil
}
