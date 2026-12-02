package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// This command reconciles one durable managed journal only after the Engine
// proves a later genuine host kernel generation and exact host vacancy. It
// never fabricates a reboot, adopts matching objects, or replays a first start.
func linkQUICColdBootReconcileCommand(args []string, out, errOut io.Writer, options *runtimeOptions) int {
	return linkQUICReconcileCommand(args, out, errOut, options, false)
}

func linkQUICReconcileCommand(args []string, out, errOut io.Writer, options *runtimeOptions, retained bool) int {
	operation := "reconcile-quic-cold-boot"
	if retained {
		operation = "reconcile-quic-original"
	}
	isJSON := len(args) == 4 && args[3] == "--json"
	if !((len(args) == 3 || isJSON) && args[1] == "--confirm" && args[0] == args[2]) {
		return quicCommandError(operation, isJSON, "", stlerr.CodeInvalid, "usage: stl link "+operation+" <link-id> --confirm <link-id> [--json]", out, errOut)
	}
	id := domain.LinkID(args[0])
	if id.Validate() != nil {
		return quicCommandError(operation, isJSON, "", stlerr.CodeInvalid, "invalid Link identity", out, errOut)
	}
	var err error
	if options == nil {
		options, err = productionRuntimeOptions()
		if err != nil {
			return quicCommandError(operation, isJSON, id, stlerr.CodeState, "runtime unavailable", out, errOut)
		}
	}
	engine, err := buildRuntimeEngine(*options)
	if err != nil {
		return quicCommandError(operation, isJSON, id, stlerr.CodeState, "canonical Engine unavailable", out, errOut)
	}
	ctx, cancel, timeoutErr := signalLinkOperationContext(lifecycleTimeLimit)
	if timeoutErr != nil {
		return quicCommandError(operation, isJSON, id, stlerr.CodeInvalid, timeoutErr.Error(), out, errOut)
	}
	defer cancel()
	recover := engine.ReconcileQUICAfterKernelExtinction
	detail := "reconciliation refused or unconfirmed; preserve the original journal and credentials. This operation requires a verified later host kernel boot, complete original material, and exact host vacancy"
	if retained {
		recover = engine.ReconcileQUICOriginal
		detail = "original activation recovery refused or unconfirmed; preserve the original journal, guard and credentials"
	}
	result, err := recover(ctx, id)
	if err != nil {
		return quicActivationFailure(operation, isJSON, id, app.Result{LinkID: id}, err,
			detail, out, errOut)
	}
	if isJSON {
		if json.NewEncoder(out).Encode(struct {
			SchemaVersion   int                      `json:"schema_version"`
			Operation       string                   `json:"operation"`
			LinkID          domain.LinkID            `json:"link_id"`
			Changed         bool                     `json:"changed"`
			Reconciled      bool                     `json:"reconciled"`
			LocalActivation *backend.LocalActivation `json:"local_activation,omitempty"`
		}{1, operation, id, result.Changed, true, result.LocalActivation}) != nil {
			return 1
		}
	} else if retained {
		fmt.Fprintf(out, "QUIC original Link %s reconciled to saved local intent. Journal consumed; peer reachability not measured.\n", id)
	} else {
		fmt.Fprintf(out, "QUIC operation for Link %s reconciled after verified kernel-generation extinction. Review committed State before ordinary restore or receipt-bound credential retirement.\n", id)
	}
	return 0
}
