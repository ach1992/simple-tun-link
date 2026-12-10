package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

func linkMASQUEDiagnoseCommand(args []string, out, errOut io.Writer, opts *runtimeOptions) int {
	isJSON := len(args) == 3 && args[2] == "--json"
	fail := func(code stlerr.Code, detail string) int {
		return readCommandError(out, errOut, isJSON, code, "diagnose_masque", detail)
	}
	if !(len(args) == 2 || isJSON) || domain.LinkID(args[1]).Validate() != nil {
		return fail(stlerr.CodeInvalid, "usage: stl link diagnose-masque <link-id> [--json]")
	}
	var err error
	if opts == nil {
		opts, err = assembleRuntimeOptionsForBackend(state.DefaultRoot, domain.BackendMASQUE)
		if err != nil {
			return fail(stlerr.CodeState, "MASQUE runtime unavailable")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store := state.NewFileStore(opts.stateRoot)
	id := domain.LinkID(args[1])
	load := func() (domain.Link, bool) {
		snapshot, err := store.Load(ctx)
		if err != nil {
			return domain.Link{}, false
		}
		record, found := snapshot.Find(id)
		_, pending := snapshot.FindMASQUEOperation(id)
		return record.Desired, found && !pending && record.Desired.Backend == domain.BackendMASQUE
	}
	link, ok := load()
	if !ok {
		return fail(stlerr.CodeConflict, "committed, unquarantined MASQUE Link identity unavailable")
	}
	var observer interface {
		DiagnoseSession(context.Context, domain.Link) (masquebackend.SessionDiagnostics, error)
	}
	for _, b := range opts.backends {
		if b != nil && b.Kind() == domain.BackendMASQUE {
			observer, _ = b.(interface {
				DiagnoseSession(context.Context, domain.Link) (masquebackend.SessionDiagnostics, error)
			})
			break
		}
	}
	if observer == nil {
		return fail(stlerr.CodeUnsupported, "MASQUE session observer unavailable")
	}
	report, err := observer.DiagnoseSession(ctx, link)
	after, stillOwned := load()
	if !stillOwned || after != link {
		return fail(stlerr.CodeInspect, "original MASQUE session observation failed or changed")
	}
	if errors.Is(err, systemdunit.ErrDefinitionReloadUnverified) {
		public := stlerr.New(stlerr.CodeInspect, "diagnose_masque", "", "", systemdunit.ErrDefinitionReloadUnverified.Error())
		public.NextStep = systemdunit.DefinitionReloadGuidance
		return readCommandPublicError(out, errOut, isJSON, public)
	}
	if err != nil {
		return fail(stlerr.CodeInspect, "original MASQUE session observation failed or changed")
	}
	if isJSON {
		if json.NewEncoder(out).Encode(report) != nil {
			return 1
		}
	} else {
		fmt.Fprintf(out, "MASQUE Link %s (%s %s): unit loaded=%t active=%t state=%s local=%s restarts=%s result=%s exit status=%s\n",
			report.LinkID, report.Role, report.Transport, report.UnitLoaded, report.UnitActive, report.UnitState, report.LocalRuntimeState,
			masqueObservedUint(report.RestartCount), report.UnitResult, masqueObservedUint(report.ExitStatus))
		fmt.Fprintf(out, "Current-invocation session history: %s (%s); private connectivity was not measured.\n", report.JournalState, report.JournalReason)
		for _, e := range report.Events {
			fmt.Fprintf(out, "%s attempt=%d %s reason=%s retry_ms=%d\n", time.UnixMicro(int64(e.TimestampUSec)).UTC().Format(time.RFC3339Nano), e.Attempt, e.Event, e.ReasonCode, e.RetryDelayMS)
		}
	}
	return 0
}

func masqueObservedUint(value *uint64) string {
	if value == nil {
		return "unavailable"
	}
	return strconv.FormatUint(*value, 10)
}
