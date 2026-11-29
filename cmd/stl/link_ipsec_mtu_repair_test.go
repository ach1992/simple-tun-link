package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/backend/ipsec"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// The fake supplies only a nonempty, validated reconstruction plan.
// Actual kernel/VICI and credential preservation are tested by the
// separately gated native IPsec CLI fixture.
type ipsecMTURepairFixture struct {
	*lifecycleFakeBackend
}

func (*ipsecMTURepairFixture) Kind() domain.Backend { return domain.BackendIPsec }

type ipsecMTURepairPlan struct{ lifecyclePlan }

func (ipsecMTURepairPlan) NeedsIPsecVICILoad() bool { return true }

func (b *ipsecMTURepairFixture) Plan(ctx context.Context, req backend.Request, obs backend.Observation) (backend.Plan, error) {
	p, err := b.lifecycleFakeBackend.Plan(ctx, req, obs)
	if err != nil {
		return nil, err
	}
	return ipsecMTURepairPlan{p.(lifecyclePlan)}, nil
}

func savedIPsecMTURepairFixture(t *testing.T) (*runtimeOptions, *ipsecMTURepairFixture, domain.Link) {
	t.Helper()
	l, _ := makeLifecycleDesired(t, "a", "10.70.90.0/31")
	l.Backend, l.Encapsulation = domain.BackendIPsec, domain.EncapESP
	profile, err := ipsec.NewProfile(l)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	fake := &ipsecMTURepairFixture{newLifecycleFake()}
	store := state.NewFileStore(root)
	if err := store.Update(t.Context(), func(s *state.Snapshot) error {
		s.Upsert(state.LinkRecord{Desired: l, OwnedResources: profile.ResourceClaims()})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return &runtimeOptions{stateRoot: root, backends: []backend.Backend{fake}}, fake, l
}

func TestIPsecMTURepairRequiredCLI(t *testing.T) {
	opts, fake, l := savedIPsecMTURepairFixture(t)
	store := state.NewFileStore(opts.stateRoot)
	before, err := store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	id := string(l.ID)
	args := []string{"link", "set-mtu", id, "1300", "--confirm", id}
	var out, errs bytes.Buffer
	code := runWithRuntimeInput(append(append([]string{}, args...), "--json"), strings.NewReader(""), &out, &errs, opts)
	var failure lifecycleFailureResponse
	if code != 1 || json.Unmarshal(out.Bytes(), &failure) != nil || failure.Error == nil ||
		failure.Error.ReasonCode != "ipsec_mtu_repair_required" ||
		!strings.Contains(failure.Error.NextStep, "stl link repair "+id+" --confirm "+id) {
		t.Fatalf("missing typed Repair-first guidance: exit=%d JSON=%s", code, out.String())
	}
	ev := failure.Error.Evidence
	if ev == nil || ev.Stage != "validate" || ev.HostMutation != "not_attempted" ||
		ev.DesiredState != "no_commit_attempted" || ev.Rollback != "not_required" ||
		ev.CredentialProvision != "" || failure.PartialResult != nil {
		t.Fatalf("wrong pre-effect evidence: %+v", ev)
	}
	out.Reset()
	errs.Reset()
	code = runWithRuntimeInput(args, strings.NewReader(""), &out, &errs, opts)
	if code != 1 || !strings.Contains(errs.String(), "ipsec_mtu_repair_required") ||
		!strings.Contains(errs.String(), "stl link repair "+id+" --confirm "+id) {
		t.Fatalf("missing human guidance: %s", errs.String())
	}
	after, err := store.Load(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) || len(fake.applies) != 0 {
		t.Fatalf("rejected edit changed intent/journals or invoked Apply: %v", err)
	}
}
