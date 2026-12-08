package linktuning

import (
	"context"
	"errors"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/backend"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func TestQueueIOApplyAndRestore(t *testing.T) {
	ctx := context.Background()
	identity := backend.LocalActivation{State: "up", IfIndex: 9}
	current := identity
	value := uint32(1000)
	writes := 0
	q := QueueIO{
		Read: func(_ context.Context, index int) (uint32, error) {
			if index != identity.IfIndex {
				t.Fatalf("wrong read index: %d", index)
			}
			return value, nil
		},
		Write: func(_ context.Context, index int, n uint32) error {
			if index != identity.IfIndex {
				t.Fatalf("wrong write index: %d", index)
			}
			value = n
			writes++
			return nil
		},
	}
	observe := func(context.Context) (backend.LocalActivation, error) { return current, nil }
	undo, changed, err := q.Apply(ctx, domain.TXQueuePolicy{Managed: true}, identity, observe)
	if err != nil || !changed || value != 0 || writes != 1 || undo == nil {
		t.Fatalf("zero: %v %v %d %d", err, changed, value, writes)
	}
	if err := undo(ctx); err != nil || value != 1000 || writes != 2 {
		t.Fatalf("restore: %v %d %d", err, value, writes)
	}
	for _, policy := range []domain.TXQueuePolicy{{}, {Managed: true, Packets: 1000}} {
		undo, changed, err := q.Apply(ctx, policy, identity, observe)
		if err != nil || changed || undo != nil || writes != 2 {
			t.Fatalf("no write: %v %v %d", err, changed, writes)
		}
	}
	current.IfIndex++
	if _, _, err := q.Apply(ctx, domain.TXQueuePolicy{Managed: true}, identity, observe); !errors.Is(err, backend.ErrIndeterminateHostEffect) || writes != 2 {
		t.Fatalf("foreign generation: %v %d", err, writes)
	}
}

func TestQueueIORejectsReplacementDuringRead(t *testing.T) {
	identity := backend.LocalActivation{State: "down", IfIndex: 8}
	current := identity
	q := QueueIO{Read: func(context.Context, int) (uint32, error) {
		current.IfIndex++
		return 0, nil
	}}
	_, err := q.ObserveQueue(context.Background(), identity, func(context.Context) (backend.LocalActivation, error) { return current, nil })
	if !errors.Is(err, backend.ErrIndeterminateHostEffect) {
		t.Fatalf("replacement: %v", err)
	}
	evidence := stlerr.EvidenceOf(stlerr.WithEvidence(err, stlerr.OperationEvidence{}))
	if evidence.InitiatingStage != "tx_queue_owner_after_read" || evidence.InitiatingReason != "interface_generation_changed" {
		t.Fatalf("lost readback generation evidence: %+v", evidence)
	}
}

func TestQueueIORechecksGenerationEvenOnReadError(t *testing.T) {
	identity := backend.LocalActivation{State: "up", IfIndex: 9}
	current := identity
	readErr := errors.New("queue attribute read failed")
	q := QueueIO{Read: func(context.Context, int) (uint32, error) {
		current.IfIndex++
		return 0, readErr
	}}
	_, err := q.ObserveQueue(t.Context(), identity, func(context.Context) (backend.LocalActivation, error) { return current, nil })
	if !errors.Is(err, readErr) || !errors.Is(err, backend.ErrIndeterminateHostEffect) {
		t.Fatalf("failed read masked changed generation: %v", err)
	}
	evidence := stlerr.EvidenceOf(stlerr.WithEvidence(err, stlerr.OperationEvidence{}))
	if evidence.InitiatingStage != "tx_queue_read" || evidence.InitiatingReason != "readback_unavailable" {
		t.Fatalf("lost initiating read failure: %+v", evidence)
	}
}
