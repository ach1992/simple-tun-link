//go:build linux

package spoofhost

import (
	"context"
	"errors"
	"testing"

	core "github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

func helperFixture(pid, index int, invocation string) spoofbackend.HostObservation {
	return spoofbackend.HostObservation{
		UnitExists: true, UnitOwned: true, UnitActive: true, HelperPID: pid, HelperInvocationID: invocation,
		InterfaceExists: true, InterfaceOwned: true, InterfaceIndex: index, AddressReady: true, PeerRoute: true, RuntimeReady: true,
	}
}

func TestHelperStartCompensationGeneration(t *testing.T) {
	empty := spoofbackend.HostObservation{}
	created := helperFixture(101, 8, "first")
	for _, tc := range []struct {
		name           string
		ack            bool
		after          spoofbackend.HostObservation
		replace        bool
		wantStops      int
		wantIncomplete bool
	}{
		{"acknowledged", true, created, false, 1, false},
		{"replacement", true, created, true, 0, true},
		{"failed-before-effect-unconfirmed", false, empty, false, 0, true},
		{"lost-start-ack", false, created, false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := empty
			stops := 0
			h := helperLifecycle{
				observe: func(context.Context, domain.Link) (spoofbackend.HostObservation, error) { return current, nil },
				start: func(context.Context, domain.Link, bool) error {
					current = tc.after
					if !tc.ack {
						return errors.New("start ACK unavailable")
					}
					return nil
				},
				stop: func(context.Context, domain.Link, spoofbackend.HostObservation) error {
					stops++
					current = empty
					return nil
				},
			}
			_, undo, err := h.startOwned(context.Background(), domain.Link{}, empty)
			if (err == nil) != tc.ack || (undo != nil) != tc.ack {
				t.Fatalf("start=%v undo present=%v", err, undo != nil)
			}
			if tc.replace {
				current.HelperInvocationID = "replacement"
			}
			if undo != nil {
				err = undo(context.Background())
			}
			if stops != tc.wantStops || (err != nil) != tc.wantIncomplete {
				t.Fatalf("stops=%d error=%v", stops, err)
			}
			if tc.wantIncomplete && (stlerr.CodeOf(err) != stlerr.CodeRollback || !errors.Is(err, core.ErrIndeterminateHostEffect)) {
				t.Fatalf("uncertain generation not reported as incomplete: %v", err)
			}
		})
	}
}

func TestHelperStopCompensationOnlyRestoresProvenVacancy(t *testing.T) {
	original := helperFixture(101, 8, "first")
	empty := spoofbackend.HostObservation{}
	replacement := helperFixture(102, 9, "second")
	for _, tc := range []struct {
		name                    string
		before, dispatch, after spoofbackend.HostObservation
		ack                     bool
		wantStarts, wantStops   int
		wantIncomplete          bool
	}{
		{"success-compensation", original, original, empty, true, 1, 1, false},
		{"lost-stop-ack-after-effect", original, original, empty, false, 0, 1, true},
		{"failed-before-effect-unconfirmed", original, original, original, false, 0, 1, true},
		{"replacement-after-stop", original, original, replacement, false, 0, 1, true},
		{"replacement-before-dispatch", original, replacement, replacement, false, 0, 0, true},
		{"inactive-definition-not-restarted", spoofbackend.HostObservation{UnitExists: true, UnitOwned: true}, spoofbackend.HostObservation{UnitExists: true, UnitOwned: true}, empty, false, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := tc.dispatch
			starts, stops := 0, 0
			h := helperLifecycle{
				observe: func(context.Context, domain.Link) (spoofbackend.HostObservation, error) { return current, nil },
				start: func(context.Context, domain.Link, bool) error {
					starts++
					current = helperFixture(103, 10, "restored")
					return nil
				},
				stop: func(context.Context, domain.Link, spoofbackend.HostObservation) error {
					stops++
					current = tc.after
					if !tc.ack {
						return errors.New("stop ACK unavailable")
					}
					return nil
				},
			}
			undo, err := h.stopOwned(context.Background(), domain.Link{}, tc.before)
			if (err == nil) != tc.ack {
				t.Fatalf("stop: %v", err)
			}
			if undo != nil {
				err = undo(context.Background())
			}
			if starts != tc.wantStarts || stops != tc.wantStops || (err != nil) != tc.wantIncomplete {
				t.Fatalf("starts=%d stops=%d compensation=%v", starts, stops, err)
			}
			if tc.wantIncomplete && stlerr.CodeOf(err) != stlerr.CodeRollback {
				t.Fatalf("incomplete compensation lost: %v", err)
			}
		})
	}
}
