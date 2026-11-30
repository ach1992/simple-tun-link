package ipip

import (
	"context"
	"errors"
	"github.com/ach1992/simple-tun-link/internal/backendtest"
	"testing"
)

func TestSavedNativeActivation(t *testing.T) {
	link := testLink()
	name, _ := InterfaceName(link.ID)
	runner, firewall := &fakeRunner{link: link, name: name}, &fakeFirewall{}
	adapter := newTestBackend(t, runner, firewall, fakeCollisions{})
	var writes []bool
	var failUp bool
	adapter.setAdmin = func(_ context.Context, index int, up bool) error {
		if index != 77 || !runner.state.Exists {
			return errors.New("unexpected interface generation")
		}
		writes = append(writes, up)
		runner.state.Up = up
		if failUp && up {
			failUp = false
			return errors.New("simulated failed ACK after effect")
		}
		return nil
	}
	backendtest.CheckNativeActivation(t, backendtest.ActivationFixture{
		Backend: adapter, Link: link, IfIndex: 77, Writes: &writes, FailUp: &failUp,
		IsUp: func() bool { return runner.state.Up }, Exists: func() bool { return runner.state.Exists },
		LoseInterface: func() { runner.state = observedLink{} },
	})
}
