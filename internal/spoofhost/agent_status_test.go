//go:build linux

package spoofhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	carrier "github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestSpoofStatusReportsNoOutgoingSourcesEvenWithStaleHandshake(t *testing.T) {
	id, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "spoof", string(id)), 0700); err != nil {
		t.Fatal(err)
	}
	a := newAgent(root, domain.Link{ID: id}, Material{}, nil)
	a.handshake = &carrier.Handshake{}
	a.publishStatus()
	recorded, err := ReadRuntimeStatus(root, id)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.State != "NO_WORKING_PATH" || recorded.Authenticated || recorded.BilateralConfirmed {
		t.Fatalf("stale discovery status must not obscure absent local Source inventory: %+v", recorded)
	}
}

func TestSpoofStoppedStatusDoesNotReassertPreviousRuntime(t *testing.T) {
	invocation := strings.Repeat("a", 32)
	t.Setenv("INVOCATION_ID", invocation)
	id, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "spoof", string(id)), 0700); err != nil {
		t.Fatal(err)
	}
	a := newAgent(root, domain.Link{ID: id}, Material{}, nil)
	a.connected = true
	a.status.State = "CONNECTED"
	a.status.Authenticated = true
	a.status.BilateralConfirmed = true
	a.status.PrivateL3Status = "VERIFIED_ICMP"
	a.status.VerifiedMTU = 1280
	a.status.SentPrivatePackets = 10
	a.status.SelectedSource = "192.0.2.2"
	a.publishStoppedStatus()
	got, err := ReadRuntimeStatus(root, id)
	if err != nil || got.State != "STOPPED" || got.InvocationID != invocation || got.Authenticated || got.BilateralConfirmed || got.PrivateL3Status != "UNVERIFIED" || got.VerifiedMTU != 0 || got.SelectedSource != "" || got.SentPrivatePackets != 10 {
		t.Fatalf("stopped status retained live claims: %+v %v", got, err)
	}
}
