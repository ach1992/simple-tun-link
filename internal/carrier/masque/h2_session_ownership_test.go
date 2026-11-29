package masque

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type delayedPacketReader struct {
	channelPrivatePipe
	entered, exiting, release chan struct{}
}

func (p *delayedPacketReader) ReadPackets(ctx context.Context) ([][]byte, error) {
	close(p.entered)
	<-ctx.Done()
	close(p.exiting)
	<-p.release
	return nil, ctx.Err()
}

func TestMASQUESessionRetainsPacketOwnershipUntilReaderExits(t *testing.T) {
	serverCert, roots := testTLS(t)
	clientCert, spki := testClientIdentity(t)
	pipe := &delayedPacketReader{entered: make(chan struct{}), exiting: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(pipe.release) }) }
	defer release()
	addr := availableListener(t)
	srv, err := NewH2Server(H2ListenConfig{ListenAddress: addr, TLSServerName: "masque-test.invalid", ServerCert: serverCert, PeerSPKI: spki, LocalIPv4: netip.MustParseAddr("10.251.95.1"), PeerIPv4: netip.MustParseAddr("10.251.95.2")}, pipe)
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- srv.Serve(ctx) }()
	var c *H2Client
	for i := 0; i < 30; i++ {
		c, err = DialH2(ctx, H2Config{Address: addr, ServerName: "masque-test.invalid", Roots: roots, ClientCert: &clientCert, ExpectedIPv4: netip.MustParseAddr("10.251.95.2"), ConnectTimeout: time.Second})
		if err == nil {
			break
		}
		if !isDialConnectRefused(err) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-pipe.entered:
	case <-ctx.Done():
		t.Fatal("reader not started")
	}
	_ = c.Close()
	select {
	case <-pipe.exiting:
	case <-ctx.Done():
		t.Fatal("reader not cancelled")
	}
	// Cancellation is observed, but the outbound worker has not exited.
	// New sessions must still see the slot as occupied.
	srv.activeMu.Lock()
	active := srv.active
	srv.activeMu.Unlock()
	if !active {
		t.Fatal("previous reader still owns TUN but active slot was released")
	}
	// Exercise the real rejection while the previous TUN reader is
	// deliberately retained. A valid ended 409 must reach the caller as
	// a peer rejection, never malformed successful CONNECT or a new owner.
	next, err := DialH2(ctx, H2Config{Address: addr, ServerName: "masque-test.invalid", Roots: roots,
		ClientCert: &clientCert, ExpectedIPv4: netip.MustParseAddr("10.251.95.2"), ConnectTimeout: time.Second})
	if next != nil {
		_ = next.Close()
		t.Fatal("overlapping authenticated owner admitted")
	}
	var rejected *rejectedConnect
	if !errors.As(err, &rejected) || !isH2NotYetReleased(err) {
		t.Fatalf("expected classified HTTP 409 while reader retained, got %v", err)
	}
	release()
	cancel()
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("listener did not finish after reader released")
	}
	srv.activeMu.Lock()
	active = srv.active
	srv.activeMu.Unlock()
	if active {
		t.Fatal("completed session retained the active slot")
	}
}
