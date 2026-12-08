//go:build linux

package spoof

import (
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The real fixed-profile read implementation runs on a private, connected
// socket pair. No raw network privileges, packet generation or external
// endpoints are needed to exercise descriptor lifetime and deadlines.
type shutdownReader struct {
	ProfileFrameReceiver
	entered, release, returned, closed chan struct{}
	firstRead                          sync.Once
	closeCalls                         atomic.Int32
	earlyClose                         atomic.Bool
}

func newShutdownReader(t *testing.T, profile string) *shutdownReader {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })
	local := netip.MustParseAddrPort("127.0.0.1:49001")
	var child ProfileFrameReceiver
	if profile == ProfileICMP {
		child = &ICMPReceiver{fd: fds[0], local: local}
	} else {
		child = &RawProfileReceiver{fd: fds[0], local: local, profile: profile}
	}
	return &shutdownReader{ProfileFrameReceiver: child, entered: make(chan struct{}),
		release: make(chan struct{}), returned: make(chan struct{}), closed: make(chan struct{})}
}
func (r *shutdownReader) ReadProfileFrame(p []byte) (n int, src netip.AddrPort, profile string, err error) {
	r.firstRead.Do(func() {
		close(r.entered)
		<-r.release
	})
	defer func() {
		select {
		case <-r.returned:
		default:
			close(r.returned)
		}
	}()
	return r.ProfileFrameReceiver.ReadProfileFrame(p)
}
func (r *shutdownReader) Close() error {
	if r.closeCalls.Add(1) != 1 {
		return errors.New("child closed more than once")
	}
	select {
	case <-r.returned:
	default:
		r.earlyClose.Store(true)
	}
	close(r.closed)
	// Keep even the failing pre-fix reproduction free of a real FD
	// reuse hazard. The wrapper still records the premature Close call.
	<-r.returned
	return r.ProfileFrameReceiver.Close()
}

func awaitShutdownEvent(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestReceiverShutdownJoinsActiveReaders(t *testing.T) {
	for _, mode := range []string{"fixed-raw", "fixed-icmp", "nested-auto"} {
		t.Run(mode, func(t *testing.T) {
			// Two distinct local endpoints. Nested Auto exercises the
			// endpoint and profile ownership levels together.
			var readers []*shutdownReader
			r := &MultiEndpointReceiver{frames: make(chan pathRead, 128), stop: make(chan struct{})}
			policy := ProfileGRE
			if mode == "fixed-icmp" {
				policy = ProfileICMP
			} else if mode == "nested-auto" {
				policy = ProfileAuto
			}
			for _, local := range []string{"127.0.0.1:49001", "127.0.0.2:49002"} {
				var child FrameReceiver
				if mode == "nested-auto" {
					m := &MultiProfileReceiver{packets: make(chan receivedProfileFrame, 128), stop: make(chan struct{})}
					for _, p := range []string{ProfileGRE, ProfileICMP} {
						c := newShutdownReader(t, p)
						readers = append(readers, c)
						m.parts = append(m.parts, c)
					}
					m.startReaders()
					child = m
				} else {
					c := newShutdownReader(t, policy)
					readers = append(readers, c)
					child = c
				}
				r.parts = append(r.parts, endpointPart{receiver: child, endpoint: netip.MustParseAddrPort(local)})
			}
			r.startReaders(policy)
			for _, c := range readers {
				awaitShutdownEvent(t, c.entered, "active child reader")
			}
			done := make(chan struct{})
			var closeErr error
			go func() { closeErr = r.Close(); close(done) }()
			awaitShutdownEvent(t, r.stop, "parent cancellation")
			// A reader remains inside its call until the test releases it.
			// The old close-before-join path reaches the first child's
			// Close immediately; the corrected path must wait.
			select {
			case <-readers[0].closed:
			case <-time.After(30 * time.Millisecond):
			}
			for _, c := range readers {
				close(c.release)
			}
			awaitShutdownEvent(t, done, "bounded parent shutdown")
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			for _, c := range readers {
				if c.earlyClose.Load() {
					t.Error("child Close called before active read returned")
				}
				if n := c.closeCalls.Load(); n != 1 {
					t.Errorf("child closed %d times", n)
				}
				if err := c.SetReadDeadline(time.Now()); !errors.Is(err, os.ErrClosed) {
					t.Errorf("child descriptor remains usable: %v", err)
				}
			}
		})
	}
}

func TestMultiProfileReceiverCloseOnce(t *testing.T) {
	r := &MultiProfileReceiver{packets: make(chan receivedProfileFrame, 128), stop: make(chan struct{})}
	c := newShutdownReader(t, ProfileICMP)
	r.parts = append(r.parts, c)
	r.startReaders()
	awaitShutdownEvent(t, c.entered, "active profile reader")
	done := make(chan struct{})
	errs := make(chan error, 2)
	go func() {
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() { errs <- r.Close() })
		}
		wg.Wait()
		close(done)
	}()
	awaitShutdownEvent(t, r.stop, "profile cancellation")
	close(c.release)
	awaitShutdownEvent(t, done, "concurrent profile close")
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if c.closeCalls.Load() != 1 || c.earlyClose.Load() {
		t.Errorf("profile cleanup calls=%d early=%t", c.closeCalls.Load(), c.earlyClose.Load())
	}
}

type failedDeadlineReader struct {
	err        error
	readCalls  atomic.Int32
	closeCalls atomic.Int32
}

func (r *failedDeadlineReader) SetReadDeadline(time.Time) error { return r.err }
func (r *failedDeadlineReader) ReadFrame([]byte) (int, netip.AddrPort, error) {
	r.readCalls.Add(1)
	return 0, netip.AddrPort{}, errors.New("unexpected read without deadline")
}
func (r *failedDeadlineReader) ReadProfileFrame(p []byte) (int, netip.AddrPort, string, error) {
	n, src, err := r.ReadFrame(p)
	return n, src, "", err
}
func (r *failedDeadlineReader) Close() error {
	r.closeCalls.Add(1)
	return nil
}

func TestReceiverShutdownDeadlineFailure(t *testing.T) {
	for _, mode := range []string{"endpoint", "profile"} {
		t.Run(mode, func(t *testing.T) {
			want := errors.New("cannot set read deadline")
			child := &failedDeadlineReader{err: want}
			var r FrameReceiver
			if mode == "endpoint" {
				m := &MultiEndpointReceiver{frames: make(chan pathRead, 128), stop: make(chan struct{}),
					parts: []endpointPart{{receiver: child, endpoint: netip.MustParseAddrPort("127.0.0.1:49001")}}}
				m.startReaders(ProfileICMP)
				r = m
			} else {
				m := &MultiProfileReceiver{packets: make(chan receivedProfileFrame, 128), stop: make(chan struct{}),
					parts: []ProfileFrameReceiver{child}}
				m.startReaders()
				r = m
			}
			if err := r.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.ReadFrame(make([]byte, 64)); !errors.Is(err, want) {
				t.Errorf("read deadline failure not retained: %v", err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if child.readCalls.Load() != 0 || child.closeCalls.Load() != 1 {
				t.Errorf("calls after deadline failure: read=%d close=%d", child.readCalls.Load(), child.closeCalls.Load())
			}
		})
	}
}
