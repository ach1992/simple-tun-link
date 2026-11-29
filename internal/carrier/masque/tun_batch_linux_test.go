//go:build linux

package masque

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Datagram sockets preserve packet boundaries like the nonblocking TUN fd.
// This test checks the actual poll/read/write path without host networking.
func TestKernelTunDrainsReadyPacketsWithoutBatchDelay(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	tun := &kernelTun{fd: fds[0], mtu: 1280}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < privatePacketBurst+3; i++ {
		p := []byte{byte(i), 123}
		if _, err := unix.Write(fds[1], p); err != nil {
			t.Fatal(err)
		}
	}
	index := 0
	for _, want := range []int{privatePacketBurst, 3, 1} {
		if want == 1 {
			if _, err := unix.Write(fds[1], []byte{byte(index), 123}); err != nil {
				t.Fatal(err)
			}
		}
		packets, err := tun.ReadPackets(ctx)
		if err != nil || len(packets) != want {
			t.Fatalf("burst size=%d want=%d err=%v", len(packets), want, err)
		}
		for _, p := range packets {
			if !bytes.Equal(p, []byte{byte(index), 123}) {
				t.Fatalf("packet boundary/order changed at %d", index)
			}
			index++
		}
	}
	if err := tun.WritePacket(ctx, []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 16)
	n, err := unix.Read(fds[1], b)
	if err != nil || !bytes.Equal(b[:n], []byte{1, 2, 3}) {
		t.Fatalf("write did not preserve packet: %d %v", n, err)
	}
	cancel()
	if _, err := tun.ReadPackets(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel not observed: %v", err)
	}
}
