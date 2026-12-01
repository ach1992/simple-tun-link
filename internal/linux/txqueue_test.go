package linux

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTXQueueReadbackDistinguishesZeroAndMissing(t *testing.T) {
	const index = 42
	for _, tc := range []struct {
		name        string
		actualIndex int
		values      [][]byte
		want        uint32
		valid       bool
	}{
		{"zero", index, [][]byte{{0, 0, 0, 0}}, 0, true},
		{"maximum", index, [][]byte{{255, 255, 255, 255}}, ^uint32(0), true},
		{"missing", index, nil, 0, false},
		{"truncated", index, [][]byte{{0}}, 0, false},
		{"duplicate", index, [][]byte{{0, 0, 0, 0}, {0, 0, 0, 0}}, 0, false},
		{"wrong-index", index + 1, [][]byte{{0, 0, 0, 0}}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, unix.SizeofIfInfomsg)
			binary.NativeEndian.PutUint32(data[4:8], uint32(tc.actualIndex))
			for _, v := range tc.values {
				data = appendNetlinkAttr(data, unix.IFLA_TXQLEN, v)
			}
			result, err := parseLinkTXQueue(syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWLINK}, Data: data}, index)
			if (err == nil) != tc.valid || tc.valid && result != tc.want {
				t.Fatalf("readback %d %v", result, err)
			}
		})
	}
}

func TestTXQueueKernelReadOnly(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("loopback unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := ReadLinkTXQueueByIndex(ctx, iface.Index); err != nil {
		t.Fatalf("real kernel queue attribute: %v", err)
	}
}
