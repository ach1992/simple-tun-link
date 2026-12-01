package linux

import (
	"context"
	"encoding/binary"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// ReadLinkTXQueueByIndex requests one interface in the caller's network
// namespace. The kernel returns the current packet count, including zero;
// missing attributes are not a measurement. Ownership is proved separately.
func ReadLinkTXQueueByIndex(ctx context.Context, index int) (uint32, error) {
	if index <= 0 {
		return 0, fmt.Errorf("valid link index is required")
	}
	const seq uint32 = 1
	message := routeLinkMessage(unix.RTM_GETLINK, index, 0, 0, 0, nil, seq, unix.NLM_F_REQUEST)
	var value uint32
	err := exchangeRouteNetlink(ctx, message, seq, func(reply syscall.NetlinkMessage) (bool, error) {
		if reply.Header.Type != unix.RTM_NEWLINK {
			return false, nil
		}
		var err error
		value, err = parseLinkTXQueue(reply, index)
		return true, err
	})
	return value, err
}

func parseLinkTXQueue(reply syscall.NetlinkMessage, index int) (uint32, error) {
	if reply.Header.Type != unix.RTM_NEWLINK || len(reply.Data) < unix.SizeofIfInfomsg ||
		int(int32(binary.NativeEndian.Uint32(reply.Data[4:8]))) != index {
		return 0, fmt.Errorf("TX queue interface identity unverified")
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&reply)
	if err != nil {
		return 0, err
	}
	var value uint32
	known := false
	for _, attr := range attrs {
		if attr.Attr.Type != unix.IFLA_TXQLEN {
			continue
		}
		if known || len(attr.Value) != 4 {
			return 0, fmt.Errorf("invalid TX queue attribute")
		}
		value = binary.NativeEndian.Uint32(attr.Value)
		known = true
	}
	if !known {
		return 0, fmt.Errorf("TX queue length not reported by kernel")
	}
	return value, nil
}
