package linux

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/ach1992/simple-tun-link/internal/state"
	"golang.org/x/sys/unix"
)

const netlinkPollMillis = 100

// SetLinkAliasByIndex marks the exact observed kernel link identity rather than
// looking it up again by a potentially reused interface name.
func SetLinkAliasByIndex(ctx context.Context, index int, alias string) error {
	if index <= 0 {
		return fmt.Errorf("valid link index is required")
	}
	if alias == "" || len(alias) > 255 {
		return fmt.Errorf("valid link alias is required")
	}
	for _, r := range alias {
		if r == 0 || r == '\r' || r == '\n' {
			return fmt.Errorf("link alias contains invalid control characters")
		}
	}
	value := append([]byte(alias), 0)
	return routeLinkRequest(ctx, unix.RTM_SETLINK, index, 0, 0, unix.IFLA_IFALIAS, value)
}

// SetLinkMACByIndex assigns the verified locally-administered Ethernet address
// to an exact Linux interface index, not a replaceable interface name.
func SetLinkMACByIndex(ctx context.Context, index int, address string) error {
	mac, err := net.ParseMAC(address)
	if index <= 0 || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac[0]&2 == 0 {
		return fmt.Errorf("valid interface index and locally-administered unicast MAC required")
	}
	return routeLinkRequest(ctx, unix.RTM_NEWLINK, index, 0, 0, unix.IFLA_ADDRESS, []byte(mac))
}

// SetLinkUpByIndex activates the exact observed kernel link identity without a
// second name lookup that could target a replacement interface.
func SetLinkUpByIndex(ctx context.Context, index int) error {
	return SetLinkAdminByIndex(ctx, index, true)
}

// SetLinkAdminByIndex changes only IFF_UP on the verified kernel index.
func SetLinkAdminByIndex(ctx context.Context, index int, up bool) error {
	if index <= 0 {
		return fmt.Errorf("valid link index is required")
	}
	var flags uint32
	if up {
		flags = unix.IFF_UP
	}
	return routeLinkRequest(ctx, unix.RTM_NEWLINK, index, flags, unix.IFF_UP, 0, nil)
}

// SetLinkMTUByIndex applies MTU to the exact index verified by the caller.
// It never resolves a mutable interface name to perform the write.
func SetLinkMTUByIndex(ctx context.Context, index int, mtu int) error {
	if index <= 0 || mtu < 68 || mtu > 65535 {
		return fmt.Errorf("valid interface index and IPv4 MTU are required")
	}
	var value [4]byte
	binary.NativeEndian.PutUint32(value[:], uint32(mtu))
	return routeLinkRequest(ctx, unix.RTM_NEWLINK, index, 0, 0, unix.IFLA_MTU, value[:])
}

// SetLinkTXQueueByIndex writes the kernel's uint32 IFLA_TXQLEN attribute.
func SetLinkTXQueueByIndex(ctx context.Context, index int, packets uint32) error {
	if index <= 0 {
		return fmt.Errorf("valid link index is required")
	}
	var value [4]byte
	binary.NativeEndian.PutUint32(value[:], packets)
	return routeLinkRequest(ctx, unix.RTM_NEWLINK, index, 0, 0, unix.IFLA_TXQLEN, value[:])
}

// AddIPv4AddressByIndex assigns one IPv4 prefix to the exact observed kernel
// link identity. The request is exclusive so a pre-existing address is not
// silently adopted as state created by the current operation.
func AddIPv4AddressByIndex(ctx context.Context, index int, prefix netip.Prefix) error {
	if index <= 0 {
		return fmt.Errorf("valid link index is required")
	}
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() < 0 || prefix.Bits() > 32 {
		return fmt.Errorf("valid IPv4 prefix is required")
	}
	addr := prefix.Addr().As4()
	attrs := appendNetlinkAttr(nil, unix.IFA_LOCAL, addr[:])
	attrs = appendNetlinkAttr(attrs, unix.IFA_ADDRESS, addr[:])

	const seq uint32 = 1
	message := make([]byte, unix.SizeofNlMsghdr+unix.SizeofIfAddrmsg+len(attrs))
	order := binary.NativeEndian
	order.PutUint32(message[0:4], uint32(len(message)))
	order.PutUint16(message[4:6], unix.RTM_NEWADDR)
	order.PutUint16(message[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	order.PutUint32(message[8:12], seq)
	base := unix.SizeofNlMsghdr
	message[base] = unix.AF_INET
	message[base+1] = byte(prefix.Bits())
	message[base+2] = 0
	message[base+3] = unix.RT_SCOPE_UNIVERSE
	order.PutUint32(message[base+4:base+8], uint32(index))
	copy(message[base+unix.SizeofIfAddrmsg:], attrs)
	return sendRouteNetlinkRequest(ctx, message, seq)
}

// AddPermanentIPv4NeighborByIndex creates a private peer neighbor bound to
// the verified interface INDEX, never a mutable interface name. EXCL prevents
// accidentally overwriting another actor's existing NUD/LLADDR entry.
// An EEXIST is a conflict, not permission to adopt or replace it.
func AddPermanentIPv4NeighborByIndex(ctx context.Context, index int, addr netip.Addr, address string) error {
	mac, err := net.ParseMAC(address)
	if index <= 0 || !addr.Is4() || !addr.IsGlobalUnicast() || err != nil ||
		len(mac) != 6 || mac[0]&1 != 0 {
		return fmt.Errorf("valid interface index, IPv4 unicast peer and Ethernet unicast MAC are required")
	}
	ip := addr.As4()
	attrs := appendNetlinkAttr(nil, unix.NDA_DST, ip[:])
	attrs = appendNetlinkAttr(attrs, unix.NDA_LLADDR, mac)
	const seq uint32 = 1
	message := make([]byte, unix.SizeofNlMsghdr+unix.SizeofNdMsg+len(attrs))
	order := binary.NativeEndian
	order.PutUint32(message[0:4], uint32(len(message)))
	order.PutUint16(message[4:6], unix.RTM_NEWNEIGH)
	order.PutUint16(message[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	order.PutUint32(message[8:12], seq)
	base := unix.SizeofNlMsghdr
	message[base] = unix.AF_INET
	order.PutUint32(message[base+4:base+8], uint32(int32(index)))
	order.PutUint16(message[base+8:base+10], unix.NUD_PERMANENT)
	message[base+11] = unix.RTN_UNICAST
	copy(message[base+unix.SizeofNdMsg:], attrs)
	return sendLocalRouteNetlinkRequest(ctx, "local_neighbor", message, seq)
}

// DeleteLinkByIndex deletes the exact observed kernel link identity. Callers
// must still revalidate that the index remains attributable to their resource
// immediately before invoking this destructive primitive.
func DeleteLinkByIndex(ctx context.Context, index int) error {
	if index <= 0 {
		return fmt.Errorf("valid link index is required")
	}
	return routeLinkRequest(ctx, unix.RTM_DELLINK, index, 0, 0, 0, nil)
}

func routeLinkRequest(ctx context.Context, messageType uint16, index int, flags, change uint32, attrType uint16, attrValue []byte) error {
	const seq uint32 = 1
	stage := "route_netlink"
	if messageType == unix.RTM_NEWLINK {
		switch {
		case change == unix.IFF_UP && attrType == 0:
			stage = "local_admin"
		case change == 0 && attrType == unix.IFLA_MTU:
			stage = "local_mtu"
		case change == 0 && attrType == unix.IFLA_TXQLEN:
			stage = "local_tx_queue"
		}
	}
	return sendLocalRouteNetlinkRequest(ctx, stage, routeLinkMessage(messageType, index, flags, change, attrType, attrValue, seq, unix.NLM_F_REQUEST|unix.NLM_F_ACK), seq)
}

func routeLinkMessage(messageType uint16, index int, flags, change uint32, attrType uint16, attrValue []byte, seq uint32, requestFlags uint16) []byte {
	attrLen := 0
	if attrType != 0 {
		attrLen = alignNetlink(unix.SizeofRtAttr + len(attrValue))
	}
	message := make([]byte, unix.SizeofNlMsghdr+unix.SizeofIfInfomsg+attrLen)
	order := binary.NativeEndian
	order.PutUint32(message[0:4], uint32(len(message)))
	order.PutUint16(message[4:6], messageType)
	order.PutUint16(message[6:8], requestFlags)
	order.PutUint32(message[8:12], seq)
	base := unix.SizeofNlMsghdr
	message[base] = unix.AF_UNSPEC
	order.PutUint32(message[base+4:base+8], uint32(int32(index)))
	order.PutUint32(message[base+8:base+12], flags)
	order.PutUint32(message[base+12:base+16], change)
	if attrType != 0 {
		off := base + unix.SizeofIfInfomsg
		order.PutUint16(message[off:off+2], uint16(unix.SizeofRtAttr+len(attrValue)))
		order.PutUint16(message[off+2:off+4], attrType)
		copy(message[off+unix.SizeofRtAttr:], attrValue)
	}
	return message
}

func appendNetlinkAttr(dst []byte, attrType uint16, value []byte) []byte {
	length := unix.SizeofRtAttr + len(value)
	aligned := alignNetlink(length)
	start := len(dst)
	dst = append(dst, make([]byte, aligned)...)
	order := binary.NativeEndian
	order.PutUint16(dst[start:start+2], uint16(length))
	order.PutUint16(dst[start+2:start+4], attrType)
	copy(dst[start+unix.SizeofRtAttr:start+length], value)
	return dst
}

func sendRouteNetlinkRequest(ctx context.Context, message []byte, seq uint32) error {
	return sendLocalRouteNetlinkRequest(ctx, "route_netlink", message, seq)
}

func sendLocalRouteNetlinkRequest(ctx context.Context, stage string, message []byte, seq uint32) error {
	finish, err := state.BeginLocalEffect(ctx, stage)
	if err != nil {
		return err
	}
	err = exchangeRouteNetlink(ctx, message, seq, nil)
	return state.CompleteLocalEffect(finish, err, err == nil)
}

// The GETLINK reader and mutating ACK path share the scoped socket, sequence
// matching and context-bound I/O. A read must produce its specific reply, not
// a successful ACK with no observed value.
func exchangeRouteNetlink(ctx context.Context, message []byte, seq uint32, accept func(syscall.NetlinkMessage) (bool, error)) error {
	if ctx == nil {
		return fmt.Errorf("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open route netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind route netlink socket: %w", err)
	}

	for {
		err = unix.Sendto(fd, message, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if err == nil {
			break
		}
		if err != unix.EAGAIN && err != unix.EWOULDBLOCK {
			return fmt.Errorf("send route netlink request: %w", err)
		}
		if err := waitNetlink(ctx, fd, unix.POLLOUT); err != nil {
			return err
		}
	}

	buffer := make([]byte, 8192)
	order := binary.NativeEndian
	for {
		n, sender, recvErr := unix.Recvfrom(fd, buffer, unix.MSG_TRUNC)
		if recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK {
			if err := waitNetlink(ctx, fd, unix.POLLIN); err != nil {
				return err
			}
			continue
		}
		if recvErr != nil {
			return fmt.Errorf("receive route netlink response: %w", recvErr)
		}
		if n > len(buffer) {
			return fmt.Errorf("route netlink response truncated")
		}
		source, ok := sender.(*unix.SockaddrNetlink)
		if !ok || source.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return fmt.Errorf("parse route netlink response: %w", parseErr)
		}
		for _, reply := range messages {
			if reply.Header.Seq != seq {
				continue
			}
			if reply.Header.Type != unix.NLMSG_ERROR {
				if accept != nil {
					done, err := accept(reply)
					if done || err != nil {
						return err
					}
				}
				continue
			}
			if len(reply.Data) < 4 {
				return fmt.Errorf("invalid route netlink error reply")
			}
			code := int32(order.Uint32(reply.Data[:4]))
			if code == 0 {
				if accept != nil {
					return fmt.Errorf("route netlink observation missing from acknowledgement")
				}
				return nil
			}
			return fmt.Errorf("route netlink request failed: %w", unix.Errno(-code))
		}
	}
}

func waitNetlink(ctx context.Context, fd int, events int16) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		timeout := netlinkPollMillis
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return context.DeadlineExceeded
			}
			if remaining < time.Duration(timeout)*time.Millisecond {
				timeout = max(1, int(remaining/time.Millisecond))
			}
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, err := unix.Poll(fds, timeout)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll route netlink socket: %w", err)
		}
		if n > 0 {
			return nil
		}
	}
}

func alignNetlink(length int) int { return (length + 3) &^ 3 }
