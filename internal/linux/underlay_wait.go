package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// WaitForAssignedAddress observes local address assignment, not remote reachability.
// Subscribe before the first inventory read to close the check/subscribe race.
// Only a positive observation allows the caller to retry normal admission.
// Poll timeouts check cancellation; they do not trigger address or Link retries.
func WaitForAssignedAddress(ctx context.Context, local netip.Addr) error {
	if !local.IsValid() {
		return fmt.Errorf("invalid local address readiness target")
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("local address event socket unavailable: %w", err)
	}
	defer unix.Close(fd)
	groups := uint32(unix.RTMGRP_IPV4_IFADDR)
	if local.Is6() {
		groups = unix.RTMGRP_IPV6_IFADDR
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		return fmt.Errorf("subscribe to local address changes: %w", err)
	}
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	buf := make([]byte, 8192)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Positive assignment is only a wakeup signal. The backend's
		// existing full inventory, uniqueness, source/route and resource
		// checks remain authoritative before any host effect.
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			return fmt.Errorf("local address readiness inventory unavailable: %w", err)
		}
		for _, raw := range addresses {
			prefix, err := netip.ParsePrefix(raw.String())
			if err == nil && prefix.Addr() == local {
				return ctx.Err()
			}
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := unix.Poll(pfd, netlinkPollMillis)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return fmt.Errorf("wait for local address changes: %w", err)
			}
			if n == 0 {
				continue
			}
			if pfd[0].Revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
				return fmt.Errorf("local address event socket closed")
			}
			// A message or receive overflow both call for fresh inventory,
			// never trust notification payload as proof of host identity.
			_, _, err = unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				return fmt.Errorf("observe local address changes: %w", err)
			}
			break
		}
	}
}
