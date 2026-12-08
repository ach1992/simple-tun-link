package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/ach1992/simple-tun-link/internal/hostaddress"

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
	groups := uint32(unix.RTMGRP_IPV4_IFADDR)
	if local.Is6() {
		groups = unix.RTMGRP_IPV6_IFADDR
	}
	return waitForNetworkReadiness(ctx, groups, func(c context.Context) (bool, error) {
		return assignedAddress(c, local)
	})
}

func assignedAddress(ctx context.Context, local netip.Addr) (bool, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false, fmt.Errorf("local address readiness inventory unavailable: %w", err)
	}
	for _, raw := range addresses {
		prefix, err := netip.ParsePrefix(raw.String())
		if err == nil && prefix.Addr() == local {
			return true, ctx.Err()
		}
	}
	return false, ctx.Err()
}

// WaitForSourceRoute observes actual local routing, never remote reachability.
// Address, link, route and policy-rule changes may each satisfy admission.
func WaitForSourceRoute(ctx context.Context, missing hostaddress.MissingSourceRoute) error {
	if !missing.Source.Is4() || !missing.Peer.Is4() {
		return fmt.Errorf("invalid local route readiness target")
	}
	groups := uint32(unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_LINK | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV4_RULE)
	resolver := RouteResolver{Runner: ExecRunner{}}
	return waitForNetworkReadiness(ctx, groups, func(c context.Context) (bool, error) {
		assigned, err := assignedAddress(c, missing.Source)
		if err != nil || !assigned {
			return false, err
		}
		route, err := resolver.ResolveFromForReadiness(c, missing.Peer, missing.Source)
		var stillMissing *hostaddress.MissingSourceRoute
		if errors.As(err, &stillMissing) {
			return false, nil
		}
		return err == nil && route.Source == missing.Source, err
	})
}

// Subscribe before initial observation and only re-observe after a kernel
// event or overflow. Poll timeouts exist only for context cancellation.
func waitForNetworkReadiness(ctx context.Context, groups uint32, check func(context.Context) (bool, error)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("local network event socket unavailable: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		return fmt.Errorf("subscribe to local network changes: %w", err)
	}
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	buf := make([]byte, 8192)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ready, err := check(ctx)
		if err != nil {
			return err
		}
		if ready {
			return ctx.Err()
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
				return fmt.Errorf("wait for local network changes: %w", err)
			}
			if n == 0 {
				continue
			}
			if pfd[0].Revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
				return fmt.Errorf("local network event socket closed")
			}
			_, _, err = unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				return fmt.Errorf("observe local network changes: %w", err)
			}
			break
		}
	}
}
