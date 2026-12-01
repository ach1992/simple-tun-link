//go:build linux

package linux

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"golang.org/x/sys/unix"
)

// ConfigureExclusiveTUNQueue is for a creator holding its original exclusive,
// nonpersistent TUN descriptor. No policy means no kernel write. The returned
// readback can also be used after the remaining local device setup.
func ConfigureExclusiveTUNQueue(ctx context.Context, fd int, name string, policy domain.TXQueuePolicy) (func() error, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if !policy.Managed {
		return nil, nil
	}
	checkFD := func() error {
		got, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		if err = unix.IoctlIfreq(fd, unix.TUNGETIFF, got); err != nil {
			return err
		}
		if got.Name() != name {
			return fmt.Errorf("exclusive TUN descriptor identity changed")
		}
		return nil
	}
	if err := checkFD(); err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 {
		return nil, fmt.Errorf("exclusive TUN index unavailable: %v", err)
	}
	verify := func() error {
		if err := checkFD(); err != nil {
			return err
		}
		current, err := net.InterfaceByIndex(iface.Index)
		if err != nil || current.Name != name {
			return fmt.Errorf("exclusive TUN index changed: %v", err)
		}
		c, cancel := context.WithTimeout(ctx, 7*time.Second)
		defer cancel()
		value, err := ReadLinkTXQueueByIndex(c, iface.Index)
		if err != nil {
			return err
		}
		if value != policy.Packets {
			return fmt.Errorf("requested TX queue length not retained")
		}
		return checkFD()
	}
	c, cancel := context.WithTimeout(ctx, 7*time.Second)
	err = SetLinkTXQueueByIndex(c, iface.Index, policy.Packets)
	cancel()
	if err != nil {
		return nil, err
	}
	if err = verify(); err != nil {
		return nil, err
	}
	return verify, nil
}
