package netif

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// DefaultName is the interface name to request.
const DefaultName = "knock0"

// Configure assigns ip and routes prefix through the interface.
func Configure(name string, ip netip.Addr, prefix netip.Prefix) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("finding %s: %w", name, err)
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(prefix.Bits(), 32)}}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("setting address on %s: %w", name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bringing up %s: %w", name, err)
	}
	return nil
}

// CanForward reports whether this system can be a router.
const CanForward = true

func (s *System) route(p netip.Prefix) (*netlink.Route, error) {
	link, err := netlink.LinkByName(s.Interface)
	if err != nil {
		return nil, err
	}
	return &netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), 32)}}, nil
}

// AddRoute sends p through the overlay. It never replaces another route.
func (s *System) AddRoute(p netip.Prefix) error {
	r, err := s.route(p)
	if err != nil {
		return err
	}
	if err := netlink.RouteAdd(r); errors.Is(err, unix.EEXIST) {
		return errors.New("this device already has another route to it")
	} else if err != nil {
		return fmt.Errorf("adding route %s: %w", p, err)
	}
	return nil
}

// RemoveRoute undoes AddRoute.
func (s *System) RemoveRoute(p netip.Prefix) error {
	r, err := s.route(p)
	if err != nil {
		return err
	}
	if err := netlink.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("removing route %s: %w", p, err)
	}
	return nil
}

// copyLabel keeps a file's SELinux label, without which other programs may be
// refused access to it.
func copyLabel(from string, to *os.File) error {
	b := make([]byte, 1024)
	n, err := unix.Getxattr(from, "security.selinux", b)
	if err != nil {
		return nil // no SELinux here
	}
	if err := unix.Fsetxattr(int(to.Fd()), "security.selinux", b[:n], 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	return nil
}
