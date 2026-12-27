package netif

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// DefaultName lets the kernel choose the next free utun number.
const DefaultName = "utun"

// Configure assigns ip and routes prefix through the interface.
func Configure(name string, ip netip.Addr, prefix netip.Prefix) error {
	for _, args := range [][]string{
		{"/sbin/ifconfig", name, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up"},
		{"/sbin/route", "-q", "-n", "add", "-net", prefix.String(), "-interface", name},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", args[0], err, out)
		}
	}
	return nil
}

// CanForward reports whether this system can be a router.
const CanForward = false

type forwarder struct{}

// Forward is not supported on macOS.
func (s *System) Forward(to []netip.Prefix) error {
	if len(to) == 0 {
		return nil
	}
	return errors.New("only Linux devices can forward")
}

// UseExit is not supported on macOS.
func (s *System) UseExit(on bool) error {
	if !on {
		return nil
	}
	return errors.New("only Linux devices can send their internet traffic through an exit")
}

// MarkDialer does nothing on macOS, where no exit can be used.
func MarkDialer(*net.Dialer) {}

// NeedsForwarder says whether SetDNS expects this program to answer at the
// address it is given. macOS asks the signed servers itself.
const NeedsForwarder = false

// SetDNS makes macOS ask the servers of each domain for names under it. The
// entry for every other name is not used here.
func (s *System) SetDNS(_ netip.Addr, zones []Zone) ([]netip.Addr, error) {
	return nil, setResolvers(ResolverDir, zones)
}

// RouteOwner reports whether the system has a route to exactly p.
func (s *System) RouteOwner(p netip.Prefix) (Owner, error) {
	link, err := net.InterfaceByName(s.Interface)
	if err != nil {
		return Nobody, err
	}
	raw, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return Nobody, fmt.Errorf("listing routes: %w", err)
	}
	ms, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return Nobody, fmt.Errorf("listing routes: %w", err)
	}
	owner := Nobody
	for _, m := range ms {
		r, ok := m.(*route.RouteMessage)
		// Scoped routes serve only programs bound to an interface, and cloned
		// ones are a cache of other routes.
		if !ok || r.Flags&(unix.RTF_IFSCOPE|unix.RTF_WASCLONED) != 0 || len(r.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst, ok := r.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		bits := 32
		if mask, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok && r.Flags&unix.RTF_HOST == 0 {
			bits, _ = net.IPMask(mask.IP[:]).Size()
		}
		if netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits) != p {
			continue
		}
		if r.Index != link.Index {
			return Other, nil
		}
		owner = Ours
	}
	return owner, nil
}

// AddRoute sends p through the overlay.
func (s *System) AddRoute(p netip.Prefix) error { return s.change("add", p, Ours) }

// RemoveRoute undoes AddRoute. A route that is already gone is not an error.
func (s *System) RemoveRoute(p netip.Prefix) error {
	// Deleting ignores the interface, so do not touch someone else's route.
	if o, err := s.RouteOwner(p); err != nil || o != Ours {
		return err
	}
	if err := s.change("delete", p, Nobody); err != nil {
		return err
	}
	return s.giveBack(p)
}

// giveBack restores the route of a network this device joined while ours was
// in place. macOS keeps one route per prefix and would leave it without any.
func (s *System) giveBack(p netip.Prefix) error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			own, err := netip.ParsePrefix(a.String())
			if err != nil || i.Name == s.Interface || own.Masked() != p {
				continue
			}
			if out, err := exec.Command("/sbin/route", "-n", "add", "-net", p.String(), "-interface", i.Name).CombinedOutput(); err != nil {
				return fmt.Errorf("restoring the route of %s: %s", i.Name, bytes.TrimSpace(out))
			}
			return nil
		}
	}
	return nil
}

// change looks at the result, because route can fail and still report success.
func (s *System) change(verb string, p netip.Prefix, want Owner) error {
	out, err := exec.Command("/sbin/route", "-n", verb, "-net", p.String(), "-interface", s.Interface).CombinedOutput()
	if o, lerr := s.RouteOwner(p); err != nil || lerr != nil || o != want {
		return fmt.Errorf("route %s %s: %s", verb, p, bytes.TrimSpace(out))
	}
	return nil
}

func copyLabel(string, *os.File) error { return nil }
