package netif

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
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

// AddRoute sends p through the overlay.
func (s *System) AddRoute(p netip.Prefix) error { return s.route("add", p) }

// RemoveRoute undoes AddRoute.
func (s *System) RemoveRoute(p netip.Prefix) error { return s.route("delete", p) }

func (s *System) route(verb string, p netip.Prefix) error {
	out, err := exec.Command("/sbin/route", "-n", verb, "-net", p.String(), "-interface", s.Interface).CombinedOutput()
	// route can fail and still report success.
	if err != nil || bytes.Contains(out, []byte("File exists")) || bytes.Contains(out, []byte("not in table")) {
		return fmt.Errorf("route %s %s: %s", verb, p, bytes.TrimSpace(out))
	}
	return nil
}

func copyLabel(string, *os.File) error { return nil }
