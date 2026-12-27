package netif

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// An exit takes everything that has no more specific route. The main table
// keeps deciding where it has one, and this program's own packets, which carry
// Mark, never look at the exit's table.
const (
	exitTable    = 27502
	exitMainRule = 27500 // priority: the main table, but not its default route
	exitRule     = 27501 // priority: everything unmarked goes to the exit's table
	markIn       = "KNOCK-MARK-IN"
	markOut      = "KNOCK-MARK-OUT"
)

var markHooks = []hook{{"mangle", "PREROUTING", markIn}, {"mangle", "POSTROUTING", markOut}}

// NeedsForwarder says whether SetDNS expects this program to answer at the
// address it is given.
const NeedsForwarder = true

// SetDNS makes this device ask the server at to for every name, or with an
// invalid address puts back what was there. It returns the servers the device
// used before, which still answer for names that no signed entry covers.
func (s *System) SetDNS(to netip.Addr, _ []Zone) ([]netip.Addr, error) {
	return setResolv(ResolvFile, to)
}

// MarkDialer makes connections from d carry Mark.
func MarkDialer(d *net.Dialer) {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, Mark) }); err != nil {
			return err
		}
		return serr
	}
}

func exitRules(family int) []*netlink.Rule {
	main := netlink.NewRule()
	main.Family, main.Priority, main.Table, main.SuppressPrefixlen = family, exitMainRule, unix.RT_TABLE_MAIN, 0
	exit := netlink.NewRule()
	exit.Family, exit.Priority, exit.Table, exit.Mark, exit.Invert = family, exitRule, exitTable, Mark, true
	return []*netlink.Rule{main, exit}
}

func hasIPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

// UseExit sends everything this device has no other route for into the
// overlay, where the filter and WireGuard decide which exit gets it, if any.
// IPv6 has no way through and is refused, so that it cannot go around. Off
// removes all of it, including what a crash left behind.
func (s *System) UseExit(on bool) error {
	families := []int{netlink.FAMILY_V4}
	if hasIPv6() {
		families = append(families, netlink.FAMILY_V6)
	}
	if !on {
		if s.exitKnown && !s.exit {
			return nil
		}
		var errs error
		for _, f := range families {
			for _, r := range exitRules(f) {
				for range 8 { // duplicates, if any
					if err := netlink.RuleDel(r); err != nil {
						break
					}
				}
			}
			rs, err := netlink.RouteListFiltered(f, &netlink.Route{Table: exitTable}, netlink.RT_FILTER_TABLE)
			errs = errors.Join(errs, err)
			for _, r := range rs {
				if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
					errs = errors.Join(errs, err)
				}
			}
		}
		if _, err := exec.LookPath("iptables"); err == nil {
			errs = errors.Join(errs, unhook(markHooks[0]), unhook(markHooks[1]))
		}
		s.exit, s.exitKnown = errs != nil, true
		return errs
	}
	s.exit, s.exitKnown = true, true
	link, err := netlink.LinkByName(s.Interface)
	if err != nil {
		return err
	}
	// The routes come first: a rule that points at an empty table does nothing.
	all := &netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK, Table: exitTable, Dst: &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
	if err := netlink.RouteReplace(all); err != nil {
		return fmt.Errorf("routing through the exit: %w", err)
	}
	if len(families) > 1 {
		none := &netlink.Route{Table: exitTable, Type: unix.RTN_UNREACHABLE, Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
		if err := netlink.RouteReplace(none); err != nil {
			return fmt.Errorf("blocking IPv6, which the exit cannot carry: %w", err)
		}
	}
	if err := s.keepReplies(); err != nil {
		return err
	}
	for _, f := range families {
		have, err := netlink.RuleList(f)
		if err != nil {
			return fmt.Errorf("listing routing rules: %w", err)
		}
		for _, want := range exitRules(f) {
			found := false
			for _, r := range have {
				found = found || r.Priority == want.Priority && r.Table == want.Table
			}
			if !found {
				if err := netlink.RuleAdd(want); err != nil {
					return fmt.Errorf("adding a routing rule: %w", err)
				}
			}
		}
	}
	return nil
}

// keepReplies lets answers to this program's own packets in. They arrive from
// addresses that everything else reaches through the overlay, which a strict
// reverse path check takes for forgery unless they carry the mark too.
func (s *System) keepReplies() error {
	err := os.WriteFile("/proc/sys/net/ipv4/conf/all/src_valid_mark", []byte("1"), 0)
	if err == nil {
		_, err = exec.LookPath("iptables")
	}
	if err == nil && !markHooked() {
		err = restore(fmt.Sprintf("*mangle\n:%s - [0:0]\n:%s - [0:0]\n-A %s -j CONNMARK --restore-mark\n-A %s -m mark --mark %d -j CONNMARK --save-mark\nCOMMIT\n", markIn, markOut, markIn, markOut, Mark))
		for _, h := range markHooks {
			if err == nil {
				_, err = iptables(h.with("-I")...)
			}
		}
	}
	if err != nil && strictReversePath() {
		return fmt.Errorf("this device checks the reverse path strictly (rp_filter=1), and using an exit then needs iptables with connection marks: %w", err)
	}
	return nil
}

func markHooked() bool {
	for _, h := range markHooks {
		if _, err := iptables(h.with("-C")...); err != nil {
			return false
		}
	}
	return true
}

func strictReversePath() bool {
	files, _ := filepath.Glob("/proc/sys/net/ipv4/conf/*/rp_filter")
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) == "1" {
			return true
		}
	}
	return false
}
