package netif

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
)

const (
	forwardFile  = "/proc/sys/net/ipv4/ip_forward"
	forwardChain = "KNOCK-FORWARD"
	natChain     = "KNOCK-POSTROUTING"
	// forwardMark exists while forwarding is on because of us, and holds the
	// firewall's default for forwarded packets from before. Unlike a
	// firewall rule it survives a firewall reload, and like the setting itself
	// it is gone after a restart of the machine.
	forwardMark = "/run/knock-knock-forwarding"
)

type forwarder struct {
	exit, exitKnown bool           // this device's own traffic leaves through an exit
	applied         []netip.Prefix // what the firewall lets through; nil if unsure
	active          bool           // there is something to undo
	started         bool           // leftovers of a crash have been looked for
}

func iptables(args ...string) (string, error) {
	out, err := exec.Command("iptables", append([]string{"-w", "5"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("iptables %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Forward lets peers reach exactly these networks through this device, and
// nothing beyond them. With none it restores what was there before.
func (s *System) Forward(to []netip.Prefix) error {
	if _, err := exec.LookPath("iptables"); err != nil {
		if len(to) == 0 {
			return nil
		}
		return errors.New("forwarding needs the iptables command; install it")
	}
	if !s.started {
		_, err := iptables("-S", forwardChain)
		s.active, s.started = err == nil || turnedOn(), true
	}
	if len(to) == 0 {
		if !s.active {
			return nil
		}
		return s.stopForwarding()
	}
	if s.applied != nil && slices.Equal(to, s.applied) && hooked() && forwarding() {
		return nil
	}
	s.active, s.applied = true, nil
	if !forwarding() {
		if err := markForwarding(); err != nil {
			return fmt.Errorf("recording that forwarding was off: %w", err)
		}
	}
	if turnedOn() {
		// Do not become a router for anyone else. The default applies after
		// every rule, so it cannot get ahead of a container engine's.
		if _, err := iptables("-P", "FORWARD", "DROP"); err != nil {
			return err
		}
	}
	// iptables-restore replaces both chains in one step.
	in := fmt.Sprintf("*filter\n:%s - [0:0]\n", forwardChain)
	rule := func(chain, format string, args ...any) {
		in += "-A " + chain + " " + fmt.Sprintf(format, args...) + "\n"
	}
	// The most specific first, so that being an exit does not open a network
	// that is not also a route of its own.
	sorted := slices.Clone(to)
	slices.SortStableFunc(sorted, func(a, b netip.Prefix) int { return b.Bits() - a.Bits() })
	for _, p := range sorted {
		if p.Bits() == 0 {
			for _, x := range append([]netip.Prefix{s.Overlay}, Private...) {
				rule(forwardChain, "-i %s -d %s -j DROP", s.Interface, x)
			}
		}
		rule(forwardChain, "-i %s -s %s -d %s -j ACCEPT", s.Interface, s.Overlay, p)
	}
	rule(forwardChain, "-o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", s.Interface)
	rule(forwardChain, "-i %s -j DROP", s.Interface)
	rule(forwardChain, "-o %s -j DROP", s.Interface)
	in += fmt.Sprintf("COMMIT\n*nat\n:%s - [0:0]\n", natChain)
	for _, p := range to {
		// Hosts there have no route back to the overlay, so they must see this
		// device's own address.
		rule(natChain, "-s %s -d %s ! -o %s -j MASQUERADE", s.Overlay, p, s.Interface)
	}
	in += "COMMIT\n"
	if err := restore(in); err != nil {
		return err
	}
	for _, h := range hooks {
		if _, err := iptables(h.with("-C")...); err != nil {
			if _, err := iptables(h.with("-I")...); err != nil {
				return err
			}
		}
	}
	if !forwarding() {
		if err := os.WriteFile(forwardFile, []byte("1"), 0); err != nil {
			return fmt.Errorf("turning on forwarding: %w", err)
		}
	}
	s.applied = slices.Clone(to)
	return nil
}

func restore(rules string) error {
	cmd := exec.Command("iptables-restore", "-w", "5", "--noflush")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("setting firewall rules: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// forwardDefault is what happens to forwarded packets that match no rule.
func forwardDefault() (string, error) {
	out, err := iptables("-S", "FORWARD")
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(out) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "-P FORWARD "); ok {
			return p, nil
		}
	}
	return "", errors.New("cannot read the firewall's default for forwarding")
}

func markForwarding() error {
	if turnedOn() {
		return nil // keep what was there before a crash
	}
	p, err := forwardDefault()
	if err != nil {
		return err
	}
	return os.WriteFile(forwardMark, []byte(p), 0o600)
}

func turnedOn() bool {
	_, err := os.Stat(forwardMark)
	return err == nil
}

type hook struct{ table, chain, target string }

var hooks = []hook{{"filter", "FORWARD", forwardChain}, {"nat", "POSTROUTING", natChain}}

func (h hook) with(verb string) []string {
	return []string{"-t", h.table, verb, h.chain, "-j", h.target}
}

// hooked reports whether the rules are still in use. Reloading a firewall can
// remove them.
func hooked() bool {
	if p, err := forwardDefault(); turnedOn() && (err != nil || p != "DROP") {
		return false
	}
	for _, h := range hooks {
		if _, err := iptables(h.with("-C")...); err != nil {
			return false
		}
	}
	return true
}

func forwarding() bool {
	b, err := os.ReadFile(forwardFile)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// engines are chain names of programs that need forwarding themselves.
var engines = []string{"DOCKER", "KUBE-", "LIBVIRT_", "CNI-", "NETAVARK", "FLANNEL", "cali-"}

// othersForward reports whether a container or virtual machine engine has
// started and may depend on forwarding by now.
func othersForward() bool {
	out, err := iptables("-S", "FORWARD")
	if err != nil {
		return false
	}
	for line := range strings.Lines(out) {
		if _, target, ok := strings.Cut(line, " -j "); ok && slices.ContainsFunc(engines, func(e string) bool { return strings.HasPrefix(target, e) }) {
			return true
		}
	}
	return false
}

func (s *System) stopForwarding() error {
	s.applied = nil
	mine := turnedOn()
	if mine && forwarding() && othersForward() {
		slog.Info("leaving forwarding on for the container or virtual machine engine here; everything else stays blocked")
		mine = false
	}
	// Forwarding goes off before the rules that contain it.
	if mine {
		if err := os.WriteFile(forwardFile, []byte("0"), 0); err != nil {
			return fmt.Errorf("turning off forwarding: %w", err)
		}
	}
	if err := errors.Join(unhook(hooks[0]), unhook(hooks[1])); err != nil {
		return err
	}
	if mine {
		if b, err := os.ReadFile(forwardMark); err == nil && string(b) == "ACCEPT" {
			if _, err := iptables("-P", "FORWARD", "ACCEPT"); err != nil {
				return err
			}
		}
		if err := os.Remove(forwardMark); err != nil {
			return err
		}
	}
	s.active = false
	return nil
}

// unhook removes a chain and every use of it.
func unhook(h hook) error {
	if _, err := iptables("-t", h.table, "-S", h.target); err != nil {
		return nil // no such chain
	}
	for {
		if _, err := iptables(h.with("-D")...); err != nil {
			break
		}
	}
	if _, err := iptables("-t", h.table, "-F", h.target); err != nil {
		return err
	}
	_, err := iptables("-t", h.table, "-X", h.target)
	return err
}
