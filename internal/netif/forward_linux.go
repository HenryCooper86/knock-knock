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
	dropAll      = "-A " + forwardChain + " -j DROP"
	// forwardMark exists while forwarding is on because of us. Unlike a
	// firewall rule it survives a firewall reload, and like the setting itself
	// it is gone after a restart of the machine.
	forwardMark = "/run/knock-knock-forwarding"
)

type forwarder struct {
	applied []netip.Prefix // what the firewall lets through; nil if unsure
	active  bool           // there is something to undo
	started bool           // leftovers of a crash have been looked for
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
		if err := os.WriteFile(forwardMark, nil, 0o600); err != nil {
			return fmt.Errorf("recording that forwarding was off: %w", err)
		}
	}
	// iptables-restore replaces both chains in one step.
	in := fmt.Sprintf("*filter\n:%s - [0:0]\n", forwardChain)
	rule := func(chain, format string, args ...any) {
		in += "-A " + chain + " " + fmt.Sprintf(format, args...) + "\n"
	}
	for _, p := range to {
		rule(forwardChain, "-i %s -s %s -d %s -j ACCEPT", s.Interface, s.Overlay, p)
	}
	rule(forwardChain, "-o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", s.Interface)
	rule(forwardChain, "-i %s -j DROP", s.Interface)
	rule(forwardChain, "-o %s -j DROP", s.Interface)
	if turnedOn() {
		// Do not become a router for anyone else.
		in += dropAll + "\n"
	}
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
	if turnedOn() && forwarding() && othersForward() {
		// Engines put their own rules first, so blocking the rest is safe and
		// keeps this device from forwarding for strangers.
		slog.Info("leaving forwarding on for the container or virtual machine engine here; everything else stays blocked")
		if err := restore(fmt.Sprintf("*filter\n:%s - [0:0]\n%s\nCOMMIT\n", forwardChain, dropAll)); err != nil {
			return err
		}
		if _, err := iptables(hooks[0].with("-C")...); err != nil {
			if _, err := iptables(hooks[0].with("-A")...); err != nil {
				return err
			}
		}
		err := unhook(hooks[1])
		s.active = err != nil
		return err
	}
	// Forwarding goes off before the rules that contain it.
	if turnedOn() {
		if err := os.WriteFile(forwardFile, []byte("0"), 0); err != nil {
			return fmt.Errorf("turning off forwarding: %w", err)
		}
	}
	if err := errors.Join(unhook(hooks[0]), unhook(hooks[1])); err != nil {
		return err
	}
	if err := os.Remove(forwardMark); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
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
