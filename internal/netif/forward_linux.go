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
)

type forwarder struct {
	to        []netip.Prefix // what the firewall currently lets through
	turnedOn  bool           // forwarding was off before we started
	recovered bool           // rules left by a crash have been looked for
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
	if !s.recovered {
		// If a crash left forwarding on, the rule saying so is still here.
		old, err := iptables("-S", forwardChain)
		s.turnedOn = err == nil && slices.Contains(strings.Split(old, "\n"), dropAll)
		s.recovered = true
		if err == nil && len(to) == 0 {
			return s.stopForwarding()
		}
	}
	if len(to) == 0 {
		if s.to == nil {
			return nil
		}
		return s.stopForwarding()
	}
	if slices.Equal(to, s.to) && hooked() && forwarding() {
		return nil
	}
	s.to = to // even if this fails halfway, there is something to undo
	if !forwarding() {
		s.turnedOn = true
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
	if s.turnedOn {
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
	cmd := exec.Command("iptables-restore", "-w", "5", "--noflush")
	cmd.Stdin = strings.NewReader(in)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("setting firewall rules: %w: %s", err, strings.TrimSpace(string(out)))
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
	return nil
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

// othersForward reports whether something else, such as a container engine,
// has its own forwarding rules and so may depend on forwarding by now.
func othersForward() bool {
	out, err := iptables("-S", "FORWARD")
	if err != nil {
		return false
	}
	for line := range strings.Lines(out) {
		if line = strings.TrimSpace(line); line != "" && line != "-P FORWARD ACCEPT" && line != "-A FORWARD -j "+forwardChain {
			return true
		}
	}
	return false
}

func (s *System) stopForwarding() error {
	// Forwarding goes off before the rules that contain it.
	if s.turnedOn && forwarding() && othersForward() {
		slog.Info("leaving forwarding on, because another program has rules for it")
	} else if s.turnedOn && forwarding() {
		if err := os.WriteFile(forwardFile, []byte("0"), 0); err != nil {
			return fmt.Errorf("turning off forwarding: %w", err)
		}
	}
	var errs error
	for _, h := range hooks {
		if _, err := iptables("-t", h.table, "-S", h.target); err != nil {
			continue // no such chain
		}
		for {
			if _, err := iptables(h.with("-D")...); err != nil {
				break
			}
		}
		_, err := iptables("-t", h.table, "-F", h.target)
		if err == nil {
			_, err = iptables("-t", h.table, "-X", h.target)
		}
		errs = errors.Join(errs, err)
	}
	if errs == nil {
		s.to, s.turnedOn = nil, false
	}
	return errs
}
