package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/node"
)

// spoofNote says that this computer would take a packet from another network
// that claims a knock address, and what to do about it. knock itself is not
// fooled: it only believes what comes through the tunnel. A program that
// listens on every address and goes by where a packet says it is from is.
func spoofNote(self string, interfaces []string) string {
	on := strings.Join(interfaces, ", ")
	return "This computer does not check that a packet came the way its address is reached (" + on + ").\n" +
		"          Something on the local network could send one that claims a knock address. knock is not\n" +
		"          fooled, since it believes only what comes through the tunnel. A program that lets people\n" +
		"          in by their address could be: have it listen on " + self + " only, or make the check strict\n" +
		"          with 'sysctl -w net.ipv4.conf.all.rp_filter=1' (in /etc/sysctl.d to keep it)."
}

// finding is one thing doctor looked at.
type finding struct {
	OK   bool
	Text string
	Do   string // what to do about it, if it is a problem
}

// diagnose reads a device's own status and says, in the order to fix them,
// what keeps it from talking to the others or to one of them. It goes by what
// this device knows and enforces itself, not by what a server says.
func diagnose(s node.Status, peer string, now time.Time) (out []finding) {
	ok := func(format string, a ...any) { out = append(out, finding{true, fmt.Sprintf(format, a...), ""}) }
	bad := func(do, format string, a ...any) { out = append(out, finding{false, fmt.Sprintf(format, a...), do}) }

	switch {
	case s.Connected:
		ok("Connected to the server %s.", s.Server)
	case s.ServerError != "":
		bad("Check this device's internet connection and that the server is running. Devices that are already connected keep working meanwhile.",
			"Not connected to a server: %s.", s.ServerError)
	default:
		bad("Check this device's internet connection and that the server is running.", "Not connected to a server.")
	}
	if !s.Expires.IsZero() && !now.Before(s.Expires) {
		bad(fmt.Sprintf("An admin renews it with 'knk expire %s 90d', or on the dashboard under Devices.", s.Name),
			"This device expired on %s, so every other device refuses it.", s.Expires.Format("2 Jan 2006 15:04"))
		return
	}
	if !s.Policy {
		bad("An admin adds the first rule on the dashboard under Rules, or with 'knk policy apply'.",
			"The network has no rules yet, and nothing is allowed until a rule allows it.")
		return
	}
	for _, p := range s.Peers {
		if p.Forked {
			bad("Do not trust this network until an admin has compared 'knk devices' with what this device shows in 'knk status'.",
				"%s has a different history of the network from this device. A server may be hiding a change, such as a removed device.", p.Name)
		}
	}
	for _, p := range s.Peers {
		if p.Ahead {
			bad("If this stays for more than a minute, a server may be holding changes back. Tell an admin.",
				"%s has received changes to the network that this device has not.", p.Name)
			break
		}
	}
	for _, r := range s.Routes {
		if r.Problem != "" {
			bad("", "The network %s: %s", r.Name, r.Problem)
		}
	}
	if x := s.Exit; x != nil && x.Problem != "" {
		bad("", "Internet through %s is not working: %s", x.Name, x.Problem)
	}
	if s.DNSProblem != "" {
		bad("", "DNS: %s", s.DNSProblem)
	}

	if peer == "" {
		linked, up := 0, 0
		for _, p := range s.Peers {
			if p.Linked {
				linked++
			}
			if p.Linked && p.Connected {
				up++
			}
		}
		switch {
		case linked == 0:
			bad("An admin adds a rule on the dashboard under Rules.", "No rule connects this device with any other.")
		default:
			ok("The rules connect this device with %d others; %d of them are connected right now.", linked, up)
		}
		for _, b := range s.Blocked[:min(len(s.Blocked), 3)] {
			out = append(out, blocked(s, b))
		}
		return
	}

	var p *node.PeerStatus
	for i := range s.Peers {
		if s.Peers[i].Name == peer || s.Peers[i].IP.String() == peer {
			p = &s.Peers[i]
		}
	}
	if peer == s.Name {
		bad("", "%s is this device.", peer)
		return
	}
	if p == nil {
		bad("See 'knk status' for the devices this one knows. If it was added a moment ago, wait until this device is connected to a server.",
			"This device knows no device named %s. It may have been removed or renamed, or it expired.", peer)
		return
	}
	nothing := func(s string) bool { return s == "nothing" || s == "" }
	switch {
	case len(s.Unmet) > 0:
		bad("Update this device, or ask an admin to change the requirement on the dashboard under Rules.",
			"This device does not meet what the rules require, so no device lets it open anything. It must run: %s.", strings.Join(s.Unmet, "; "))
		return
	case nothing(p.Out) && nothing(p.In) && len(p.Unmet) > 0:
		bad(fmt.Sprintf("Update %s, or ask an admin to change the requirement on the dashboard under Rules.", p.Name),
			"%s does not meet what the rules require, so it can open nothing here, and no rule lets this device open anything on it. It must run: %s.", p.Name, strings.Join(p.Unmet, "; "))
		return
	case nothing(p.Out) && nothing(p.In):
		bad(fmt.Sprintf("An admin adds a rule on the dashboard under Rules, for example: allow %s -> %s: tcp/22", s.Name, p.Name),
			"No rule lets %s and %s open anything on each other, so they do not connect at all.", s.Name, p.Name)
		return
	case nothing(p.Out):
		bad(fmt.Sprintf("If %s should reach %s, an admin adds a rule for that direction.", s.Name, p.Name),
			"The rules let %s open %s here, but let this device open nothing on %s.", p.Name, p.In, p.Name)
	default:
		ok("The rules let this device open %s on %s (%s).", p.Out, p.Name, p.IP)
		if !nothing(p.In) {
			ok("The rules let %s open %s here.", p.Name, p.In)
		}
	}
	switch {
	case p.Connected && p.Path == "direct":
		ok("Connected directly to %s, %.0f ms away.", p.Endpoint, p.RTTMillis)
	case p.Connected && p.Path == "through":
		ok("Connected through %s, a device that an admin made a relay, %.0f ms away. The two devices' routers do not let them reach each other directly. %s cannot read what it carries.", p.Through, p.RTTMillis, p.Through)
	case p.Connected:
		ok("Connected through a server. That works and is slower: the two devices' routers do not let them reach each other directly. A device with a public address that an admin makes a relay ('knk relay add') can carry instead.")
	case p.Handshake.IsZero() && p.Path == "":
		bad(fmt.Sprintf("Check that %s is switched on and that 'knk status' there says it is connected.", p.Name),
			"%s has not been heard from. It is switched off, offline, or not running knock.", p.Name)
	case p.Handshake.IsZero():
		bad(fmt.Sprintf("Try to reach it, for example 'ping %s'. If that fails, run 'knk doctor %s' on %s too.", p.IP, s.Name, p.Name),
			"There is a way to reach %s, but the two have not exchanged anything yet. A connection starts with the first packet.", p.Name)
	default:
		bad(fmt.Sprintf("Check that %s is switched on and online.", p.Name),
			"The connection to %s went quiet %s ago.", p.Name, now.Sub(p.Handshake).Round(time.Second))
	}
	for _, b := range s.Blocked {
		if b.Peer == p.Name {
			out = append(out, blocked(s, b))
		}
	}
	return
}

// blocked describes traffic the rules refused, which is the usual reason for
// "it connects but the program does not work".
func blocked(s node.Status, b filter.Block) finding {
	from, to := s.Name, b.Peer
	if b.Inbound {
		from, to = to, from
	}
	if b.Route != "" {
		to = b.Route
	}
	return finding{false, fmt.Sprintf("%s tried %s on %s and was refused, because no rule allows that (%d packets, last %s).", from, b.Service, to, b.Count, b.Last.Format("15:04:05")),
		fmt.Sprintf("If it should work, an admin adds: allow %s -> %s: %s", from, to, b.Service)}
}

func doctor(_ context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		if len(args) > 1 {
			return fmt.Errorf("usage: knk doctor [device]")
		}
		s, err := node.ReadStatus(socketPath)
		if err != nil {
			fmt.Println("PROBLEM  knock is not running on this device, or this user may not ask it.")
			fmt.Println("         Start it with 'sudo knk up'. If this device never joined, use the link from an admin: 'sudo knk join <link>'.")
			return fmt.Errorf("%w", err)
		}
		peer := strings.Join(args, "")
		fmt.Printf("%s (%s) on %s\n\n", s.Name, s.IP, s.Network)
		problems := 0
		for _, f := range diagnose(s, peer, time.Now()) {
			mark := "ok      "
			if !f.OK {
				mark, problems = "PROBLEM ", problems+1
			}
			fmt.Println(mark, f.Text)
			if f.Do != "" {
				fmt.Println("         " + f.Do)
			}
		}
		if loose := netif.Unchecked(); len(loose) > 0 {
			fmt.Println("note     ", spoofNote(s.IP.String(), loose))
		}
		switch {
		case problems > 0:
			fmt.Printf("\n%d to look at, in this order.\n", problems)
		case peer != "":
			fmt.Printf("\nNothing is wrong between this device and %s as far as knock can tell. If a program still fails, check that it is running on %s and listening on its knock address.\n", peer, peer)
		default:
			fmt.Println("\nNothing is wrong as far as knock can tell. To look at one device: knk doctor <name>")
		}
		return nil
	}
}
