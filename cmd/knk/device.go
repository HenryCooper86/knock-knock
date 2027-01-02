package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

func stateDir() node.Dir {
	if d := os.Getenv("KNOCK_STATE_DIR"); d != "" {
		return node.Dir(d)
	}
	return node.Dir(defaultStateDir)
}

func defaultName() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	h = strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(h, "-"), "-")
	return strings.TrimRight(h[:min(len(h), 63)], "-")
}

func join(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	name := fs.String("name", defaultName(), "name for this device")
	noSignIn := fs.Bool("no-sign-in", false, "do not sign in, even if the network offers it; be approved by code")
	signInPort := fs.Int("sign-in-port", 0, "local port for signing in, if your provider needs a fixed one")
	return func(args []string) error {
		if err := needRoot("join"); err != nil {
			return err
		}
		raw, err := readSecret(args[0])
		if err != nil {
			return err
		}
		l, err := link.Parse(raw)
		if err != nil {
			return err
		}
		if l.Kind == link.Claim {
			return errors.New("this link creates a network; use 'knk create' with it")
		}
		if !trust.ValidName(*name) {
			return errors.New("device names use a-z, 0-9 and hyphens, up to 63 characters; choose one with --name")
		}
		operator, err := operatorID(invoker())
		if err != nil {
			operator = -1
		}
		if moved, err := node.Follow(ctx, stateDir(), l); err != nil {
			return err
		} else if moved {
			fmt.Printf("This device is in that network already, and now knows its new server. It changes over by itself within a minute, or when you run: %sknk up\n", sudo)
			return nil
		}
		signIn := signInHere(*signInPort)
		if *noSignIn {
			signIn = nil
		}
		d, err := node.Join(ctx, stateDir(), l, *name, operator, signIn, func(fp string) {
			fmt.Printf("Waiting for approval. This device's code is %s\nThe admin can enter it in the dashboard, or run: knk approve %[1]s\n\n", fp)
		})
		if err != nil {
			return err
		}
		if err := noteOperator(invoker()); err != nil {
			return err
		}
		fmt.Printf("Enrolled as %s (%s). Start it with: %sknk up\n", d.Name, d.IP, sudo)
		return nil
	}
}

func up(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	port := fs.Int("port", 0, "UDP port for WireGuard (default 41820, or any free port)")
	router := fs.Bool("router", false, "forward for routes that an admin assigns to this device (Linux only)")
	exitNode := fs.Bool("exit-node", false, "let devices that the rules allow reach the internet through this one, if an admin makes it an exit (Linux only)")
	useExit := fs.String("use-exit", "", "send this device's internet traffic through the exit with this `name` (Linux only)")
	relay := fs.Bool("relay", false, "carry packets between devices that cannot reach each other directly, if an admin makes this device a relay")
	noDNS := fs.Bool("no-dns", false, "do not use the DNS servers that the admins signed")
	noNames := fs.Bool("no-names", false, "do not add other devices' names to "+netif.HostsFile)
	var extra []netip.AddrPort
	fs.Func("endpoint", "extra public IP:PORT where this device can be reached; repeatable", func(s string) error {
		ep, err := netip.ParseAddrPort(s)
		extra = append(extra, ep)
		return err
	})
	return func([]string) error {
		if err := needRoot("up"); err != nil {
			return err
		}
		if *port < 0 || *port > 65535 {
			return errors.New("--port must be between 1 and 65535")
		}
		if (*router || *exitNode) && !netif.CanForward {
			return errors.New("only Linux devices can use --router and --exit-node")
		}
		opt := node.Options{Port: *port, Endpoints: extra, Router: *router, ExitNode: *exitNode, Exit: *useExit, Relay: *relay, Names: !*noNames, DNS: !*noDNS}
		if *useExit != "" {
			if !netif.CanForward {
				return errors.New("only Linux devices can use --use-exit so far")
			}
			// This program's own connections must keep going out directly.
			opt.Mark = netif.Mark
			netif.MarkDialer(transport.Dialer)
			net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: transport.Dialer.DialContext}
		}
		if err := prepareHost(); err != nil {
			return err
		}
		ln, err := node.ListenStatus(socketPath)
		if err != nil {
			return err
		}
		defer ln.Close()
		if err := netif.Prepare(); err != nil {
			return err
		}
		dev, err := tun.CreateTUN(netif.DefaultName, netif.MTU)
		if err != nil {
			return fmt.Errorf("creating network interface: %w", err)
		}
		sys := &netif.System{}
		opt.Dir, opt.Tun, opt.System = stateDir(), dev, sys
		a, err := node.NewAgent(opt)
		if err != nil {
			dev.Close()
			return err
		}
		defer a.Close()
		ifname, err := dev.Name()
		if err != nil {
			return err
		}
		// What it sets outside the interface does not go away by itself.
		defer netif.Unconfigure()
		if err := netif.Configure(ifname, a.Self().IP, a.Prefix()); err != nil {
			return err
		}
		sys.Interface, sys.Overlay = ifname, a.Prefix()
		go a.ServeStatus(ctx, ln)
		slog.Info("running", "name", a.Self().Name, "ip", a.Self().IP, "interface", ifname)
		return a.Run(ctx)
	}
}

// whois says who an address or a name is. A service that lets people in by
// their knock address can ask before it believes one.
func whois(_ context.Context, fs *flag.FlagSet) func([]string) error {
	asJSON := fs.Bool("json", false, "print JSON")
	return func(args []string) error {
		s, err := node.ReadStatus(socketPath)
		if err != nil {
			return err
		}
		a, ok := s.Whois(args[0], time.Now())
		if !ok {
			return fmt.Errorf("nothing in %s goes by %s, as far as this device knows", s.Network, args[0])
		}
		if *asJSON {
			e := json.NewEncoder(os.Stdout)
			e.SetIndent("", "  ")
			return e.Encode(a)
		}
		fmt.Print(describeWho(a))
		return nil
	}
}

// describeWho puts an answer in words.
func describeWho(a node.Answer) string {
	var b strings.Builder
	line := func(format string, v ...any) { fmt.Fprintf(&b, format+"\n", v...) }
	if a.Kind == "network" {
		line("%s is in %s (%s), a network behind %s.", a.Asked, a.Name, a.Prefix, a.Via)
		line("  Machines there have no keys of their own, so knock cannot say which one it is.")
		if a.Out != "" {
			line("  This device can open there: %s", a.Out)
		}
		return b.String()
	}
	what := "a device of " + a.Network
	switch {
	case a.Kind == "self":
		what = "this device"
	case a.Guest:
		what = "a guest in " + a.Network
	}
	line("%s (%s) is %s.", a.Name, a.IP, what)
	if a.Owner != "" {
		line("  Signed in as:  %s", a.Owner)
	} else {
		line("  Signed in as:  nobody; an admin let it in by its code or an invite")
	}
	if len(a.Groups) > 0 {
		line("  Groups:        %s", strings.Join(a.Groups, ", "))
	}
	line("  Key:           %s", a.Key)
	switch {
	case a.Expired:
		line("  Expired on %s, so every device refuses it.", a.Expires.Format("2 Jan 2006 15:04"))
	case !a.Expires.IsZero():
		line("  Expires:       %s", a.Expires.Format("2 Jan 2006 15:04"))
	}
	if len(a.Unmet) > 0 {
		line("  Must first run: %s. Until then it opens nothing.", strings.Join(a.Unmet, "; "))
	}
	if a.Kind == "device" {
		line("  It can open here:      %s", a.In)
		line("  This device can open:  %s", a.Out)
		if a.Connected {
			line("  Connected now.")
		} else {
			line("  Not connected now.")
		}
	}
	line("")
	line("This is what the admins signed. It holds for what comes through the tunnel,")
	line("where an address is tied to its device's key.")
	return b.String()
}

func status(_ context.Context, fs *flag.FlagSet) func([]string) error {
	asJSON := fs.Bool("json", false, "print JSON")
	return func([]string) error {
		s, err := node.ReadStatus(socketPath)
		if err != nil {
			return err
		}
		if *asJSON {
			e := json.NewEncoder(os.Stdout)
			e.SetIndent("", "  ")
			return e.Encode(s)
		}
		server := "connected to " + s.Server
		if !s.Connected {
			server = "not connected"
			if s.ServerError != "" {
				server += ": " + s.ServerError
			}
		}
		fmt.Printf("%s (%s) on %s\nServer: %s\n\n", s.Name, s.IP, s.Network, server)
		// A new program that was only downloaded changes nothing by itself.
		if old := behind(); old != "" {
			fmt.Println(old)
		} else if who, v := newest(s.Peers); v != "" {
			fmt.Printf("%s says that it runs knock %s, which is newer than the one here, %s. To get it: knk update\n\n", who, v, version.Knock)
		}
		if !s.Expires.IsZero() && !time.Now().Before(s.Expires) {
			fmt.Printf("This device expired on %s, so it is disconnected. An admin can run 'knk expire %s <when>'.\n\n", s.Expires.Format("2 Jan 2006 15:04"), s.Name)
		} else if !s.Expires.IsZero() {
			fmt.Printf("This device expires on %s unless an admin renews it.\n\n", s.Expires.Format("2 Jan 2006 15:04"))
		}
		if !s.Policy {
			fmt.Print("No policy has been applied, so nothing is allowed. An admin can run 'knk policy apply'.\n\n")
		}
		if len(s.Unmet) > 0 {
			fmt.Printf("This device does not meet what the rules require, so the others let it open nothing. It must run:\n  %s\nIt tells them: system %s %s, knock %s.\n\n", strings.Join(s.Unmet, "\n  "), cmp.Or(s.Report.System, "unknown"), s.Report.Release, cmp.Or(s.Report.Knock, "unknown"))
		}
		w := table()
		fmt.Fprintln(w, "PEER\tADDRESS\tSTATE\tPATH\tLAST HANDSHAKE")
		ahead, forked := false, ""
		hidden := 0
		for _, p := range s.Peers {
			state, last := "unreachable", "never"
			if p.Connected {
				state = "connected"
			}
			route := p.Path
			if p.Path == "direct" {
				route = fmt.Sprintf("direct %s (%.1f ms)", p.Endpoint, p.RTTMillis)
			} else if p.Path == "through" {
				route = fmt.Sprintf("through %s (%.1f ms)", p.Through, p.RTTMillis)
			} else if p.Path == "relay" && p.Connected {
				route = "through a server"
			} else if !p.Connected {
				route = "-"
			}
			if !p.Handshake.IsZero() {
				last = time.Since(p.Handshake).Round(time.Second).String() + " ago"
			}
			ahead = ahead || p.Ahead
			if p.Forked {
				forked = p.Name
			}
			if !p.Linked {
				hidden++
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.IP, state, route, last)
		}
		w.Flush()
		if hidden > 0 && s.Policy {
			fmt.Printf("\nDevices with no access to or from this one: %d\n", hidden)
		}
		if r := s.Relay; r != nil {
			fmt.Println()
			switch {
			case r.Signed && r.On:
				fmt.Printf("This device is a relay: it carries packets between devices that cannot reach each other directly.\nIn the last half minute for %d of them; %d packets since it started.\n", r.Devices, r.Packets)
			case r.Signed:
				fmt.Printf("An admin made this device a relay, and it was not started to be one, so it carries nothing.\nStart it with '%sknk up --relay', or tick it under This computer in the dashboard.\n", sudo)
			}
			if len(r.Others) > 0 {
				var names []string
				for _, o := range r.Others {
					if o.Reached {
						names = append(names, fmt.Sprintf("%s (reached, %.1f ms)", o.Name, o.RTTMillis))
					} else {
						names = append(names, o.Name+" (not reached)")
					}
				}
				fmt.Printf("Relays it can send through when a device cannot be reached directly: %s\n", strings.Join(names, ", "))
			}
		}
		if len(s.Routes) > 0 {
			fmt.Println("\nNetworks behind devices:")
			r := table()
			for _, x := range s.Routes {
				state := "in use, may open: " + x.Allow
				if x.Serve {
					state = "forwarding"
				}
				if x.Problem != "" {
					state = x.Problem
				}
				fmt.Fprintf(r, "  %s\t%s\tthrough %s\t%s\n", x.Name, formatPrefix(x.Prefix), x.Via, state)
				// With several devices that lead there, how each one stands.
				for _, o := range x.Routers {
					if !x.Serve && o.State != "" {
						fmt.Fprintf(r, "  \t\t  %s\t%s\n", o.Name, o.State)
					}
				}
			}
			r.Flush()
		}
		if x := s.Exit; x != nil {
			switch {
			case x.Problem != "":
				fmt.Printf("\nInternet through %s: NOT WORKING: %s\n", x.Name, x.Problem)
			default:
				fmt.Printf("\nInternet through %s: leaves at %s, may open: %s\n", x.Name, x.Via, x.Allow)
			}
		}
		if len(s.DNS) > 0 {
			fmt.Println("\nDNS servers signed by the admins:")
			r := table()
			for _, z := range s.DNS {
				domain := "names under " + z.Domain
				if z.Domain == trust.AllNames {
					domain = "every other name"
				}
				fmt.Fprintf(r, "  %s\t%s\n", domain, joinAddrs(z.Servers))
			}
			r.Flush()
		}
		if s.DNSProblem != "" {
			fmt.Println("\nDNS: " + s.DNSProblem)
		}
		if len(s.Blocked) > 0 {
			fmt.Println("\nRecently blocked:")
			b := table()
			for _, x := range s.Blocked[:min(len(s.Blocked), 5)] {
				from, to := s.Name, x.Peer
				if x.Inbound {
					from, to = to, from
				}
				if x.Route != "" {
					to = x.Route
				}
				fmt.Fprintf(b, "  %s -> %s\t%s\tpackets: %d\t%s ago\n", from, to, x.Service, x.Count, time.Since(x.Last).Round(time.Second))
			}
			b.Flush()
		}
		if s.StreamProblem != "" {
			fmt.Printf("\nEvents are sent nowhere, because the settings cannot be used: %s\n", s.StreamProblem)
		}
		if len(s.Streams) > 0 {
			fmt.Println("\nEvents go to:")
			printStreams(s.Streams, true)
		}
		if forked != "" {
			fmt.Printf("\nWARNING: %s has a different network history from this device. The server may be hiding a change, such as a removed device. Compare 'knk devices' with the peers above before trusting this network.\n", forked)
		}
		if ahead {
			fmt.Println("\nWarning: another device has network changes this one has not received. If this message stays, the server may be withholding them.")
		}
		return nil
	}
}

func joinAddrs(ips []netip.Addr) string {
	var s []string
	for _, ip := range ips {
		s = append(s, ip.String())
	}
	return strings.Join(s, ", ")
}
