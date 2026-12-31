package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func dnsCommand(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		switch {
		case len(args) == 1 && args[0] == "list":
			return listDNS(ctx)
		case len(args) >= 3 && args[0] == "set":
			return setDNS(ctx, args[1], args[2:])
		case len(args) == 2 && args[0] == "remove":
			return removeDNS(ctx, args[1])
		}
		return errors.New("use 'knk dns set <domain> <server address>...', 'knk dns remove <domain>' or 'knk dns list'; the domain . stands for every other name, for devices that use an exit")
	}
}

// parseDNS reads a domain and its servers as a person writes them.
func parseDNS(domain string, servers []string) (trust.DNS, error) {
	d := trust.DNS{Domain: strings.ToLower(strings.TrimSpace(domain))}
	if d.Domain != trust.AllNames {
		d.Domain = strings.Trim(d.Domain, ".")
	}
	for _, s := range servers {
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
			ip, err := netip.ParseAddr(f)
			if err != nil {
				return d, fmt.Errorf("%q is not an address; a DNS server is given by its address, for example 10.0.0.53", f)
			}
			d.Servers = append(d.Servers, ip)
		}
	}
	return d, nil
}

func describeDomain(domain string) string {
	if domain == trust.AllNames {
		return "every other name, on devices that use an exit"
	}
	return "names under " + domain
}

func listDNS(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	if len(s.log.DNS()) == 0 {
		fmt.Println("No DNS servers are set. Devices use the ones their own network gives them.")
		return nil
	}
	w := table()
	fmt.Fprintln(w, "DOMAIN\tSERVERS\tUSED FOR")
	for _, d := range s.log.DNS() {
		fmt.Fprintf(w, "%s\t%s\t%s\n", d.Domain, joinAddrs(d.Servers), describeDomain(d.Domain))
	}
	return w.Flush()
}

func setDNS(ctx context.Context, domain string, servers []string) error {
	d, err := parseDNS(domain, servers)
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetDNS(s.key, d) }); err != nil {
		return err
	}
	fmt.Printf("Devices now ask %s about %s.\n", joinAddrs(d.Servers), describeDomain(d.Domain))
	fmt.Println(dnsAdvice(s.log, d))
	return nil
}

// dnsAdvice says what else has to be true for the servers to be reachable.
func dnsAdvice(l *trust.Log, d trust.DNS) string {
	var inside []string
	for _, ip := range d.Servers {
		for _, dev := range l.Devices() {
			if dev.IP == ip {
				inside = append(inside, dev.Name)
			}
		}
		for _, r := range l.Routes() {
			if !r.Exit() && r.Prefix.Contains(ip) {
				inside = append(inside, r.Name)
			}
		}
	}
	if len(inside) > 0 {
		return fmt.Sprintf("The rules must let devices ask, for example: allow * -> %s: udp/53, tcp/53", inside[0])
	}
	if d.Domain == trust.AllNames {
		return "The questions leave through the exit, so the rule for the exit must allow udp/53 and tcp/53."
	}
	return "That address is neither a device nor behind one, so each device reaches it the way it reaches the rest of the internet."
}

func removeDNS(ctx context.Context, domain string) error {
	d, err := parseDNS(domain, nil)
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveDNS(s.key, d.Domain) }); err != nil {
		return err
	}
	fmt.Printf("Removed. Devices ask the servers their own network gives them about %s.\n", describeDomain(d.Domain))
	return nil
}

func exitCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	yes := fs.Bool("yes", false, "add without asking, even if existing rules give access to it")
	return func(args []string) error {
		switch {
		case len(args) == 3 && args[0] == "add":
			return addRoute(ctx, args[1], trust.Internet.String(), args[2:], *yes)
		case len(args) == 2 && args[0] == "remove":
			return removeRoute(ctx, args[1])
		case len(args) == 1 && args[0] == "list":
			return listRoutes(ctx)
		}
		return errors.New("use 'knk exit add <name> <device>', 'knk exit remove <name>' or 'knk exit list'")
	}
}
