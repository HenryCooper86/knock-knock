package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"

	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
)

func routeCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	yes := fs.Bool("yes", false, "add without asking, even if existing rules give access to it")
	return func(args []string) error {
		switch {
		case len(args) == 1 && args[0] == "list":
			return listRoutes(ctx)
		case len(args) == 4 && args[0] == "add":
			return addRoute(ctx, args[1], args[2], args[3], *yes)
		case len(args) == 2 && args[0] == "remove":
			return removeRoute(ctx, args[1])
		}
		return errors.New("use 'knock route add <name> <address or network> <device>', 'knock route remove <name>' or 'knock route list'")
	}
}

func listRoutes(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	w := table()
	fmt.Fprintln(w, "NAME\tNETWORK\tTHROUGH")
	for _, r := range s.log.Routes() {
		via, _ := s.log.Device(r.Via)
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Name, formatPrefix(r.Prefix), via.Name)
	}
	return w.Flush()
}

func formatPrefix(p netip.Prefix) string {
	if p == trust.Internet {
		return "the internet"
	}
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func parsePrefix(s string) (netip.Prefix, error) {
	if s == "internet" || s == trust.Internet.String() {
		return trust.Internet, nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q is not an address or network; use for example 192.168.1.20 or 192.168.1.0/24", s)
	}
	if p != p.Masked() {
		return p, fmt.Errorf("%s is not the start of a network; did you mean %s?", p, p.Masked())
	}
	return p, nil
}

func addRoute(ctx context.Context, name, network, device string, yes bool) error {
	p, err := parsePrefix(network)
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	d, err := findDevice(s.log, device)
	if err != nil {
		return err
	}
	r := trust.Route{Name: name, Prefix: p, Via: d.Identity}
	cs, err := s.routeGrants(r)
	if err != nil {
		return err
	}
	rules := rulesNaming(s.log, name)
	if len(rules) > 0 || len(cs) > 0 {
		fmt.Printf("Existing rules would apply to %s at once:\n", name)
		for _, r := range rules {
			fmt.Println("  " + r)
		}
		printChanges(cs)
		if !yes {
			if err := confirm("\nAdd it?"); err != nil {
				return err
			}
		}
	}
	if err := s.addRoute(ctx, r); err != nil {
		return err
	}
	if r.Exit() {
		fmt.Printf("%s is now an exit: devices that a rule allows can send their internet traffic through %s.\n", name, d.Name)
		fmt.Printf("On %s, start knock with:           sudo knock up --exit-node\n", d.Name)
		fmt.Printf("On a device that should use it:    sudo knock up --use-exit %s\n", name)
		fmt.Printf("A rule for it does not open private addresses or other networks behind devices.\n")
		if len(cs) == 0 && len(rules) == 0 {
			fmt.Printf("Nothing may use it until a policy names it, for example: allow laptop -> %s: any\n", name)
		}
		return nil
	}
	fmt.Printf("%s now stands for %s, reached through %s.\nOn %s, start knock with: sudo knock up --router\n", name, formatPrefix(p), d.Name, d.Name)
	if len(cs) == 0 && len(rules) == 0 {
		fmt.Printf("Nothing may use it until a policy names it, for example: allow laptop -> %s: tcp/443\n", name)
	}
	return nil
}

// routeGrants lists the access that adding r would give under existing rules.
func (s *session) routeGrants(r trust.Route) ([]policy.Change, error) {
	// Signing checks the route. The result is not sent anywhere.
	if _, err := s.log.SignSetRoute(s.key, r); err != nil {
		return nil, err
	}
	before := policy.ViewOf(s.log)
	after := before
	after.Routes = append(slices.Clone(before.Routes), r)
	return policy.Diff(before, after), nil
}

// rulesNaming lists rules for a route's name. They matter even if no current
// device gains anything, because one could later.
func rulesNaming(l *trust.Log, name string) []string {
	out := []string{}
	if p := l.Policy(); p != nil {
		for _, r := range p.Rules {
			if slices.ContainsFunc(r.To, func(s trust.Subject) bool { return s.Route == name }) {
				out = append(out, policy.FormatRule(r, l.Devices()))
			}
		}
	}
	return out
}

// addRoute adds r only if the network is still as it was when shown.
func (s *session) addRoute(ctx context.Context, r trust.Route) error {
	head := s.log.Head()
	return s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		if l.Head() != head {
			return trust.Signed{}, errors.New("the network changed in the meantime; try again")
		}
		return l.SignSetRoute(s.key, r)
	})
}

func removeRoute(ctx context.Context, name string) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	before := policy.ViewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveRoute(s.key, name) }); err != nil {
		return err
	}
	fmt.Printf("Removed %s. Rules that name it stay in the policy, as comments in 'knock policy show', and would apply again to a new route with this name.\n", name)
	printLosses(before, s.log)
	return nil
}

// printLosses shows other access that went with something removed.
func printLosses(before policy.View, l *trust.Log) {
	if cs := policy.Diff(before, policy.ViewOf(l)); len(cs) > 0 {
		fmt.Println("\nThis also changed:")
		printChanges(cs)
	}
}

// findTarget finds a device or route.
func findTarget(l *trust.Log, name string) (policy.Target, error) {
	for _, t := range policy.Targets(l.Devices(), l.Routes()) {
		if t.Name() == name {
			return t, nil
		}
	}
	return policy.Target{}, fmt.Errorf("no device or route is named %q; see 'knock devices' and 'knock route list'", name)
}
