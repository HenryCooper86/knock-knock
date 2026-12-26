package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"

	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
)

func routeCommand(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		switch {
		case len(args) == 1 && args[0] == "list":
			return listRoutes(ctx)
		case len(args) == 4 && args[0] == "add":
			return addRoute(ctx, args[1], args[2], args[3])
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
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func parsePrefix(s string) (netip.Prefix, error) {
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

func addRoute(ctx context.Context, name, network, device string) error {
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
	before := policy.ViewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		return l.SignSetRoute(s.key, trust.Route{Name: name, Prefix: p, Via: d.Identity})
	}); err != nil {
		return err
	}
	fmt.Printf("%s now stands for %s, reached through %s.\nOn %s, start knock with: sudo knock up --router\n", name, formatPrefix(p), d.Name, d.Name)
	if cs := policy.Diff(before, policy.ViewOf(s.log)); len(cs) > 0 {
		fmt.Println("\nExisting rules already give access to it:")
		printChanges(cs)
	} else {
		fmt.Printf("Nothing may use it until a policy names it, for example: allow laptop -> %s: tcp/443\n", name)
	}
	return nil
}

func removeRoute(ctx context.Context, name string) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveRoute(s.key, name) }); err != nil {
		return err
	}
	fmt.Printf("Removed %s. Rules that name it stay in the policy and would apply again to a new route with this name.\n", name)
	return nil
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
