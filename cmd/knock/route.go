package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
)

func routeCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	yes := fs.Bool("yes", false, "add without asking, even if existing rules give access to it")
	return func(args []string) error {
		switch {
		case len(args) == 1 && args[0] == "list":
			return listRoutes(ctx)
		case len(args) >= 4 && args[0] == "add":
			return addRoute(ctx, args[1], args[2], args[3:], *yes)
		case len(args) >= 3 && args[0] == "through":
			return setRouters(ctx, args[1], args[2:], *yes)
		case len(args) == 2 && args[0] == "remove":
			return removeRoute(ctx, args[1])
		}
		return errors.New("use 'knock route add <name> <address or network> <device> [<device>...]', 'knock route through <name> <device> [<device>...]', 'knock route remove <name>' or 'knock route list'")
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
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Name, formatPrefix(r.Prefix), strings.Join(routerNames(s.log, r), ", then "))
	}
	return w.Flush()
}

// routerNames are the devices that lead to r, in their order.
func routerNames(l *trust.Log, r trust.Route) (out []string) {
	for _, k := range r.Routers() {
		d, _ := l.Device(k)
		out = append(out, d.Name)
	}
	return
}

// through returns r led to by the devices named, in that order.
func through(l *trust.Log, r trust.Route, devices []string) (trust.Route, error) {
	r.Also = nil
	for i, name := range devices {
		d, err := findDevice(l, name)
		if err != nil {
			return r, err
		}
		if i == 0 {
			r.Via = d.Identity
		} else {
			r.Also = append(r.Also, d.Identity)
		}
	}
	return r, nil
}

// routerNotes warns before a network gets a second device that leads to it:
// a knock from before there could be one does not read the change.
func routerNotes(l *trust.Log, r trust.Route, said map[trust.Key]trust.Report) (notes []string) {
	// An older knock reads neither a second device nor new devices for a
	// network that exists.
	changing := slices.ContainsFunc(l.Routes(), func(x trust.Route) bool { return x.Name == r.Name })
	if len(r.Also) == 0 && !changing {
		return nil
	}
	if with := l.MovesWith(r.Name); len(with) > 0 {
		is := "shares addresses with it and is"
		if len(with) > 1 {
			is = "share addresses with it and are"
		}
		notes = append(notes, fmt.Sprintf("%s %s led to by the same devices, so this changes there too.", strings.Join(with, ", "), is))
	}
	if !slices.ContainsFunc(l.Routes(), func(x trust.Route) bool { return len(x.Also) > 0 }) {
		notes = append(notes, fmt.Sprintf("Several devices for one network, and other devices for a network that exists, need knock %s or newer on every server and device. Update the servers first: an older one refuses this change.", trust.SeveralRoutersSince))
	}
	var old []string
	for _, d := range l.Devices() {
		// One that is heard from and names no version is older still.
		if rep, ok := said[d.Identity]; ok && !trust.AtLeast(rep.Knock, trust.SeveralRoutersSince) {
			old = append(old, d.Name)
		}
	}
	if len(old) > 0 {
		runs := "run"
		if len(old) == 1 {
			runs = "runs"
		}
		notes = append(notes, fmt.Sprintf("%s %s an older knock. Until it is updated it will not take this change or any after it, and keeps the rules and networks it has now. A device that has not been heard from is not listed: nobody knows what it runs.", strings.Join(old, ", "), runs))
	}
	return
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

func addRoute(ctx context.Context, name, network string, devices []string, yes bool) error {
	p, err := parsePrefix(network)
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	r, err := through(s.log, trust.Route{Name: name, Prefix: p}, devices)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(s.log.Routes(), func(x trust.Route) bool { return x.Name == name }) {
		return fmt.Errorf("there is already a network named %s; to change which devices lead to it use 'knock route through %s <device> [<device>...]'", name, name)
	}
	cs, err := s.routeGrants(r)
	if err != nil {
		return err
	}
	d, _ := s.log.Device(r.Via)
	notes := routerNotes(s.log, r, s.said)
	for _, note := range notes {
		fmt.Println("Note:", note)
	}
	rules := rulesNaming(s.log, name)
	if len(rules) > 0 || len(cs) > 0 {
		fmt.Printf("Existing rules would apply to %s at once:\n", name)
		for _, r := range rules {
			fmt.Println("  " + r)
		}
		printChanges(cs)
	}
	if (len(rules) > 0 || len(cs) > 0 || len(notes) > 0) && !yes {
		if err := confirm("\nAdd it?"); err != nil {
			return err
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
	if names := routerNames(s.log, r); len(names) > 1 {
		fmt.Printf("%s now stands for %s, reached through %s. Each device uses the first of them that it can reach.\nOn each of them, start knock with: sudo knock up --router\n", name, formatPrefix(p), strings.Join(names, ", then "))
	} else {
		fmt.Printf("%s now stands for %s, reached through %s.\nOn %s, start knock with: sudo knock up --router\n", name, formatPrefix(p), d.Name, d.Name)
	}
	if len(cs) == 0 && len(rules) == 0 {
		fmt.Printf("Nothing may use it until a policy names it, for example: allow laptop -> %s: tcp/443\n", name)
	}
	return nil
}

// routeGrants lists how access would change under existing rules if r were
// added, or if the devices that lead to it were changed to r's.
func (s *session) routeGrants(r trust.Route) ([]policy.Change, error) {
	// What could not be signed is refused before anything is shown.
	if err := s.log.CheckRoute(r); err != nil {
		return nil, err
	}
	before := s.viewOf(s.log)
	after := before
	with := s.log.MovesWith(r.Name)
	after.Routes = append(slices.DeleteFunc(slices.Clone(before.Routes), func(x trust.Route) bool { return x.Name == r.Name }), r)
	for i, x := range after.Routes {
		if slices.Contains(with, x.Name) {
			after.Routes[i].Via, after.Routes[i].Also = r.Via, r.Also
		}
	}
	slices.SortFunc(after.Routes, func(x, y trust.Route) int { return strings.Compare(x.Name, y.Name) })
	return policy.Diff(before, after), nil
}

// setRouters changes which devices lead to a network, and in which order.
func setRouters(ctx context.Context, name string, devices []string, yes bool) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(s.log.Routes(), func(x trust.Route) bool { return x.Name == name })
	if at < 0 {
		return fmt.Errorf("there is no network named %s; see 'knock route list'", name)
	}
	was := s.log.Routes()[at]
	if was.Exit() {
		return errors.New("an exit has one device. For a second way out, add a second exit and choose between them on each device")
	}
	r, err := through(s.log, was, devices)
	if err != nil {
		return err
	}
	cs, err := s.routeGrants(r)
	if err != nil {
		return err
	}
	names := routerNames(s.log, r)
	fmt.Printf("%s (%s) is reached through %s.\nIt would be: %s.\n", name, formatPrefix(r.Prefix), strings.Join(routerNames(s.log, was), ", then "), strings.Join(names, ", then "))
	for _, note := range routerNotes(s.log, r, s.said) {
		fmt.Println("Note:", note)
	}
	if len(cs) > 0 {
		fmt.Println("This changes what the rules open:")
		printChanges(cs)
	}
	if !yes {
		if err := confirm("\nChange it?"); err != nil {
			return err
		}
	}
	if err := s.addRoute(ctx, r); err != nil {
		return err
	}
	fmt.Printf("%s is now reached through %s.\n", name, strings.Join(names, ", then "))
	for _, k := range r.Routers() {
		if !was.Through(k) {
			d, _ := s.log.Device(k)
			fmt.Printf("On %s, start knock with: sudo knock up --router\n", d.Name)
		}
	}
	if len(names) > 1 {
		fmt.Println("Each device uses the first of them that it can reach and that forwards, and moves on within seconds when it stops answering.")
	}
	return nil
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
	before := s.viewOf(s.log)
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveRoute(s.key, name) }); err != nil {
		return err
	}
	fmt.Printf("Removed %s. Rules that name it stay in the policy, as comments in 'knock policy show', and would apply again to a new route with this name.\n", name)
	printLosses(before, s.viewOf(s.log))
	return nil
}

// printLosses shows other access that went with something removed.
func printLosses(before, after policy.View) {
	if cs := policy.Diff(before, after); len(cs) > 0 {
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
