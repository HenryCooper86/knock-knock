package trust

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Route makes a network or host behind a device reachable. It is used in
// policies by name.
type Route struct {
	Name   string       `json:"name"`
	Prefix netip.Prefix `json:"prefix"`
	Via    Key          `json:"via"`
}

// Internet is the prefix of an exit: a route for everything that no other
// route and no device covers.
var Internet = netip.MustParsePrefix("0.0.0.0/0")

// Exit reports whether r sends internet traffic through its device.
func (r Route) Exit() bool { return r.Prefix == Internet }

const maxRoutes = 200

func (l *Log) checkRoute(r Route) error {
	p, a := r.Prefix, r.Prefix.Addr()
	switch {
	case !ValidName(r.Name):
		return errors.New("invalid route name")
	case r.Exit():
		// Checked below like any other route, except for its range.
	case !p.IsValid() || !a.Is4() || p != p.Masked() || p.Bits() < 8:
		return errors.New("a route must be an IPv4 address or network of /8 or smaller, or 0.0.0.0/0 for an exit")
	case a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.As4()[0] == 0 || a.As4()[0] >= 240:
		return errors.New("that address range cannot be routed")
	case p.Overlaps(l.genesis.Prefix):
		return errors.New("a route cannot overlap the network's own addresses")
	}
	if d, ok := l.devices[r.Via]; !ok {
		return errors.New("the route's device does not exist")
	} else if d.Guest != nil {
		return errors.New("a guest cannot lead to a network")
	}
	for _, d := range l.devices {
		if d.Name == r.Name {
			return fmt.Errorf("name %q is taken by a device", r.Name)
		}
	}
	if _, exists := l.routes[r.Name]; exists {
		return fmt.Errorf("there is already a route named %q; remove it first", r.Name)
	}
	if len(l.routes) >= maxRoutes {
		return errors.New("too many routes")
	}
	for _, o := range l.routes {
		// WireGuard sends each address to exactly one peer. An exit takes only
		// what is left over, and a device uses at most one.
		if o.Via != r.Via && o.Prefix.Overlaps(p) && !o.Exit() && !r.Exit() {
			return fmt.Errorf("overlaps route %q, which uses another device", o.Name)
		}
	}
	return nil
}

// Routes lists routes by name.
func (l *Log) Routes() []Route {
	out := make([]Route, 0, len(l.routes))
	for _, r := range l.routes {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Route) int { return strings.Compare(a.Name, b.Name) })
	return out
}
