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
	// Also are more devices that lead to the same network. They take over,
	// in this order, while those before them cannot be reached. A route
	// with none is written as it always was, so that a knock from before
	// there were any reads it.
	Also []Key `json:"also,omitempty"`
}

// SeveralRoutersSince is the first knock that reads a route with more than
// one device, and that answers when asked whether it forwards.
const SeveralRoutersSince = "0.3.0"

// MaxRouters is how many devices may lead to one network.
const MaxRouters = 4

// Routers are the devices that lead to r, first the one to use while it can
// be reached.
func (r Route) Routers() []Key { return append([]Key{r.Via}, r.Also...) }

// Equal reports whether r and o are the same route in every respect.
func (r Route) Equal(o Route) bool {
	return r.Name == o.Name && r.Prefix == o.Prefix && slices.Equal(r.Routers(), o.Routers())
}

// Through reports whether k is one of the devices that lead to r.
func (r Route) Through(k Key) bool { return r.Via == k || slices.Contains(r.Also, k) }

// without returns r with k no longer leading to it, and false if no device
// is left that does.
func (r Route) without(k Key) (Route, bool) {
	left := slices.DeleteFunc(r.Routers(), func(x Key) bool { return x == k })
	if len(left) == 0 {
		return r, false
	}
	r.Via, r.Also = left[0], left[1:]
	if len(r.Also) == 0 {
		r.Also = nil
	}
	return r, true
}

// Internet is the prefix of an exit: a route for everything that no other
// route and no device covers.
var Internet = netip.MustParsePrefix("0.0.0.0/0")

// Exit reports whether r sends internet traffic through its device.
func (r Route) Exit() bool { return r.Prefix == Internet }

const maxRoutes = 200

// CheckRoute reports why r could not be set now, if so: as a new route, or as
// other devices leading to one that exists.
func (l *Log) CheckRoute(r Route) error { return l.checkRoute(r) }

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
	routers := r.Routers()
	switch {
	case len(routers) > MaxRouters:
		return fmt.Errorf("at most %d devices can lead to one network", MaxRouters)
	case r.Exit() && len(routers) > 1:
		// Which exit a device uses is for whoever runs it to say.
		return errors.New("an exit has one device; add a second exit for another")
	}
	for i, k := range routers {
		if d, ok := l.devices[k]; !ok {
			return errors.New("the route's device does not exist")
		} else if d.Guest != nil {
			return errors.New("a guest cannot lead to a network")
		}
		if slices.Contains(routers[:i], k) {
			return errors.New("a device leads to a network once")
		}
	}
	for _, d := range l.devices {
		if d.Name == r.Name {
			return fmt.Errorf("name %q is taken by a device", r.Name)
		}
	}
	// A route that exists can be set again to change which devices lead to
	// it, and in which order. Its name and its network stay. Routes that
	// overlap it change with it, so nothing is left to compare.
	if old, exists := l.routes[r.Name]; exists {
		if old.Prefix != r.Prefix {
			return fmt.Errorf("there is already a route named %q; remove it first", r.Name)
		}
		if slices.Equal(old.Routers(), routers) {
			return fmt.Errorf("route %q is led to by these devices already", r.Name)
		}
		return nil
	}
	if len(l.routes) >= maxRoutes {
		return errors.New("too many routes")
	}
	for _, o := range l.routes {
		// WireGuard sends each address to exactly one peer, and a device
		// chooses the peer by the routers in their order. So networks that
		// overlap are led to by the same devices in the same order. An exit
		// takes only what is left over, and a device uses at most one.
		if o.Prefix.Overlaps(p) && !o.Exit() && !r.Exit() && !slices.Equal(o.Routers(), routers) {
			return fmt.Errorf("overlaps route %q, which is led to by other devices or in another order", o.Name)
		}
	}
	return nil
}

// MovesWith names the other routes that are led to by the same devices as
// the route named, because they overlap it or one another: an office and a
// printer inside it. Changing the devices of one changes them all.
func (l *Log) MovesWith(name string) (out []string) {
	r, ok := l.routes[name]
	if !ok || r.Exit() {
		return nil
	}
	in := map[string]bool{name: true}
	for grew := true; grew; {
		grew = false
		for _, o := range l.routes {
			if in[o.Name] || o.Exit() {
				continue
			}
			for m := range in {
				if l.routes[m].Prefix.Overlaps(o.Prefix) {
					in[o.Name], grew = true, true
					out = append(out, o.Name)
					break
				}
			}
		}
	}
	slices.Sort(out)
	return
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
