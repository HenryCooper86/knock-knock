package node

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"knock-knock/internal/filter"
	"knock-knock/internal/netif"
	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
)

// systemEvery is how often failed changes are retried, and changes made by
// other programs are noticed.
const systemEvery = 30 * time.Second

// System changes the operating system. netif.System is the real one.
type System interface {
	AddRoute(netip.Prefix) error // must not replace an existing route
	RemoveRoute(netip.Prefix) error
	Forward([]netip.Prefix) error // none turns it off
	SetNames([]netif.Name) error  // none removes them all
}

// routing is where addresses lead, for keeping the tunnel out of itself.
type routing struct{ tunnel, local []netip.Prefix }

// tunneled reports whether packets to ip would enter the overlay. As in the
// operating system, the most specific prefix decides.
func (r *routing) tunneled(ip netip.Addr) bool {
	return r != nil && longest(r.tunnel, ip) > longest(r.local, ip)
}

func longest(ps []netip.Prefix, ip netip.Addr) int {
	n := -1
	for _, p := range ps {
		if p.Contains(ip) {
			n = max(n, p.Bits())
		}
	}
	return n
}

// routeAccess is what the log says about routes this device uses or serves.
type routeAccess struct {
	rules []filter.Route
	use   []trust.Route
	serve []trust.Route
	nets  map[trust.Key][]netip.Prefix // by the device that serves them
	peers map[trust.Key]bool           // devices involved in any of these
}

func (a *Agent) routeAccess(self trust.Device, skip map[netip.Addr]bool) routeAccess {
	r := routeAccess{nets: map[trust.Key][]netip.Prefix{}, peers: map[trust.Key]bool{}}
	all, devices, p := a.log.Routes(), a.log.Devices(), a.log.Policy()
	for _, x := range all {
		to := policy.RouteTarget(x, all)
		if x.Via != self.Identity {
			via, ok := a.log.Device(x.Via)
			if may := policy.To(p, self, to); ok && !may.Empty() && !skip[via.IP] {
				r.rules = append(r.rules, filter.Route{Name: x.Name, Prefix: x.Prefix, Peer: via.IP, Allow: may})
				r.use = append(r.use, x)
				r.nets[x.Via] = append(r.nets[x.Via], x.Prefix)
				r.peers[x.Via] = true
			}
			continue
		}
		r.serve = append(r.serve, x)
		if !a.opt.Router {
			continue // an admin cannot turn this device into a router
		}
		for _, d := range devices {
			if d.Identity == self.Identity || skip[d.IP] {
				continue
			}
			may := policy.To(p, d, to)
			// Refusals are listed too, so that they can be reported by name.
			r.rules = append(r.rules, filter.Route{Name: x.Name, Prefix: x.Prefix, Peer: d.IP, Serve: true, Allow: may})
			if !may.Empty() {
				r.peers[d.Identity] = true
			}
		}
	}
	return r
}

// systemLoop keeps the operating system's routes, names and forwarding in line
// with the log. Mistakes here affect reachability only: the filter decides
// access.
func (a *Agent) systemLoop(ctx context.Context) error {
	if a.opt.System == nil {
		return nil
	}
	defer func() {
		// Routes disappear with the interface.
		if err := a.opt.System.Forward(nil); err != nil {
			slog.Warn("turning off forwarding", "err", err)
		}
		if err := a.opt.System.SetNames(nil); err != nil {
			slog.Warn("removing names", "err", err)
		}
	}()
	var s systemState
	for {
		a.updateSystem(ctx, &s)
		select {
		case <-ctx.Done():
			return nil
		case <-a.system:
		case <-time.After(systemEvery):
		}
	}
}

type systemState struct {
	server []netip.Addr      // last known addresses
	said   map[string]string // problems already logged
}

func (s *systemState) report(what string, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != s.said[what] {
		slog.Warn(what, "err", msg)
	}
	if s.said == nil {
		s.said = map[string]string{}
	}
	s.said[what] = msg
}

func (a *Agent) updateSystem(ctx context.Context, s *systemState) {
	a.mu.Lock()
	self, ok := a.log.Device(a.id.ID())
	if !ok {
		a.mu.Unlock()
		return
	}
	r := a.routeAccess(self, nil)
	domain := "." + a.log.Name() + ".internal"
	var names []netif.Name
	for _, p := range a.peers {
		if p.linked {
			names = append(names, netif.Name{IP: p.device.IP, Full: p.device.Name + domain, Short: p.device.Name})
		}
	}
	a.mu.Unlock()
	for _, x := range r.use {
		if x.Prefix.IsSingleIP() {
			names = append(names, netif.Name{IP: x.Prefix.Addr(), Full: x.Name + domain, Short: x.Name})
		}
	}
	slices.SortFunc(names, func(x, y netif.Name) int { return strings.Compare(x.Full, y.Full) })

	if len(r.use) > 0 {
		s.lookUp(ctx, a.id.Server)
	}
	local := slices.DeleteFunc(localPrefixes(), a.log.Prefix().Overlaps)
	states := map[string]string{}
	var want []netip.Prefix
	for _, x := range r.use {
		if why := unusable(x.Prefix, local, s.server); why != "" {
			states[x.Name] = why
		} else if !slices.Contains(want, x.Prefix) {
			want = append(want, x.Prefix)
		}
	}
	tunnel := slices.Clone(a.routing.Load().tunnel)
	failed := map[netip.Prefix]string{}
	for _, p := range slices.Clone(tunnel) {
		if !slices.Contains(want, p) {
			err := a.opt.System.RemoveRoute(p)
			s.report("removing route "+p.String(), err)
			if err == nil {
				tunnel = slices.DeleteFunc(tunnel, func(x netip.Prefix) bool { return x == p })
			}
		}
	}
	// Peers' own addresses inside a new route must be out of use before it
	// exists, or packets for the tunnel would be sent into the tunnel.
	a.setRouting(routing{append(slices.Clone(tunnel), want...), local})
	for _, p := range want {
		if slices.Contains(tunnel, p) {
			continue
		}
		err := a.opt.System.AddRoute(p)
		s.report("adding route "+p.String(), err)
		if err != nil {
			failed[p] = err.Error()
			continue
		}
		tunnel = append(tunnel, p)
	}
	a.setRouting(routing{tunnel, local})
	for _, x := range r.use {
		if why := failed[x.Prefix]; why != "" {
			states[x.Name] = why
		}
	}

	var forward []netip.Prefix
	if a.opt.Router {
		for _, x := range r.serve {
			forward = append(forward, x.Prefix)
		}
	}
	err := a.opt.System.Forward(forward)
	s.report("forwarding", err)
	for _, x := range r.serve {
		if !a.opt.Router {
			states[x.Name] = "not forwarding; start this device with 'sudo knock up --router' to allow it"
		} else if err != nil {
			states[x.Name] = err.Error()
		}
	}
	if !a.opt.Names {
		names = nil
	}
	s.report("setting names", a.opt.System.SetNames(names))
	a.mu.Lock()
	a.routeProblems = states
	a.mu.Unlock()
}

// unusable explains why a route must not be added here, if so.
func unusable(p netip.Prefix, local []netip.Prefix, server []netip.Addr) string {
	for _, l := range local {
		if l.Bits() <= p.Bits() && l.Contains(p.Addr()) {
			return fmt.Sprintf("not needed or not usable: this device's own network is %s", l.Masked())
		}
	}
	for _, ip := range server {
		if (&routing{[]netip.Prefix{p}, local}).tunneled(ip) {
			return fmt.Sprintf("not usable: it contains the control server, %s", ip)
		}
	}
	return ""
}

// lookUp finds the server's addresses, keeping the old ones on failure.
func (s *systemState) lookUp(ctx context.Context, server string) {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return
	}
	s.server = s.server[:0]
	for _, ip := range ips {
		s.server = append(s.server, ip.Unmap())
	}
}

// setRouting records where addresses lead and applies it to peers' paths.
func (a *Agent) setRouting(r routing) {
	old := a.routing.Swap(&r)
	if slices.Equal(old.tunnel, r.tunnel) && slices.Equal(old.local, r.local) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, p := range a.peers {
		if p.linked && p.signed.Payload != nil {
			a.bind.SetCandidates(id, p.announced.ProbeKey, p.announced.Endpoints)
		}
	}
	a.announceSoon()
}
