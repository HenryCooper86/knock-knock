package node

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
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
	RouteOwner(netip.Prefix) (netif.Owner, error)
	AddRoute(netip.Prefix) error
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
			clear(s.failed) // something changed, so try again now
		case <-time.After(systemEvery):
		}
	}
}

type systemState struct {
	server map[string][]netip.Addr // last known addresses of each server
	dns    []netip.Addr            // needed to find one that has a name
	failed map[netip.Prefix]failure
	said   map[string]string // problems already logged
}

// failure is a route the system refused. Each attempt interrupts direct paths
// to addresses inside it, so attempts get rarer.
type failure struct {
	why  string
	wait time.Duration
	next time.Time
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
	servers := map[string]bool{}
	for _, x := range *a.servers.Load() {
		host, _, _ := net.SplitHostPort(x.Addr)
		servers[strings.TrimSuffix(strings.ToLower(host), ".")] = true
	}
	add := func(ip netip.Addr, name string) {
		n := netif.Name{IP: ip, Full: name + domain, Short: name}
		// People choose their devices' names. One must not lead this device
		// away from a control server.
		if servers[n.Full] {
			return
		}
		if servers[n.Short] {
			n.Short = ""
		}
		names = append(names, n)
	}
	for _, p := range a.peers {
		if p.linked {
			add(p.device.IP, p.device.Name)
		}
	}
	a.mu.Unlock()
	for _, x := range r.use {
		if x.Prefix.IsSingleIP() {
			add(x.Prefix.Addr(), x.Name)
		}
	}
	slices.SortFunc(names, func(x, y netif.Name) int { return strings.Compare(x.Full, y.Full) })

	if len(r.use) > 0 {
		s.lookUp(ctx, *a.servers.Load())
	}
	local := slices.DeleteFunc(localPrefixes(), a.log.Prefix().Overlaps)
	states := map[string]string{}
	tunnel := slices.Clone(a.routing.Load().tunnel)
	var missing []netip.Prefix
	want := map[netip.Prefix]string{} // and why it cannot be used, if so
	for _, x := range r.use {
		if _, done := want[x.Prefix]; !done {
			why := s.unusable(x.Prefix, local)
			installed := slices.Contains(tunnel, x.Prefix)
			var owner netif.Owner
			if why == "" {
				var err error
				owner, err = a.opt.System.RouteOwner(x.Prefix)
				s.report("checking route "+x.Prefix.String(), err)
				if err != nil && installed {
					owner = netif.Ours // not knowing is no reason to remove it
				} else if err != nil {
					why = err.Error()
				} else if owner == netif.Other {
					why = "not used: this device already has another route to it"
				}
			}
			if why == "" && (!installed || owner != netif.Ours) {
				if f, ok := s.failed[x.Prefix]; ok && time.Now().Before(f.next) {
					why = f.why
				} else {
					missing = append(missing, x.Prefix)
				}
			}
			want[x.Prefix] = why
		}
	}
	for _, p := range slices.Clone(tunnel) {
		if why, ok := want[p]; !ok || why != "" {
			err := a.opt.System.RemoveRoute(p)
			s.report("removing route "+p.String(), err)
			if err == nil {
				tunnel = slices.DeleteFunc(tunnel, func(x netip.Prefix) bool { return x == p })
			}
		}
	}
	// Peers' own addresses inside a new route must be out of use before it
	// exists, or packets for the tunnel would be sent into the tunnel.
	before := slices.Clone(tunnel)
	for _, p := range missing {
		if !slices.Contains(before, p) {
			before = append(before, p)
		}
	}
	a.setRouting(routing{before, local})
	for _, p := range missing {
		err := a.opt.System.AddRoute(p)
		s.report("adding route "+p.String(), err)
		if err != nil {
			want[p] = err.Error()
			if s.failed == nil {
				s.failed = map[netip.Prefix]failure{}
			}
			wait := min(max(2*s.failed[p].wait, 2*systemEvery), 20*systemEvery)
			s.failed[p] = failure{err.Error(), wait, time.Now().Add(wait)}
			tunnel = slices.DeleteFunc(tunnel, func(x netip.Prefix) bool { return x == p })
			continue
		}
		delete(s.failed, p)
		if !slices.Contains(tunnel, p) {
			tunnel = append(tunnel, p)
		}
	}
	a.setRouting(routing{tunnel, local})
	for _, x := range r.use {
		if why := want[x.Prefix]; why != "" {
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
func (s *systemState) unusable(p netip.Prefix, local []netip.Prefix) string {
	for _, l := range local {
		if l.Bits() <= p.Bits() && l.Contains(p.Addr()) {
			return fmt.Sprintf("not needed or not usable: this device's own network is %s", l.Masked())
		}
	}
	r := &routing{[]netip.Prefix{p}, local}
	known := false
	for _, ips := range s.server {
		for _, ip := range ips {
			known = true
			if r.tunneled(ip) {
				return fmt.Sprintf("not usable: it contains the control server, %s", ip)
			}
		}
	}
	if !known {
		return "waiting to find the control server's address, which must not be inside it"
	}
	for _, ip := range s.dns {
		if r.tunneled(ip) {
			return fmt.Sprintf("not usable: it contains this device's DNS server, %s, which is needed to find the control server", ip)
		}
	}
	return ""
}

// lookUp finds the servers' addresses, keeping old ones on failure.
func (s *systemState) lookUp(ctx context.Context, servers []trust.Server) {
	found := map[string][]netip.Addr{}
	s.dns = nil
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, x := range servers {
		host, _, err := net.SplitHostPort(x.Addr)
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			mu.Lock()
			found[host] = []netip.Addr{ip.Unmap()}
			mu.Unlock()
			continue
		}
		if s.dns == nil {
			b, _ := os.ReadFile("/etc/resolv.conf")
			s.dns = nameservers(string(b))
		}
		old := s.server[host]
		wg.Go(func() {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				ips = old
			}
			mu.Lock()
			defer mu.Unlock()
			for _, ip := range ips {
				found[host] = append(found[host], ip.Unmap())
			}
		})
	}
	wg.Wait()
	s.server = found
}

func nameservers(conf string) (out []netip.Addr) {
	for line := range strings.Lines(conf) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, ip.Unmap())
			}
		}
	}
	return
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
