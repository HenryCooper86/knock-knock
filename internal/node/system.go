package node

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/dns"
	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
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
	// UseExit sends what has no other route into the overlay, or stops that.
	UseExit(bool) error
	// SetDNS makes the system ask the forwarder at an address, or the zones'
	// servers themselves, depending on the system. An invalid address and no
	// zones undo it. It returns the servers the system used before.
	SetDNS(netip.Addr, []netif.Zone) ([]netip.Addr, error)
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
	exit  *trust.Route // the exit this device uses, if it may
	serve []trust.Route
	nets  map[trust.Key][]netip.Prefix // by the device that serves them
	peers map[trust.Key]bool           // devices involved in any of these
	watch map[trust.Key]bool           // devices to ask whether they forward
}

func (a *Agent) routeAccess(self trust.Device, skip map[netip.Addr]bool) routeAccess {
	r := routeAccess{nets: map[trust.Key][]netip.Prefix{}, peers: map[trust.Key]bool{}, watch: map[trust.Key]bool{}}
	if self.Expired(time.Now()) {
		return r
	}
	all, devices, p := a.log.Routes(), a.log.Devices(), a.log.Policy()
	var never []filter.Route
	for _, x := range all {
		to := policy.RouteTarget(x, all)
		if !x.Through(self.Identity) {
			// Which exit this device uses, if any, is for whoever runs it to
			// say. An admin's rule only permits it.
			if x.Exit() && x.Name != a.opt.Exit {
				continue
			}
			may := a.open(p, self, to)
			if may.Empty() {
				continue
			}
			// Every device that leads there is kept connected, so that this
			// one knows which of them can be reached. The addresses go to
			// one of them only.
			usable := a.usable(x)
			if len(x.Also) > 0 {
				for _, k := range usable {
					if d, _ := a.log.Device(k); !skip[d.IP] {
						r.peers[k], r.watch[k] = true, true
					}
				}
			}
			at := x.Via
			if len(x.Also) > 0 {
				at = a.via[x.Name]
			}
			via, ok := a.log.Device(at)
			if ok && slices.Contains(usable, at) && !skip[via.IP] {
				r.rules = append(r.rules, filter.Route{Name: x.Name, Prefix: x.Prefix, Peer: via.IP, Allow: may})
				if x.Exit() {
					r.exit = &x
				} else {
					r.use = append(r.use, x)
				}
				r.nets[at] = append(r.nets[at], x.Prefix)
				r.peers[at] = true
			}
			continue
		}
		r.serve = append(r.serve, x)
		if !a.serves(x) {
			// An admin cannot turn this device into a router. Where others
			// lead to the network as well, it stays connected to those who
			// use it, to tell them that it does not forward.
			for _, d := range devices {
				if len(x.Also) > 0 && d.Identity != self.Identity && !skip[d.IP] && !a.open(p, d, to).Empty() {
					r.peers[d.Identity] = true
				}
			}
			continue
		}
		for _, d := range devices {
			if d.Identity == self.Identity || skip[d.IP] {
				continue
			}
			may := a.open(p, d, to)
			// Refusals are listed too, so that they can be reported by name.
			r.rules = append(r.rules, filter.Route{Name: x.Name, Prefix: x.Prefix, Peer: d.IP, Serve: true, Allow: may})
			if !may.Empty() {
				r.peers[d.Identity] = true
			}
			if x.Exit() {
				for _, n := range a.notInternet() {
					never = append(never, filter.Route{Name: x.Name + " (not the internet)", Prefix: n, Peer: d.IP, Serve: true})
				}
			}
		}
	}
	// Last, so that a real route to the same addresses decides instead.
	r.rules = append(r.rules, never...)
	return r
}

// serves reports whether this device agreed to forward for a route like x.
func (a *Agent) serves(x trust.Route) bool {
	if x.Exit() {
		return a.opt.ExitNode
	}
	return a.opt.Router
}

// notInternet is what a rule for an exit does not open on the device that is
// the exit: private addresses, the overlay, and the device itself.
func (a *Agent) notInternet() []netip.Prefix {
	out := append([]netip.Prefix{a.log.Prefix()}, netif.Private...)
	for _, p := range a.localPrefixes() {
		if p.Addr().Is4() {
			out = append(out, netip.PrefixFrom(p.Addr(), 32))
		}
	}
	return out
}

// exitWhyNot explains why the exit this device asked for is not in use.
func (a *Agent) exitWhyNot(self trust.Device, r routeAccess) string {
	if a.opt.Exit == "" || r.exit != nil {
		return ""
	}
	blocked := "; until then nothing here reaches the internet, or start this device without --use-exit"
	for _, x := range a.log.Routes() {
		if x.Name != a.opt.Exit {
			continue
		}
		via, _ := a.log.Device(x.Via)
		switch {
		case !x.Exit():
			return fmt.Sprintf("%s is a network behind a device, not an exit%s", x.Name, blocked)
		case x.Via == self.Identity:
			return fmt.Sprintf("this device is %s itself%s", x.Name, blocked)
		case via.Expired(time.Now()):
			return fmt.Sprintf("%s, the device behind %s, has expired%s", via.Name, x.Name, blocked)
		case self.Expired(time.Now()):
			return "this device has expired" + blocked
		}
		return fmt.Sprintf("no rule lets this device use %s%s", x.Name, blocked)
	}
	return fmt.Sprintf("there is no exit named %s%s", a.opt.Exit, blocked)
}

// systemLoop keeps the operating system's routes, names and forwarding in line
// with the log. Mistakes here affect reachability only: the filter decides
// access.
func (a *Agent) systemLoop(ctx context.Context) error {
	if a.opt.System == nil {
		return nil
	}
	var s systemState
	defer func() {
		// So that devices move to another at once.
		if a.bind.Leave() {
			a.left.Store(true)
		}
		s.report("leaving the exit", a.opt.System.UseExit(false))
		s.report("restoring DNS servers", s.setDNS(a, netip.Addr{}, nil, nil))
		// Routes disappear with the interface.
		if err := a.opt.System.Forward(nil); err != nil {
			slog.Warn("turning off forwarding", "err", err)
		}
		if err := a.opt.System.SetNames(nil); err != nil {
			slog.Warn("removing names", "err", err)
		}
	}()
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
	fwd    *dns.Forwarder    // answers this device's DNS questions, if any zone is in use
}

// setDNS makes names under each zone's domain go to its servers. Without zones
// it undoes that.
func (s *systemState) setDNS(a *Agent, self netip.Addr, zones []netif.Zone, servers map[string]bool) error {
	if len(zones) == 0 {
		_, err := a.opt.System.SetDNS(netip.Addr{}, nil)
		if s.fwd != nil {
			s.fwd.Close()
			s.fwd = nil
		}
		return err
	}
	var to netip.Addr
	if netif.NeedsForwarder && !a.opt.NoForwarder {
		if s.fwd == nil {
			f, err := dns.Listen(self)
			if err != nil {
				return fmt.Errorf("not applied: cannot answer DNS questions at %s: %w", self, err)
			}
			s.fwd = f
		}
		to = self
	}
	was, err := a.opt.System.SetDNS(to, zones)
	if s.fwd != nil {
		s.fwd.Set(zones, was, servers)
	}
	return err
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
	exitWhy := a.exitWhyNot(self, r)
	var zones []netif.Zone
	everything := false
	for _, d := range a.log.DNS() {
		// The servers for every name are for devices that use an exit. Others
		// keep the ones their own network gave them.
		// A guest could not reach them, and has no business with the names.
		if a.opt.DNS && self.Guest == nil && (d.Domain != trust.AllNames || a.opt.Exit != "") {
			zones = append(zones, netif.Zone{Domain: d.Domain, Servers: d.Servers})
			everything = everything || d.Domain == trust.AllNames
		}
	}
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
		s.lookUp(ctx, *a.servers.Load(), a.opt.Resolvers)
	}
	local := slices.DeleteFunc(a.localPrefixes(), a.log.Prefix().Overlaps)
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
	for _, x := range r.serve {
		if a.serves(x) {
			forward = append(forward, x.Prefix)
		}
	}
	err := a.opt.System.Forward(forward)
	s.report("forwarding", err)
	// What this device answers one that asks whether it leads to networks.
	a.bind.Forwarding(err == nil && a.opt.Router && slices.ContainsFunc(r.serve, func(x trust.Route) bool { return !x.Exit() }))
	for _, x := range r.serve {
		if x.Exit() && !a.opt.ExitNode {
			states[x.Name] = "not forwarding; start this device with 'sudo knk up --exit-node' to let others reach the internet through it"
		} else if !a.serves(x) {
			states[x.Name] = "not forwarding; start this device with 'sudo knk up --router' to allow it"
		} else if err != nil {
			states[x.Name] = err.Error()
		}
	}
	if !a.opt.Names {
		names = nil
	}
	s.report("setting names", a.opt.System.SetNames(names))
	err = a.opt.System.UseExit(a.opt.Exit != "")
	s.report("using the exit", err)
	if err != nil && a.opt.Exit != "" {
		exitWhy = err.Error()
	}
	dnsErr := s.setDNS(a, self.IP, zones, servers)
	s.report("setting DNS servers", dnsErr)
	dnsWhy := ""
	if dnsErr != nil {
		dnsWhy, zones = dnsErr.Error(), nil
	} else if a.opt.Exit != "" && !everything {
		dnsWhy = "DNS questions still go to this device's usual DNS server, which sees them if it is on the local network. An admin can name servers for devices that use an exit with 'knk dns set . <address>'"
		if !a.opt.DNS {
			dnsWhy = "DNS questions still go to this device's usual DNS server, which sees them if it is on the local network, because it was started with --no-dns"
		}
	}
	a.mu.Lock()
	a.routeProblems, a.exitProblem, a.dnsProblem, a.dnsZones = states, exitWhy, dnsWhy, zones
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
func (s *systemState) lookUp(ctx context.Context, servers []trust.Server, ask func() []netip.Addr) {
	if ask == nil {
		ask = resolvers
	}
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
			s.dns = ask()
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
		if (p.linked || p.hop) && p.signed.Payload != nil {
			a.bind.SetCandidates(id, p.announced.ProbeKey, p.announced.Endpoints)
		}
	}
	a.announceSoon()
}
