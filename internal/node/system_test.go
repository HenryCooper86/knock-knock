package node

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// fakeSystem records what an agent asks of the operating system.
type fakeSystem struct {
	mu      sync.Mutex
	routes  map[netip.Prefix]bool
	forward []netip.Prefix
	names   map[string]string
	shorts  map[string]string
	refuse  bool
	foreign map[netip.Prefix]bool // routes that belong to something else
	adds    int
	blind   bool // looking up routes fails
	exit    bool
	dns     []netif.Zone
}

func (f *fakeSystem) UseExit(on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exit = on
	return nil
}

func (f *fakeSystem) SetDNS(_ netip.Addr, zones []netif.Zone) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dns = zones
	return nil, nil
}

func (f *fakeSystem) RouteOwner(p netip.Prefix) (netif.Owner, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.blind:
		return netif.Nobody, errors.New("interrupted")
	case f.foreign[p]:
		return netif.Other, nil
	case f.routes[p]:
		return netif.Ours, nil
	}
	return netif.Nobody, nil
}

func (f *fakeSystem) AddRoute(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adds++
	if f.refuse {
		return errors.New("refused")
	}
	if f.routes == nil {
		f.routes = map[netip.Prefix]bool{}
	}
	f.routes[p] = true
	return nil
}

func (f *fakeSystem) RemoveRoute(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes, p)
	return nil
}

func (f *fakeSystem) Forward(to []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forward = to
	return nil
}

func (f *fakeSystem) SetNames(ns []netif.Name) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names, f.shorts = map[string]string{}, map[string]string{}
	for _, n := range ns {
		f.names[n.Full], f.shorts[n.Full] = n.IP.String(), n.Short
	}
	return nil
}

func (f *fakeSystem) state() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.routes {
		out = append(out, "route "+p.String())
	}
	for _, p := range f.forward {
		out = append(out, "forward "+p.String())
	}
	if f.exit {
		out = append(out, "exit")
	}
	for _, z := range f.dns {
		out = append(out, fmt.Sprintf("dns %s=%v", z.Domain, z.Servers))
	}
	for _, n := range slices.Sorted(maps.Keys(f.names)) {
		out = append(out, n+"="+f.names[n])
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (n *network) route(name, prefix string, via *running) {
	n.Helper()
	n.refresh()
	n.submit(func(l *trust.Log) (trust.Signed, error) {
		return l.SignSetRoute(n.admin, trust.Route{Name: name, Prefix: netip.MustParsePrefix(prefix), Via: via.self.Identity})
	})
}

// carry reports whether a packet from src to dst entering at a leaves at b.
func carry(a, b *running, src, dst string) bool {
	return deliver(a, b, tuntest.Ping(netip.MustParseAddr(dst), netip.MustParseAddr(src)), 2e9)
}

func TestRoutes(t *testing.T) {
	n := newNetwork(t)
	sysA, sysB := &fakeSystem{}, &fakeSystem{}
	a := n.with(n.join("laptop"), func(o *Options) { o.System, o.Names = sysA, true })
	b := n.with(n.join("nas"), func(o *Options) { o.System, o.Router = sysB, true })
	n.route("printer", "203.0.113.5/32", b)
	n.route("office", "203.0.113.0/24", b)
	eventually(t, "names", func() bool { return sysA.state() == "nas.home.internal=100.80.0.2" })
	// The default test policy allows everything between devices, which must not
	// include networks behind them.
	if s, _ := a.Status(); len(s.Routes) != 0 {
		t.Fatalf("* includes routes: %+v", s.Routes)
	}

	n.policy("allow laptop -> printer: icmp")
	eventually(t, "the route", func() bool {
		return sysA.state() == "nas.home.internal=100.80.0.2, printer.home.internal=203.0.113.5, route 203.0.113.5/32"
	})
	eventually(t, "forwarding", func() bool { return sysB.state() == "forward 203.0.113.0/24, forward 203.0.113.5/32" })
	// The router must decide by itself: this laptop's own filter allows all.
	a.filter.Set(filter.Rules{Peers: map[netip.Addr]filter.Peer{b.self.IP: {ID: b.self.Identity, In: allow(t), Out: allow(t)}},
		Routes: []filter.Route{{Name: "x", Prefix: netip.MustParsePrefix("203.0.113.0/24"), Peer: b.self.IP, Allow: allow(t)}}})
	a.mu.Lock()
	n.ok(a.engine.add(b.self.WireGuard, b.self.IP, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, a.bind.AddPeer(b.self.Identity, b.self.IP)))
	a.mu.Unlock()
	eventually(t, "a ping through the route", func() bool { return carry(a, b, "100.80.0.1", "203.0.113.5") })
	if carry(a, b, "100.80.0.1", "203.0.113.6") {
		t.Error("reached an address without a rule")
	}
	if carry(b, a, "203.0.113.5", "100.80.0.1") {
		t.Error("the printer can reach the laptop")
	}
	if ping(a, b, 1e9) || ping(b, a, 1e9) {
		t.Error("a route opens the device itself")
	}
	if s, _ := b.Status(); len(s.Routes) != 2 || !s.Routes[1].Serve || s.Routes[1].Problem != "" {
		t.Errorf("router status: %+v", s.Routes)
	}

	n.policy("allow laptop -> nas: icmp")
	eventually(t, "the route to go", func() bool { return sysA.state() == "nas.home.internal=100.80.0.2" })
	eventually(t, "a ping to the device", func() bool { return ping(a, b, 1e9) })
	if carry(a, b, "100.80.0.1", "203.0.113.5") {
		t.Error("withdrawn route still works")
	}
	a.stop()
	b.stop()
	if s := sysA.state() + sysB.state(); s != "" {
		t.Errorf("left behind: %s", s)
	}
}

func TestRouterNeedsLocalConsent(t *testing.T) {
	n := newNetwork(t)
	sys := &fakeSystem{}
	a := n.up(n.join("laptop"))
	b := n.with(n.join("nas"), func(o *Options) { o.System = sys })
	n.route("office", "203.0.113.0/24", b)
	n.policy("allow laptop -> office: any\nallow laptop -> nas: icmp")
	eventually(t, "a ping", func() bool { return ping(a, b, 1e9) })
	eventually(t, "the hint", func() bool {
		s, _ := b.Status()
		return len(s.Routes) == 1 && strings.Contains(s.Routes[0].Problem, "--router")
	})
	if carry(a, b, "100.80.0.1", "203.0.113.5") || sys.state() != "" {
		t.Error("forwards without --router")
	}
}

func TestRoutesNeverCarryTheTunnel(t *testing.T) {
	p, ip := netip.MustParsePrefix, netip.MustParseAddr
	local := []netip.Prefix{p("192.168.1.7/24"), p("10.5.0.3/16")}
	for _, c := range []struct{ route, server, want string }{
		{"192.168.1.0/24", "", "own network"}, {"192.168.1.9/32", "", "own network"}, {"10.5.3.0/24", "", "own network"},
		{"192.168.0.0/16", "1.1.1.1", ""}, {"192.168.2.0/24", "1.1.1.1", ""}, {"192.168.2.0/24", "", "waiting to find"}, {"10.0.0.0/8", "10.5.0.1", ""},
		{"10.0.0.0/8", "10.6.0.1", "control server"}, {"198.51.100.0/24", "198.51.100.1", "control server"},
	} {
		server := map[string][]netip.Addr{}
		if c.server != "" {
			server["x"] = []netip.Addr{ip(c.server)}
		}
		if got := (&systemState{server: server}).unusable(p(c.route), local); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s with server %q: %q", c.route, c.server, got)
		}
	}
	s := &systemState{server: map[string][]netip.Addr{"x": {ip("1.1.1.1")}}, dns: nameservers("# x\nsearch lan\nnameserver 10.6.0.53\nnameserver fe80::1%en0\n")}
	if got := s.unusable(p("10.6.0.0/16"), local); !strings.Contains(got, "DNS server, 10.6.0.53") {
		t.Errorf("a route over the DNS server: %q", got)
	}
	r := &routing{[]netip.Prefix{p("192.168.0.0/16"), p("192.168.1.9/32")}, local}
	for a, want := range map[string]bool{"192.168.2.1": true, "192.168.1.1": false, "192.168.1.9": true, "10.5.0.1": false, "8.8.8.8": false} {
		if r.tunneled(ip(a)) != want {
			t.Errorf("tunneled(%s) = %v", a, !want)
		}
	}
}

// A device's own address may be inside a network it routes.
func TestRouteOverPathInUse(t *testing.T) {
	n := newNetwork(t)
	sys := &fakeSystem{}
	a := n.with(n.join("laptop"), func(o *Options) { o.System = sys })
	b := n.with(n.join("nas"), func(o *Options) { o.Router = true })
	eventually(t, "a direct path", func() bool { return ping(a, b, 1e9) && a.pathTo("nas") == "direct" })
	// Loopback stands in for the device's real address; admins cannot sign it.
	a.setRouting(routing{tunnel: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if a.pathTo("nas") != "relay" {
		t.Fatal("still sends the tunnel into itself")
	}
	if !ping(a, b, 5e9) {
		t.Fatal("lost the connection")
	}
	a.setRouting(routing{})
	eventually(t, "direct again", func() bool { return ping(a, b, 1e9) && a.pathTo("nas") == "direct" })
}

func TestFailedRouteIsReported(t *testing.T) {
	n := newNetwork(t)
	sys := &fakeSystem{refuse: true}
	a := n.with(n.join("laptop"), func(o *Options) { o.System = sys })
	b := n.up(n.join("nas"))
	n.route("office", "203.0.113.0/24", b)
	n.policy("allow laptop -> office: any")
	problem := func() string {
		if s, _ := a.Status(); len(s.Routes) == 1 {
			return s.Routes[0].Problem
		}
		return "none"
	}
	eventually(t, "the problem", func() bool { return problem() == "refused" })
	sys.mu.Lock()
	sys.refuse = false
	sys.mu.Unlock()
	signal(a.system)
	eventually(t, "recovery", func() bool { return problem() == "" && sys.state() == "route 203.0.113.0/24" })
}

func TestRouteUpkeep(t *testing.T) {
	n := newNetwork(t)
	office, lab := netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24")
	sys := &fakeSystem{foreign: map[netip.Prefix]bool{lab: true}}
	a := n.with(n.join("laptop"), func(o *Options) { o.System = sys })
	b := n.up(n.join("nas"))
	n.route("office", office.String(), b)
	n.route("lab", lab.String(), b)
	n.policy("allow laptop -> office, lab: any")
	eventually(t, "the route", func() bool { return sys.state() == "route "+office.String() })
	s, _ := a.Status()
	if len(s.Routes) != 2 || !strings.Contains(s.Routes[0].Problem, "another route") || s.Routes[1].Problem != "" {
		t.Errorf("took over or misreported another program's route: %+v", s.Routes)
	}
	// A pass that changes nothing must not disturb anything.
	time.Sleep(300 * time.Millisecond)
	adds, routing := sys.count(), a.routing.Load()
	for len(a.announce) > 0 {
		<-a.announce
	}
	var st systemState
	a.updateSystem(t.Context(), &st)
	if sys.count() != adds || len(a.announce) != 0 || !slices.Equal(a.routing.Load().tunnel, routing.tunnel) {
		t.Error("an idle pass changed something")
	}
	// Failing to look is no reason to remove a working route.
	sys.mu.Lock()
	sys.blind = true
	sys.mu.Unlock()
	a.updateSystem(t.Context(), &st)
	if sys.state() != "route "+office.String() || len(a.routing.Load().tunnel) != 1 {
		t.Error("a failed lookup removed the route")
	}
	sys.mu.Lock()
	sys.blind = false
	sys.mu.Unlock()
	// Something else removes our route: it comes back.
	sys.RemoveRoute(office)
	signal(a.system)
	eventually(t, "the route to return", func() bool { return sys.state() == "route "+office.String() })
	// Something else claims it: ours goes.
	sys.mu.Lock()
	sys.foreign[office] = true
	sys.mu.Unlock()
	signal(a.system)
	eventually(t, "the route to yield", func() bool { return sys.state() == "" })
}

func (f *fakeSystem) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.adds
}

// A device's name must not lead others away from the control server.
func TestNameOfTheServer(t *testing.T) {
	n := newNetwork(t)
	sys := &fakeSystem{}
	a := n.with(n.join("laptop"), func(o *Options) { o.System, o.Names = sys, true })
	n.up(n.join("vault"))
	eventually(t, "the name", func() bool { return sys.short("vault.home.internal") == "vault" })
	for server, want := range map[string]string{"Vault:8443": "", "vault.:8443": "", "vault.home.internal:8443": "absent", "vault.example.com:8443": "vault"} {
		a.stop()
		a.servers.Store(&[]trust.Server{{Addr: "other.example.com:8443"}, {Addr: server}})
		a.updateSystem(t.Context(), &systemState{})
		if got := sys.short("vault.home.internal"); got != want {
			t.Errorf("server %s: short name %q, want %q", server, got, want)
		}
	}
}

func (f *fakeSystem) short(full string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.shorts[full]; ok {
		return s
	}
	return "absent"
}

// An exit needs three to agree: a rule, the device that forwards, and the
// device whose traffic it is.
func TestExitNeedsEveryonesConsent(t *testing.T) {
	n := newNetwork(t)
	sysA, sysB, sysC := &fakeSystem{}, &fakeSystem{}, &fakeSystem{}
	a := n.with(n.join("laptop"), func(o *Options) { o.System, o.Exit = sysA, "internet" })
	b := n.with(n.join("gw"), func(o *Options) { o.System, o.ExitNode = sysB, true })
	c := n.with(n.join("phone"), func(o *Options) { o.System = sysC })
	// Asked for, but not there yet: the device is cut off, and says why.
	eventually(t, "the explanation", func() bool {
		s, _ := a.Status()
		return sysA.state() == "exit" && s.Exit != nil && strings.Contains(s.Exit.Problem, "no exit named internet")
	})
	n.route("internet", "0.0.0.0/0", b)
	n.route("office", "10.9.0.0/24", b)
	n.policy("allow laptop -> gw: icmp")
	eventually(t, "the explanation", func() bool {
		s, _ := a.Status()
		return s.Exit != nil && strings.Contains(s.Exit.Problem, "no rule lets this device use internet")
	})
	if carry(a, b, "100.80.0.1", "203.0.113.5") {
		t.Fatal("used an exit without a rule")
	}

	n.policy("allow laptop, phone -> internet: icmp")
	eventually(t, "the exit", func() bool {
		s, _ := a.Status()
		return s.Exit != nil && s.Exit.Problem == "" && s.Exit.Via == "gw" && s.Exit.Allow == "icmp"
	})
	eventually(t, "forwarding", func() bool { return sysB.state() == "forward 0.0.0.0/0" })
	eventually(t, "a ping through the exit", func() bool { return carry(a, b, "100.80.0.1", "203.0.113.5") })
	// The exit is the internet only: not private addresses, not the network
	// behind the same device, not the overlay, not the exit itself.
	for _, to := range []string{"10.9.0.7", "192.168.1.1", "10.0.0.1", "100.80.0.3", "100.80.0.200", "169.254.169.254"} {
		if carry(a, b, "100.80.0.1", to) {
			t.Errorf("the rule for the exit reached %s", to)
		}
	}
	if ping(a, b, 1e9) {
		t.Error("the rule for the exit opens the device that is the exit")
	}
	// The phone may use it but did not ask to, so nothing of it goes there:
	// an admin cannot redirect a device's traffic.
	if s, _ := c.Status(); s.Exit != nil || len(s.Routes) != 0 || strings.Contains(sysC.state(), "exit") {
		t.Errorf("the phone was given an exit: %+v, %s", s, sysC.state())
	}
	c.mu.Lock()
	linked := c.peers[b.self.Identity] != nil && c.peers[b.self.Identity].linked
	c.mu.Unlock()
	if linked {
		t.Error("the phone is connected to an exit it does not use")
	}
	// A rule for the office does not come with the exit either.
	n.policy("allow laptop -> internet: icmp\nallow laptop -> office: icmp")
	b.stop()
	b2 := n.with(b.opt.Dir, func(o *Options) { o.System, o.ExitNode, o.Router = sysB, true, true })
	eventually(t, "the office", func() bool { return carry(a, b2, "100.80.0.1", "10.9.0.7") })
	if carry(a, b2, "100.80.0.1", "10.9.1.7") {
		t.Error("reached a private address next to the office")
	}
}

func TestExitNodeNeedsLocalConsent(t *testing.T) {
	n := newNetwork(t)
	sys := &fakeSystem{}
	a := n.with(n.join("laptop"), func(o *Options) { o.System, o.Exit = &fakeSystem{}, "internet" })
	// A router for local networks has not agreed to carry internet traffic.
	b := n.with(n.join("gw"), func(o *Options) { o.System, o.Router = sys, true })
	n.route("internet", "0.0.0.0/0", b)
	n.policy("allow laptop -> internet: any\nallow laptop -> gw: icmp")
	eventually(t, "the hint", func() bool {
		s, _ := b.Status()
		return len(s.Routes) == 1 && strings.Contains(s.Routes[0].Problem, "--exit-node")
	})
	eventually(t, "a ping", func() bool { return ping(a, b, 1e9) })
	if carry(a, b, "100.80.0.1", "203.0.113.5") || sys.state() != "" {
		t.Errorf("forwards to the internet without --exit-node: %s", sys.state())
	}
}

func TestSignedDNS(t *testing.T) {
	n := newNetwork(t)
	sysA, sysB, sysC := &fakeSystem{}, &fakeSystem{}, &fakeSystem{}
	a := n.with(n.join("laptop"), func(o *Options) { o.System, o.DNS, o.NoForwarder = sysA, true, true })
	n.with(n.join("gw"), func(o *Options) { o.System, o.DNS, o.Exit, o.NoForwarder = sysB, true, "internet", true })
	n.with(n.join("kiosk"), func(o *Options) { o.System, o.NoForwarder = sysC, true }) // started with --no-dns
	set := func(domain, server string) {
		n.submit(func(l *trust.Log) (trust.Signed, error) {
			return l.SignSetDNS(n.admin, trust.DNS{Domain: domain, Servers: []netip.Addr{netip.MustParseAddr(server)}})
		})
	}
	set("corp.example", "10.0.0.53")
	set(".", "9.9.9.9")
	eventually(t, "the domain", func() bool { return sysA.state() == "dns corp.example=[10.0.0.53]" })
	// Only a device that uses an exit takes the servers for every other name.
	eventually(t, "both", func() bool { return sysB.state() == "dns .=[9.9.9.9], dns corp.example=[10.0.0.53], exit" })
	if s, _ := a.Status(); len(s.DNS) != 1 || s.DNS[0].Domain != "corp.example" || s.DNSProblem != "" {
		t.Errorf("%+v %q", s.DNS, s.DNSProblem)
	}
	if sysC.state() != "" {
		t.Errorf("--no-dns was ignored: %s", sysC.state())
	}
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveDNS(n.admin, "corp.example") })
	eventually(t, "the domain to go", func() bool { return sysA.state() == "" })
	a.stop()
}
