package node

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"knock-knock/internal/netif"
	"knock-knock/internal/trust"
)

// fakeSystem records what an agent asks of the operating system.
type fakeSystem struct {
	mu      sync.Mutex
	routes  map[netip.Prefix]bool
	forward []netip.Prefix
	names   map[string]string
	refuse  bool
	onAdd   func(netip.Prefix)
}

func (f *fakeSystem) AddRoute(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onAdd != nil {
		f.onAdd(p)
	}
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
	f.names = map[string]string{}
	for _, n := range ns {
		f.names[n.Full] = n.IP.String()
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
		{"192.168.0.0/16", "", ""}, {"192.168.2.0/24", "", ""}, {"10.0.0.0/8", "10.5.0.1", ""},
		{"10.0.0.0/8", "10.6.0.1", "control server"}, {"198.51.100.0/24", "198.51.100.1", "control server"},
	} {
		var server []netip.Addr
		if c.server != "" {
			server = append(server, ip(c.server))
		}
		if got := unusable(p(c.route), local, server); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s with server %q: %q", c.route, c.server, got)
		}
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
