package phone

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/dns"
	"github.com/HenryCooper86/knock-knock/internal/netif"
)

// Config is everything the app needs to build the tunnel.
type Config struct {
	Address netip.Addr     `json:"address"` // this device's own
	Routes  []netip.Prefix `json:"routes"`  // what leads into the tunnel
	DNS     netip.Addr     `json:"dns"`     // where the system sends its questions; inside Routes
	Search  string         `json:"search"`  // the domain to try short names in
	MTU     int            `json:"mtu"`
	// Domains are the names whose questions belong here, on a system that
	// can send only those to DNS: the network's own, and the domains with
	// signed servers. "." is every name. Empty on a system that sends all.
	Domains []string `json:"domains,omitempty"`
}

// Host is the app. Establish builds the tunnel, replacing the one before.
type Host interface {
	Establish(Config) (tun.Device, error)
}

// dnsAddrs are addresses no network uses for a machine: they are set apart
// for measurements and for examples. The first one outside the network's own
// range is where the system sends its DNS questions.
var dnsAddrs = []netip.Addr{netip.MustParseAddr("198.18.53.53"), netip.MustParseAddr("192.0.2.53")}

// System does what a phone lets an app do in place of changing the system.
// It is a node.System.
type System struct {
	host    Host
	tun     *Tun
	res     *dns.Resolver
	overlay netip.Prefix
	search  string
	// PerDomain says that the system sends DNS only the questions for
	// domains it was told, as an iPhone does. The tunnel is then built again
	// when the signed domains change. Set it before Start.
	PerDomain bool
	// Bind, if set, ties a socket to the tunnel. An iPhone keeps the
	// sockets of the program that runs a tunnel out of that tunnel, so a
	// question for a DNS server that is a device of the network, or behind
	// one, would leave by Wi-Fi and find nobody. Set it before Start.
	Bind func(syscall.RawConn) error

	mu       sync.Mutex
	routes   []netip.Prefix // networks behind devices
	zones    []string       // the domains with signed servers
	stopping bool
	// reach is what leads into the tunnel as it was last built. It is read
	// while the tunnel is being built again, so not under mu.
	reach atomic.Pointer[[]netip.Prefix]
}

// New returns the system for a device at self in the network overlay, which
// is called network, and the tunnel for WireGuard. Nothing is built before Start.
func New(host Host, self netip.Addr, overlay netip.Prefix, network string) (*System, *Tun) {
	at := dnsAddrs[0]
	if overlay.Contains(at) {
		at = dnsAddrs[1]
	}
	res := &dns.Resolver{}
	s := &System{host: host, res: res, overlay: overlay.Masked(), search: network + ".internal"}
	res.SetNames("."+s.search, nil)
	res.Control = s.control
	s.tun = newTun(self, at, res)
	return s, s.tun
}

// control is what a question for server needs done to its socket first:
// nothing, unless the server is reached through the tunnel and this system
// keeps the program's own sockets out of it.
func (s *System) control(server netip.Addr) func(string, string, syscall.RawConn) error {
	if s.Bind == nil {
		return nil
	}
	inside := s.overlay.Contains(server)
	if reach := s.reach.Load(); reach != nil && !inside {
		inside = slices.ContainsFunc(*reach, func(p netip.Prefix) bool { return p.Contains(server) })
	}
	if !inside {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error { return s.Bind(c) }
}

// Stopping says that the tunnel is about to go. It is not built again for
// what changes on the way out, such as the signed DNS servers being dropped:
// a system that is taking a tunnel down may not answer a request to build it.
func (s *System) Stopping() {
	s.mu.Lock()
	s.stopping = true
	s.mu.Unlock()
}

// Start builds the tunnel for the first time.
func (s *System) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.establish(s.routes)
}

// establish has the app build a tunnel that these networks lead into, next
// to the devices themselves and the DNS address.
func (s *System) establish(routes []netip.Prefix) error {
	if s.stopping {
		return nil
	}
	c := Config{Address: s.tun.self, DNS: s.tun.dns, Search: s.search, MTU: netif.MTU}
	c.Routes = append([]netip.Prefix{s.overlay, netip.PrefixFrom(s.tun.dns, 32)}, routes...)
	if s.PerDomain {
		c.Domains = append([]string{s.search}, s.zones...)
		if slices.Contains(s.zones, ".") {
			c.Domains = []string{"."}
		}
	}
	d, err := s.host.Establish(c)
	if err != nil {
		return err
	}
	s.tun.Swap(d)
	s.reach.Store(&c.Routes)
	return nil
}

// SetResolvers says which DNS servers the phone asks without this program.
// The app knows them; they change with the network the phone is on.
func (s *System) SetResolvers(servers []netip.Addr) {
	s.res.SetOther(slices.DeleteFunc(slices.Clone(servers), func(ip netip.Addr) bool {
		return !ip.Is4() || ip == s.tun.dns || s.overlay.Contains(ip)
	}))
}

func (s *System) RouteOwner(p netip.Prefix) (netif.Owner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.routes, p) {
		return netif.Ours, nil
	}
	return netif.Nobody, nil
}

func (s *System) AddRoute(p netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.routes, p) {
		return nil
	}
	if !p.Addr().Is4() {
		return errors.New("not used: only IPv4 networks can be reached from a phone")
	}
	next := append(slices.Clone(s.routes), p)
	if err := s.establish(next); err != nil {
		return err
	}
	s.routes = next
	return nil
}

func (s *System) RemoveRoute(p netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.routes, p) {
		return nil
	}
	next := slices.DeleteFunc(slices.Clone(s.routes), func(x netip.Prefix) bool { return x == p })
	if err := s.establish(next); err != nil {
		return err
	}
	s.routes = next
	return nil
}

func (s *System) Forward(nets []netip.Prefix) error {
	if len(nets) > 0 {
		return errors.New("a phone cannot forward for other devices")
	}
	return nil
}

func (s *System) UseExit(on bool) error {
	if on {
		return errors.New("a phone cannot send its internet traffic through an exit yet")
	}
	return nil
}

// SetNames makes the other devices' names known to the resolver.
func (s *System) SetNames(names []netif.Name) error {
	domain := "." + s.search
	for _, n := range names {
		// The network's name is in every full name, and nowhere else here.
		if i := strings.IndexByte(n.Full, '.'); i > 0 {
			domain = n.Full[i:]
			break
		}
	}
	s.res.SetNames(domain, names)
	return nil
}

// SetDNS takes the signed servers. The address is not used: the questions
// come to the resolver anyway, all of them or those of the domains the
// system was told.
func (s *System) SetDNS(_ netip.Addr, zones []netif.Zone) ([]netip.Addr, error) {
	s.res.SetZones(zones)
	var domains []string
	for _, z := range zones {
		domains = append(domains, z.Domain)
	}
	slices.Sort(domains)
	domains = slices.Compact(domains)
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := !slices.Equal(domains, s.zones)
	old := s.zones
	s.zones = domains
	if s.PerDomain && changed && s.tun.built() {
		if err := s.establish(s.routes); err != nil {
			// The system still has the old domains, so the next time counts
			// as a change again and is tried again.
			s.zones = old
			return s.res.Other(), err
		}
	}
	return s.res.Other(), nil
}
