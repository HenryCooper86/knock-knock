package phone

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"knock-knock/internal/dns"
	"knock-knock/internal/netif"
)

// Config is everything the app needs to build the tunnel.
type Config struct {
	Address netip.Addr     `json:"address"` // this device's own
	Routes  []netip.Prefix `json:"routes"`  // what leads into the tunnel
	DNS     netip.Addr     `json:"dns"`     // where the system sends its questions; inside Routes
	Search  string         `json:"search"`  // the domain to try short names in
	MTU     int            `json:"mtu"`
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

	mu     sync.Mutex
	routes []netip.Prefix // networks behind devices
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
	s.tun = newTun(self, at, res)
	return s, s.tun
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
	c := Config{Address: s.tun.self, DNS: s.tun.dns, Search: s.search, MTU: netif.MTU}
	c.Routes = append([]netip.Prefix{s.overlay, netip.PrefixFrom(s.tun.dns, 32)}, routes...)
	d, err := s.host.Establish(c)
	if err != nil {
		return err
	}
	s.tun.Swap(d)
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

// SetDNS takes the signed servers. The address is not used: every question
// comes to the resolver anyway.
func (s *System) SetDNS(_ netip.Addr, zones []netif.Zone) ([]netip.Addr, error) {
	s.res.SetZones(zones)
	return s.res.Other(), nil
}
