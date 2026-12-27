// Package netif configures the overlay network interface, and the routes,
// names and forwarding that go with it.
package netif

import (
	"net/netip"
)

// MTU leaves room for WireGuard, IPv6 and relay headers on common paths.
const MTU = 1280

// System makes the operating system changes a running device needs.
type System struct {
	Interface string
	Overlay   netip.Prefix
	forwarder
}

// Owner says who a route to exactly one prefix belongs to.
type Owner int

const (
	Nobody Owner = iota
	Ours
	Other
)

// Mark is on every packet this program sends for itself, so that a device
// which sends its internet traffic through an exit does not send the tunnel's
// own packets into the tunnel.
const Mark = 0x6b6e

// Private is where an exit never forwards to: addresses that mean something
// different on every network. Reaching one takes a route of its own.
var Private = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// Zone is a domain and the DNS servers that answer for it. The domain "."
// stands for every other name.
type Zone struct {
	Domain  string
	Servers []netip.Addr
}

// SetNames makes names resolvable on this device.
func (s *System) SetNames(names []Name) error { return SetHosts(HostsFile, names) }
