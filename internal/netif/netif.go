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

// SetNames makes names resolvable on this device.
func (s *System) SetNames(names []Name) error { return SetHosts(HostsFile, names) }
