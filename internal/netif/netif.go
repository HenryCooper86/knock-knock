// Package netif configures the overlay network interface.
package netif

// MTU leaves room for WireGuard, IPv6 and relay headers on common paths.
const MTU = 1280
