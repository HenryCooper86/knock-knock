package node

import (
	"net/netip"
	"strings"
	"time"
)

// Answer says who an address or a name is, as far as this device knows from
// the signed log. A program that lets people in by their knock address can
// ask it who that is.
//
// It holds for what comes through the tunnel: there, an address is tied to
// its device's key, and a packet under another device's address is dropped.
// A packet that reaches this computer some other way can claim any address.
type Answer struct {
	Asked string `json:"asked"`
	// Kind is "self", "device", or "network" for an address in a network
	// behind a device, where machines have no keys of their own.
	Kind    string     `json:"kind"`
	Network string     `json:"network"` // the knock network all of this is in
	Name    string     `json:"name"`
	IP      netip.Addr `json:"ip,omitzero"`
	Who
	Expires time.Time `json:"expires,omitzero"`
	Expired bool      `json:"expired,omitempty"`
	// Connected says whether the device is reachable right now.
	Connected bool `json:"connected"`
	// In is what the rules let it open here, and Out what this device may
	// open there. Both are "nothing" where no door leads either way.
	In  string `json:"in,omitempty"`
	Out string `json:"out,omitempty"`
	// Unmet is what the rules require of it that it does not say it runs.
	Unmet []string `json:"unmet,omitempty"`
	// For an address in a network behind a device: that network, and the
	// device that leads to it.
	Prefix netip.Prefix `json:"prefix,omitzero"`
	Via    string       `json:"via,omitempty"`
}

// Whois looks an address or a name up in a device's status. It reports false
// if nothing in the network goes by it.
func (s Status) Whois(asked string, now time.Time) (Answer, bool) {
	a := Answer{Asked: asked, Network: s.Network}
	asked = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(asked)), ".")
	// A name may be given in full, as in nas.home.internal.
	asked = strings.TrimSuffix(asked, "."+s.Network+".internal")
	ip, _ := netip.ParseAddr(asked)
	ip = ip.Unmap()
	if asked == "" {
		return a, false
	}
	if asked == s.Name || ip == s.IP {
		a.Kind, a.Name, a.IP, a.Who, a.Connected = "self", s.Name, s.IP, s.Who, true
		a.Expires, a.Expired, a.Unmet = s.Expires, ended(s.Expires, now), s.Unmet
		return a, true
	}
	for _, p := range s.Peers {
		if asked == p.Name || ip == p.IP {
			a.Kind, a.Name, a.IP, a.Who, a.Connected = "device", p.Name, p.IP, p.Who, p.Connected
			a.Expires, a.Expired, a.In, a.Out, a.Unmet = p.Expires, ended(p.Expires, now), p.In, p.Out, p.Unmet
			return a, true
		}
	}
	// The narrowest network that holds the address is the one it is in.
	found := false
	for _, r := range s.Routes {
		if (asked == r.Name || (ip.IsValid() && r.Prefix.Contains(ip))) && r.Prefix.Bits() > 0 && (!found || r.Prefix.Bits() > a.Prefix.Bits()) {
			a.Kind, a.Name, a.Prefix, a.Via, a.Out, found = "network", r.Name, r.Prefix, r.Via, r.Allow, true
		}
	}
	return a, found
}

func ended(expires, now time.Time) bool { return !expires.IsZero() && !now.Before(expires) }
