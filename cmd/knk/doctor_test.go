package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/node"
)

func TestDoctor(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr
	base := node.Status{Name: "laptop", Network: "home", Connected: true, Server: "s:1", Policy: true, Peers: []node.PeerStatus{
		{Name: "nas", IP: ip("100.80.0.2"), Linked: true, Connected: true, Out: "tcp/22", In: "nothing", Path: "direct", Endpoint: "1.2.3.4:5", RTTMillis: 12, Handshake: now},
		{Name: "tv", IP: ip("100.80.0.3"), Out: "nothing", In: "nothing"},
		{Name: "pi", IP: ip("100.80.0.4"), Linked: true, Out: "any", In: "any"},
		{Name: "phone", IP: ip("100.80.0.5"), Linked: true, Out: "nothing", In: "icmp", Path: "relay", Connected: true, Handshake: now},
	}}
	change := func(f func(*node.Status)) node.Status {
		s := base
		s.Peers = append([]node.PeerStatus{}, base.Peers...)
		f(&s)
		return s
	}
	for _, c := range []struct {
		name string
		s    node.Status
		peer string
		want string // in the first problem, or in every line if there is none
		ok   bool
	}{
		{"all well", base, "", "connect this device with 3 others; 2 of them", true},
		{"direct", base, "nas", "Connected directly to 1.2.3.4:5, 12 ms", true},
		{"by address", base, "100.80.0.2", "open tcp/22 on nas", true},
		{"no rule", base, "tv", "No rule lets laptop and tv", false},
		{"offline", base, "pi", "pi has not been heard from", false},
		{"one way", base, "phone", "let this device open nothing on phone", false},
		{"unknown", base, "printer", "knows no device named printer", false},
		{"itself", base, "laptop", "is this device", false},
		{"expired", change(func(s *node.Status) { s.Expires = now.Add(-time.Hour) }), "nas", "This device expired", false},
		{"no rules", change(func(s *node.Status) { s.Policy = false }), "nas", "no rules yet", false},
		{"no server", change(func(s *node.Status) { s.Connected, s.ServerError = false, "timeout" }), "nas", "Not connected to a server: timeout", false},
		{"forked", change(func(s *node.Status) { s.Peers[0].Forked = true }), "", "different history", false},
		{"refused", change(func(s *node.Status) {
			s.Blocked = []filter.Block{{Peer: "nas", Service: "tcp/445", Count: 3, Last: now}}
		}), "nas", "laptop tried tcp/445 on nas and was refused", false},
		{"went quiet", change(func(s *node.Status) { s.Peers[0].Connected, s.Peers[0].Handshake = false, now.Add(-10*time.Minute) }), "nas", "went quiet 10m0s ago", false},
	} {
		var first *finding
		all := ""
		for _, f := range diagnose(c.s, c.peer, now) {
			all += f.Text + "\n"
			if !f.OK && first == nil {
				first = &f
			}
		}
		switch {
		case c.ok && first != nil:
			t.Errorf("%s: unexpected problem: %s", c.name, first.Text)
		case c.ok && !strings.Contains(all, c.want):
			t.Errorf("%s: %q does not say %q", c.name, all, c.want)
		case !c.ok && first == nil:
			t.Errorf("%s: no problem found in %q", c.name, all)
		case !c.ok && !strings.Contains(first.Text, c.want):
			t.Errorf("%s: first problem is %q, want %q", c.name, first.Text, c.want)
		}
	}
}
