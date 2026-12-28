package node

import (
	"net/netip"
	"testing"
	"time"
)

func TestWhoAnAddressIs(t *testing.T) {
	now := time.Unix(2e9, 0)
	s := Status{
		Network: "home", Name: "laptop", IP: netip.MustParseAddr("100.80.0.1"),
		Who: Who{Key: "kL", Owner: "pat@example.com", Groups: []string{"ops"}},
		Peers: []PeerStatus{
			{Name: "nas", IP: netip.MustParseAddr("100.80.0.2"), Who: Who{Key: "kN", Groups: []string{"servers"}}, In: "nothing", Out: "tcp/445", Connected: true},
			{Name: "visitor", IP: netip.MustParseAddr("100.80.0.3"), Who: Who{Key: "kV", Guest: true}, Expires: now.Add(-time.Hour), In: "nothing", Out: "nothing"},
		},
		Routes: []RouteStatus{
			{Name: "office", Prefix: netip.MustParsePrefix("192.168.0.0/16"), Via: "nas", Allow: "any"},
			{Name: "lab", Prefix: netip.MustParsePrefix("192.168.20.0/24"), Via: "nas", Allow: "tcp/22"},
			{Name: "internet", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Via: "nas"},
		},
	}
	for _, c := range []struct {
		asked, kind, name string
	}{
		{"100.80.0.2", "device", "nas"},
		{"nas", "device", "nas"},
		{"NAS.home.internal.", "device", "nas"},
		{" ::ffff:100.80.0.2 ", "device", "nas"},
		{"100.80.0.1", "self", "laptop"},
		{"laptop", "self", "laptop"},
		{"192.168.20.7", "network", "lab"}, // the narrowest network that holds it
		{"192.168.9.9", "network", "office"},
		{"office", "network", "office"},
	} {
		a, ok := s.Whois(c.asked, now)
		if !ok || a.Kind != c.kind || a.Name != c.name || a.Network != "home" {
			t.Errorf("%q: %+v, %v", c.asked, a, ok)
		}
	}
	// An exit leads everywhere, which says nothing about who an address is.
	for _, asked := range []string{"100.80.0.9", "8.8.8.8", "printer", "", "home", "nas.other.internal"} {
		if a, ok := s.Whois(asked, now); ok {
			t.Errorf("%q is somebody: %+v", asked, a)
		}
	}
	nas, _ := s.Whois("nas", now)
	if nas.Key != "kN" || nas.Owner != "" || len(nas.Groups) != 1 || nas.Out != "tcp/445" || !nas.Connected || nas.Expired {
		t.Errorf("nas: %+v", nas)
	}
	if v, _ := s.Whois("100.80.0.3", now); !v.Guest || !v.Expired {
		t.Errorf("the visitor: %+v", v)
	}
	if me, _ := s.Whois("laptop", now); me.Owner != "pat@example.com" || me.Key != "kL" {
		t.Errorf("this device: %+v", me)
	}
	if lab, _ := s.Whois("192.168.20.7", now); lab.Via != "nas" || lab.Out != "tcp/22" || lab.Key != "" {
		t.Errorf("the lab: %+v", lab)
	}
}
