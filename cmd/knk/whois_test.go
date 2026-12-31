package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/node"
)

func TestWhoisInWords(t *testing.T) {
	has := func(text string, parts ...string) {
		t.Helper()
		for _, p := range parts {
			if !strings.Contains(text, p) {
				t.Errorf("%q is missing from:\n%s", p, text)
			}
		}
	}
	nas := node.Answer{Asked: "100.80.0.2", Kind: "device", Network: "home", Name: "nas", IP: netip.MustParseAddr("100.80.0.2"),
		Who: node.Who{Key: "kN", Owner: "pat@example.com", Groups: []string{"servers", "ops"}}, In: "nothing", Out: "tcp/445", Connected: true}
	has(describeWho(nas), "nas (100.80.0.2) is a device of home.", "pat@example.com", "servers, ops", "kN", "It can open here:      nothing", "tcp/445", "Connected now.", "through the tunnel")

	guest := node.Answer{Kind: "device", Network: "home", Name: "visitor", IP: netip.MustParseAddr("100.80.0.3"), Who: node.Who{Guest: true},
		Expires: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), Expired: true, Unmet: []string{"knock 0.2.0 or newer"}}
	has(describeWho(guest), "is a guest in home.", "nobody; an admin let it in", "Expired on 1 Dec 2026 09:00", "Must first run: knock 0.2.0 or newer", "Not connected now.")

	has(describeWho(node.Answer{Kind: "self", Network: "home", Name: "laptop", IP: netip.MustParseAddr("100.80.0.1")}), "laptop (100.80.0.1) is this device.")

	lab := describeWho(node.Answer{Asked: "192.168.20.7", Kind: "network", Network: "home", Name: "lab", Prefix: netip.MustParsePrefix("192.168.20.0/24"), Via: "nas", Out: "tcp/22"})
	has(lab, "192.168.20.7 is in lab (192.168.20.0/24), a network behind nas.", "no keys of their own", "tcp/22")

	if note := spoofNote("100.80.0.1", []string{"eth0", "wlan0"}); !strings.Contains(note, "eth0, wlan0") || !strings.Contains(note, "listen on 100.80.0.1 only") {
		t.Error(note)
	}
}
