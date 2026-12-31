package link

import (
	"reflect"
	"strings"
	"testing"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func one(addr string) []trust.Server { return []trust.Server{{Addr: addr, Key: trust.Key{1}}} }

func TestRoundTrip(t *testing.T) {
	for _, l := range []Link{
		{Kind: Claim, Servers: one("vpn.example.com:8443"), Secret: trust.Key{2}},
		{Kind: Invite, Servers: one("[2001:db8::1]:8443"), Network: trust.Hash{3}, Secret: trust.Key{2}},
		{Kind: Join, Servers: one("10.0.0.1:8443"), Network: trust.Hash{3}},
		{Kind: Join, Servers: one("10.0.0.1:8443"), Network: trust.Hash{3}, SignIn: trust.Hash{4}},
		{Kind: Join, Servers: []trust.Server{{Addr: "a.example.com:8443", Key: trust.Key{1}}, {Addr: "[2001:db8::1]:8443", Key: trust.Key{2}}}, Network: trust.Hash{3}},
	} {
		got, err := Parse(l.String())
		if err != nil || !reflect.DeepEqual(got, l) {
			t.Fatalf("%s: got %+v, %v", l, got, err)
		}
		if _, err := Parse(l.String()[:len(l.String())-3]); err == nil {
			t.Fatal("accepted a truncated link")
		}
	}
	for _, s := range []string{"", "knock://", "https://a:1/join/x/y", "knock://host/join/a/b",
		strings.Replace(Link{Kind: Join, Servers: one("a:1")}.String(), "a:1", "a:1,b:1", 1)} {
		if _, err := Parse(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	secret := "knock://h:1/invite/bad/bad/SECRET"
	if _, err := Parse(secret); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaks the link: %v", err)
	}
}
