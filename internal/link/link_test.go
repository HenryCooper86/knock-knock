package link

import (
	"strings"
	"testing"

	"knock-knock/internal/trust"
)

func TestRoundTrip(t *testing.T) {
	for _, l := range []Link{
		{Kind: Claim, Addr: "vpn.example.com:8443", Server: trust.Key{1}, Secret: trust.Key{2}},
		{Kind: Invite, Addr: "[2001:db8::1]:8443", Server: trust.Key{1}, Network: trust.Hash{3}, Secret: trust.Key{2}},
		{Kind: Join, Addr: "10.0.0.1:8443", Server: trust.Key{1}, Network: trust.Hash{3}},
		{Kind: Join, Addr: "10.0.0.1:8443", Server: trust.Key{1}, Network: trust.Hash{3}, SignIn: trust.Hash{4}},
	} {
		got, err := Parse(l.String())
		if err != nil || got != l {
			t.Fatalf("%s: got %+v, %v", l, got, err)
		}
		if _, err := Parse(l.String()[:len(l.String())-3]); err == nil {
			t.Fatal("accepted a truncated link")
		}
	}
	for _, s := range []string{"", "knock://", "https://a:1/join/x/y", "knock://host/join/a/b"} {
		if _, err := Parse(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	secret := "knock://h:1/invite/bad/bad/SECRET"
	if _, err := Parse(secret); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaks the link: %v", err)
	}
}
