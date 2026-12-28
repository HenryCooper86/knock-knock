package trust

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOnlyAdminsSetPolicyAndGroups(t *testing.T) {
	l, admin := newNet(t)
	inv := invite(t, l, admin, 5)
	id, req := join(t, l, "a", 1)
	if err := l.Append(must[Signed](t)(l.SignDevice(inv, req))); err != nil {
		t.Fatal(err)
	}
	open := Policy{Rules: []Rule{{From: []Subject{Everyone}, To: []Subject{Everyone}, Allow: []Access{{Proto: Any}}}}}
	for _, k := range [][]byte{inv, id, NewSigningKey()} {
		refuse(t, l, must[Signed](t)(l.SignPolicy(k, open)), "not an admin")
		refuse(t, l, must[Signed](t)(l.SignSetGroups(k, PublicKey(id), []string{"admins"})), "not an admin")
	}
	_, req2 := join(t, l, "b", 2)
	refuse(t, l, must[Signed](t)(l.SignDevice(inv, req2, "admins")), "cannot choose groups")
	refuse(t, l, must[Signed](t)(l.SignOwnedDevice(inv, req2, "boss@example.com", time.Time{})), "owner")
	refuse(t, l, must[Signed](t)(l.SignOwnedDevice(admin, req2, "boss@example.com\n", time.Time{})), "owner")
	refuse(t, l, must[Signed](t)(l.SignSignIn(inv, SignIn{Issuer: "https://id.example.com", ClientID: "x"})), "not an admin")
	if l.Policy() != nil {
		t.Fatal("policy exists")
	}
	if err := l.Append(must[Signed](t)(l.SignPolicy(admin, open))); err != nil {
		t.Fatal(err)
	}
	if got := must[*Log](t)(Load(l.ID(), l.Since(0))); len(got.Policy().Rules) != 1 || got.Policy().Rules[0].From[0] != Everyone {
		t.Fatalf("%+v", got.Policy())
	}
}

func TestGroups(t *testing.T) {
	l, admin := newNet(t)
	k := NewSigningKey()
	if err := l.Append(must[Signed](t)(l.SignInvite(admin, Invite{Key: PublicKey(k), Uses: 1, Expires: time.Now().Unix() + 60, Groups: []string{"servers"}}))); err != nil {
		t.Fatal(err)
	}
	id := add(t, l, k, "a", 1)
	if d, _ := l.Device(id); !slices.Equal(d.Groups, []string{"servers"}) {
		t.Fatalf("%v", d.Groups)
	}
	if err := l.Append(must[Signed](t)(l.SignSetGroups(admin, id, []string{"x", "y"}))); err != nil {
		t.Fatal(err)
	}
	if d, _ := l.Device(id); !slices.Equal(d.Groups, []string{"x", "y"}) {
		t.Fatalf("%v", d.Groups)
	}
	for _, bad := range [][]string{{"Bad Name"}, {"a", "a"}, make([]string, 99)} {
		refuse(t, l, must[Signed](t)(l.SignSetGroups(admin, id, bad)), "group")
	}
	refuse(t, l, must[Signed](t)(l.SignSetGroups(admin, wgKey(9), nil)), "no such device")
}

func TestPolicyValidation(t *testing.T) {
	l, admin := newNet(t)
	all, any := []Subject{Everyone}, []Access{{Proto: Any}}
	for _, r := range []Rule{{To: all, Allow: any}, {From: all, Allow: any}, {From: all, To: all}, {From: all, To: all, Allow: any, Note: "\x1b[2J"}} {
		refuse(t, l, must[Signed](t)(l.SignPolicy(admin, Policy{Rules: []Rule{r}})), "rule 1")
	}
	for _, s := range []string{"tcp/0", "tcp/5-4", "tcp/70000", "tcp/", "any/5", "icmp/8", "sctp", "", "TCP", "tcp/1-2-3", "tcp/+5"} {
		var a Access
		if err := json.Unmarshal([]byte(`"`+s+`"`), &a); err == nil {
			t.Errorf("accepted %q as %v", s, a)
		}
	}
	for _, s := range []string{"tcp", "udp", "any", "icmp", "tcp/22", "udp/1-65535", "tcp/8000-8999"} {
		if a, err := ParseAccess(s); err != nil || a.String() != s {
			t.Errorf("%q: %v %v", s, a, err)
		}
	}
	for _, s := range []string{"", "@", "@A", "laptop", Key{}.String()} {
		var x Subject
		if x.UnmarshalText([]byte(s)) == nil {
			t.Errorf("accepted subject %q", s)
		}
	}
}

// Several devices can lead to one network. They are tried in the order an
// admin signed, and that order can be changed without taking the network away
// from the rules that name it.
func TestSeveralDevicesLeadToANetwork(t *testing.T) {
	l, admin := newNet(t)
	a, b, c := add(t, l, admin, "a", 1), add(t, l, admin, "b", 2), add(t, l, admin, "c", 3)
	office := netip.MustParsePrefix("10.0.0.0/24")
	set := func(r Route) Signed { return must[Signed](t)(l.SignSetRoute(admin, r)) }
	ok := func(r Route) {
		t.Helper()
		if err := l.Append(set(r)); err != nil {
			t.Fatal(err)
		}
	}
	routers := func(name string) []Key {
		for _, r := range l.Routes() {
			if r.Name == name {
				return r.Routers()
			}
		}
		return nil
	}

	refuse(t, l, set(Route{Name: "office", Prefix: office, Via: a, Also: []Key{a}}), "leads to a network once")
	refuse(t, l, set(Route{Name: "office", Prefix: office, Via: a, Also: []Key{b, wgKey(9)}}), "does not exist")
	refuse(t, l, set(Route{Name: "office", Prefix: office, Via: a, Also: []Key{b, c, wgKey(7), wgKey(8)}}), "at most 4")
	refuse(t, l, set(Route{Name: "out", Prefix: Internet, Via: a, Also: []Key{b}}), "an exit has one device")

	ok(Route{Name: "office", Prefix: office, Via: a, Also: []Key{b}})
	if !slices.Equal(routers("office"), []Key{a, b}) {
		t.Fatalf("routers: %v", routers("office"))
	}
	// A network inside it is led to by the same devices in the same order,
	// so that a device sends both to the same one.
	desk := netip.MustParsePrefix("10.0.0.9/32")
	refuse(t, l, set(Route{Name: "desk", Prefix: desk, Via: a}), "other devices or in another order")
	refuse(t, l, set(Route{Name: "desk", Prefix: desk, Via: b, Also: []Key{a}}), "other devices or in another order")
	ok(Route{Name: "desk", Prefix: desk, Via: a, Also: []Key{b}})
	// So when the devices of one change, those of the other change with it:
	// also of a third that only overlaps the second.
	wide := netip.MustParsePrefix("10.0.0.0/16")
	ok(Route{Name: "site", Prefix: wide, Via: a, Also: []Key{b}})
	ok(Route{Name: "lab", Prefix: netip.MustParsePrefix("10.0.7.0/24"), Via: a, Also: []Key{b}})
	ok(Route{Name: "far", Prefix: netip.MustParsePrefix("10.9.0.0/24"), Via: c})
	if got := l.MovesWith("desk"); !slices.Equal(got, []string{"lab", "office", "site"}) {
		t.Fatalf("with desk move %v", got)
	}
	ok(Route{Name: "desk", Prefix: desk, Via: b, Also: []Key{a, c}})
	for _, name := range []string{"desk", "office", "site", "lab"} {
		if !slices.Equal(routers(name), []Key{b, a, c}) {
			t.Fatalf("%s did not change with desk: %v", name, routers(name))
		}
	}
	if !slices.Equal(routers("far"), []Key{c}) {
		t.Fatalf("a network elsewhere changed: %v", routers("far"))
	}
	ok(Route{Name: "office", Prefix: office, Via: a, Also: []Key{b}})
	for _, name := range []string{"desk", "site", "lab", "far"} {
		if err := l.Append(must[Signed](t)(l.SignRemoveRoute(admin, name))); err != nil {
			t.Fatal(err)
		}
	}

	// The order is changed, a device is added, one is taken out.
	ok(Route{Name: "office", Prefix: office, Via: b, Also: []Key{a}})
	ok(Route{Name: "office", Prefix: office, Via: b, Also: []Key{a, c}})
	ok(Route{Name: "office", Prefix: office, Via: c})
	ok(Route{Name: "office", Prefix: office, Via: c, Also: []Key{a, b}})
	refuse(t, l, set(Route{Name: "office", Prefix: office, Via: c, Also: []Key{a, b}}), "these devices already")
	refuse(t, l, set(Route{Name: "office", Prefix: netip.MustParsePrefix("10.0.9.0/24"), Via: c}), "already a route")

	// When a device is removed the next one moves up, and the network goes
	// with the last.
	for _, step := range []struct {
		gone Key
		left []Key
	}{{c, []Key{a, b}}, {b, []Key{a}}, {a, nil}} {
		if err := l.Append(must[Signed](t)(l.SignRevokeDevice(admin, step.gone))); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(routers("office"), step.left) {
			t.Fatalf("after a removal %v lead to it, want %v", routers("office"), step.left)
		}
	}
}

// A route with one device is written as it was before there could be more,
// so a knock from before reads it; one with more is not, and such a knock
// stops there, as it does at anything it does not know.
func TestOneRouterIsWrittenAsBefore(t *testing.T) {
	l, admin := newNet(t)
	a, b := add(t, l, admin, "a", 1), add(t, l, admin, "b", 2)
	one := must[Signed](t)(l.SignSetRoute(admin, Route{Name: "office", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Via: a}))
	if strings.Contains(string(one.Payload), "also") {
		t.Fatalf("one router is written in a new way: %s", one.Payload)
	}
	two := must[Signed](t)(l.SignSetRoute(admin, Route{Name: "office", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Via: a, Also: []Key{b}}))
	if !strings.Contains(string(two.Payload), `"also":[`) {
		t.Fatalf("the second router is not in what is signed: %s", two.Payload)
	}
}

func TestRoutes(t *testing.T) {
	l, admin := newNet(t)
	nas, web := add(t, l, admin, "nas", 1), add(t, l, admin, "web", 2)
	set := func(name, prefix string, via Key) Signed {
		return must[Signed](t)(l.SignSetRoute(admin, Route{Name: name, Prefix: netip.MustParsePrefix(prefix), Via: via}))
	}
	for _, c := range []struct{ name, prefix, want string }{
		{"x", "0.0.0.0/1", "/8 or smaller"}, {"x", "64.0.0.0/2", "/8 or smaller"}, {"x", "10.0.0.1/24", "/8 or smaller"}, {"x", "2001:db8::/64", "IPv4"},
		{"x", "127.0.0.0/8", "cannot be routed"}, {"x", "169.254.169.254/32", "cannot be routed"}, {"x", "224.0.0.0/8", "cannot be routed"},
		{"x", "100.64.0.0/10", "own addresses"}, {"x", "100.80.0.9/32", "own addresses"},
		{"nas", "10.0.0.0/24", "taken by a device"}, {"Bad", "10.0.0.0/24", "invalid route name"},
	} {
		refuse(t, l, set(c.name, c.prefix, nas), c.want)
	}
	refuse(t, l, set("x", "10.0.0.0/24", wgKey(9)), "does not exist")
	refuse(t, l, must[Signed](t)(l.SignSetRoute(NewSigningKey(), Route{Name: "x", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Via: nas})), "not an admin")
	for _, e := range []func() Signed{
		func() Signed { return set("office", "10.0.0.0/24", nas) },
		func() Signed { return set("printer", "10.0.0.5/32", nas) },
		func() Signed { return set("lab", "10.0.1.0/24", web) },
	} {
		if err := l.Append(e()); err != nil {
			t.Fatal(err)
		}
	}
	refuse(t, l, set("other", "10.0.0.6/32", web), "other devices")
	refuse(t, l, set("lab", "10.0.3.0/24", web), "already a route")
	refuse(t, l, set("lab", "10.0.1.0/24", web), "these devices already")
	_, req := join(t, l, "printer", 3)
	refuse(t, l, must[Signed](t)(l.SignDevice(admin, req)), "taken by a route")
	if err := l.Append(must[Signed](t)(l.SignRevokeDevice(admin, nas))); err != nil {
		t.Fatal(err)
	}
	if r := l.Routes(); len(r) != 1 || r[0].Name != "lab" {
		t.Fatalf("routes outlive their device: %v", r)
	}
	if err := l.Append(must[Signed](t)(l.SignRemoveRoute(admin, "lab"))); err != nil {
		t.Fatal(err)
	}
	refuse(t, l, must[Signed](t)(l.SignRemoveRoute(admin, "lab")), "no such route")
	refuse(t, l, must[Signed](t)(l.SignPolicy(admin, Policy{Rules: []Rule{{From: []Subject{{Route: "lab"}}, To: []Subject{Everyone}, Allow: []Access{{Proto: Any}}}}})), "only be a destination")
	if Everyone.Matches(Device{}) == false || (Subject{Route: "x"}).Matches(Device{}) {
		t.Fatal("matching")
	}
}
