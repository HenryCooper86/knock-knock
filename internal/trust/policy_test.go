package trust

import (
	"encoding/json"
	"slices"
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
