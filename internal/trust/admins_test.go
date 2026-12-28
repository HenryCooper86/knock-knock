package trust

import (
	"crypto/ed25519"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func addAdmin(t *testing.T, l *Log, owner ed25519.PrivateKey, name, role string, groups ...string) ed25519.PrivateKey {
	t.Helper()
	k := NewSigningKey()
	if err := l.Append(must[Signed](t)(l.SignSetAdmin(owner, Admin{Key: PublicKey(k), Name: name, Role: role, Groups: groups}))); err != nil {
		t.Fatal(err)
	}
	return k
}

var openPolicy = Policy{Rules: []Rule{{From: []Subject{Everyone}, To: []Subject{Everyone}, Allow: []Access{{Proto: Any}}}}}

func TestAdminRoles(t *testing.T) {
	l, founder := newNet(t)
	owner := addAdmin(t, l, founder, "ana", Owner)
	manager := addAdmin(t, l, founder, "sam", Manager)
	enroller := addAdmin(t, l, owner, "desk", Enroller, "guests")
	stranger := NewSigningKey()
	other := Admin{Key: PublicKey(NewSigningKey()), Name: "eve", Role: Owner}

	// Nobody below an owner can touch admins, sign-in or the two-person rule.
	for _, k := range []ed25519.PrivateKey{manager, enroller} {
		refuse(t, l, must[Signed](t)(l.SignSetAdmin(k, other)), "takes an owner")
		refuse(t, l, must[Signed](t)(l.SignSetAdmin(k, Admin{Key: PublicKey(k), Name: "me", Role: Owner})), "takes an owner")
		refuse(t, l, must[Signed](t)(l.SignRemoveAdmin(k, PublicKey(owner))), "takes an owner")
		refuse(t, l, must[Signed](t)(l.SignTwoPerson(k, nil)), "takes an owner")
		refuse(t, l, must[Signed](t)(l.SignSignIn(k, SignIn{Issuer: "https://id.example.com", ClientID: "x"})), "only an owner")
		refuse(t, l, must[Signed](t)(l.SignServers(k, []Server{{Addr: "a:1", Key: Key{1}}})), "created")
	}
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(stranger, other)), "not an admin")
	// Servers check their list against the first entry alone.
	refuse(t, l, must[Signed](t)(l.SignServers(owner, []Server{{Addr: "a:1", Key: Key{1}}})), "created")

	// A manager runs devices and access. An enroller only lets devices in,
	// and only into its own groups.
	id, req := join(t, l, "guest", 1)
	refuse(t, l, must[Signed](t)(l.SignDevice(enroller, req, "servers")), "may not put devices in group")
	if err := l.Append(must[Signed](t)(l.SignDevice(enroller, req, "guests"))); err != nil {
		t.Fatal(err)
	}
	inv := Invite{Key: PublicKey(NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 60, Groups: []string{"servers"}}
	refuse(t, l, must[Signed](t)(l.SignInvite(enroller, inv)), "may not put devices in group")
	refuse(t, l, must[Signed](t)(l.SignPolicy(enroller, openPolicy)), "takes a manager")
	refuse(t, l, must[Signed](t)(l.SignSetGroups(enroller, PublicKey(id), []string{"servers"})), "takes a manager")
	for _, sign := range []func() (Signed, error){
		func() (Signed, error) { return l.SignPolicy(manager, openPolicy) },
		func() (Signed, error) { return l.SignSetGroups(manager, PublicKey(id), []string{"servers"}) },
		func() (Signed, error) { return l.SignSetExpiry(enroller, PublicKey(id), time.Now().Add(time.Hour)) },
	} {
		if err := l.Append(must[Signed](t)(sign())); err != nil {
			t.Fatal(err)
		}
	}

	// Keys keep to one job, and a removed admin key never returns.
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(owner, Admin{Key: PublicKey(id), Name: "dev", Role: Manager})), "cannot be an admin")
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(owner, Admin{Key: other.Key, Name: "sam", Role: Manager})), "exists already")
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(owner, Admin{Key: other.Key, Name: "eve", Role: "root"})), "role must be")
	if err := l.Append(must[Signed](t)(l.SignRemoveAdmin(owner, PublicKey(manager)))); err != nil {
		t.Fatal(err)
	}
	refuse(t, l, must[Signed](t)(l.SignPolicy(manager, openPolicy)), "not an admin")
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(owner, Admin{Key: PublicKey(manager), Name: "sam2", Role: Manager})), "cannot be an admin")
	_, req = join(t, l, "x", 9)
	req = must[Signed](t)(SignJoin(manager, JoinRequest{Network: l.ID(), WireGuard: wgKey(9), Name: "x"}))
	refuse(t, l, must[Signed](t)(l.SignDevice(owner, req)), "used before")

	// The last owner stays.
	if err := l.Append(must[Signed](t)(l.SignRemoveAdmin(owner, PublicKey(founder)))); err != nil {
		t.Fatal(err)
	}
	refuse(t, l, must[Signed](t)(l.SignRemoveAdmin(owner, PublicKey(owner))), "at least one owner")
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(owner, Admin{Key: PublicKey(owner), Name: "ana", Role: Manager})), "at least one owner")

	got := must[*Log](t)(Load(l.ID(), l.Since(0)))
	if as := got.Admins(); len(as) != 2 || as[0].Name != "ana" || as[1].Role != Enroller || got.IsAdmin(PublicKey(founder)) {
		t.Fatalf("%+v", as)
	}
	events := must[[]Event](t)(History(l.ID(), l.Since(0)))
	if e := events[len(events)-1]; e.By != "ana" || e.Text != "Removed the admin founder" {
		t.Fatalf("%+v", e)
	}
}

func TestTwoPersonRule(t *testing.T) {
	l, founder := newNet(t)
	refuse(t, l, must[Signed](t)(l.SignTwoPerson(founder, []string{KindRules})), "fewer than two")
	manager := addAdmin(t, l, founder, "sam", Manager)
	enroller := addAdmin(t, l, founder, "desk", Enroller)
	refuse(t, l, must[Signed](t)(l.SignTwoPerson(founder, []string{KindAdmins})), "fewer than two")
	refuse(t, l, must[Signed](t)(l.SignTwoPerson(founder, []string{"everything"})), "not a kind")
	if err := l.Append(must[Signed](t)(l.SignTwoPerson(founder, []string{KindRules}))); err != nil {
		t.Fatal(err)
	}

	// A change that needs two cannot be made by one, however it is signed.
	direct := must[Signed](t)(sign(domainEntry, founder, payload{Seq: uint64(l.Len()), Prev: l.head, Time: l.time, Signer: PublicKey(founder), change: change{Policy: &openPolicy}}))
	refuse(t, l, direct, "needs two admins")
	// Signing it the usual way proposes it instead.
	e := must[Signed](t)(l.SignPolicy(founder, openPolicy))
	if !Proposed(e) {
		t.Fatal("not a proposal")
	}
	if err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	id := EntryHash(e)
	if l.Policy() != nil || len(l.Proposals()) != 1 || l.Describe(l.Proposals()[0]) != "Replaced the rules: now 1 rule" {
		t.Fatalf("%+v", l.Proposals())
	}
	refuse(t, l, must[Signed](t)(l.SignApprove(founder, id)), "second admin")
	refuse(t, l, must[Signed](t)(l.SignApprove(enroller, id)), "takes a manager")
	refuse(t, l, must[Signed](t)(l.SignApprove(NewSigningKey(), id)), "not an admin")
	refuse(t, l, must[Signed](t)(l.SignApprove(manager, Hash{1})), "no such proposal")
	refuse(t, l, must[Signed](t)(l.SignReject(enroller, id)), "takes a manager")
	if err := l.Append(must[Signed](t)(l.SignApprove(manager, id))); err != nil {
		t.Fatal(err)
	}
	if l.Policy() == nil || len(l.Proposals()) != 0 {
		t.Fatal("approval did not apply the change")
	}
	if evs := must[[]Event](t)(History(l.ID(), l.Since(0))); evs[len(evs)-1].Kind != "approve" || evs[len(evs)-1].Applied != "policy" {
		t.Fatalf("an approval does not say what it made: %+v", evs[len(evs)-1])
	}
	refuse(t, l, must[Signed](t)(l.SignApprove(manager, id)), "no such proposal")

	// Other kinds are still one admin's to make. A proposal can be withdrawn
	// or rejected, and lapses after a week.
	dev := add(t, l, founder, "a", 1)
	if e := must[Signed](t)(l.SignSetGroups(manager, dev, []string{"x"})); Proposed(e) {
		t.Fatal("groups do not need two")
	}
	for _, by := range []ed25519.PrivateKey{manager, founder} {
		e = must[Signed](t)(l.SignPolicy(manager, Policy{Rules: []Rule{}}))
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
		if err := l.Append(must[Signed](t)(l.SignReject(by, EntryHash(e)))); err != nil {
			t.Fatal(err)
		}
	}
	e = must[Signed](t)(l.SignPolicy(manager, Policy{Rules: []Rule{}}))
	if err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	late := payload{Seq: uint64(l.Len()), Prev: l.head, Time: l.time + int64(proposalLife/time.Second) + 1, Signer: PublicKey(founder)}
	late.Approve = new(Hash)
	*late.Approve = EntryHash(e)
	refuse(t, l, must[Signed](t)(sign(domainEntry, founder, late)), "too old")

	// The rule cannot be left without two people who can satisfy it, and a
	// removed admin's proposal goes with them.
	refuse(t, l, must[Signed](t)(l.SignRemoveAdmin(founder, PublicKey(manager))), "fewer than two")
	refuse(t, l, must[Signed](t)(l.SignSetAdmin(founder, Admin{Key: PublicKey(manager), Name: "sam", Role: Enroller})), "fewer than two")
	addAdmin(t, l, founder, "kim", Manager)
	if err := l.Append(must[Signed](t)(l.SignRemoveAdmin(founder, PublicKey(manager)))); err != nil {
		t.Fatal(err)
	}
	if len(l.Proposals()) != 0 || len(l.Policy().Rules) != 1 {
		t.Fatal("a removed admin's proposal remains")
	}
	got := must[*Log](t)(Load(l.ID(), l.Since(0)))
	if !got.NeedsTwo(KindRules) || got.NeedsTwo(KindAdmins) || len(got.Policy().Rules) != 1 {
		t.Fatal("replay differs")
	}
}

func TestExitAndDNS(t *testing.T) {
	l, admin := newNet(t)
	gw := add(t, l, admin, "gw", 1)
	other := add(t, l, admin, "other", 2)
	add := func(r Route) error {
		e, err := l.SignSetRoute(admin, r)
		if err != nil {
			return err
		}
		return l.Append(e)
	}
	if err := add(Route{Name: "office", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Via: other}); err != nil {
		t.Fatal(err)
	}
	// An exit is the only route that may be wider than /8, overlap the
	// network's own addresses, or overlap a route through another device.
	if err := add(Route{Name: "wide", Prefix: netip.MustParsePrefix("0.0.0.0/1"), Via: gw}); err == nil {
		t.Error("accepted half the internet as a network")
	}
	if err := add(Route{Name: "internet", Prefix: Internet, Via: gw}); err != nil {
		t.Fatal(err)
	}
	if err := add(Route{Name: "internet2", Prefix: Internet, Via: other}); err != nil {
		t.Fatalf("a second exit: %v", err)
	}
	if rs := l.Routes(); len(rs) != 3 || !rs[0].Exit() || rs[2].Exit() {
		t.Fatalf("%+v", rs)
	}

	set := func(domain string, servers ...string) error {
		d := DNS{Domain: domain}
		for _, s := range servers {
			d.Servers = append(d.Servers, netip.MustParseAddr(s))
		}
		e, err := l.SignSetDNS(admin, d)
		if err != nil {
			return err
		}
		return l.Append(e)
	}
	for _, bad := range []string{"", "Corp.example", "corp..example", "-corp.example", "../etc", "a/b", "corp.example.", "internal", l.Name() + ".internal", "x." + l.Name() + ".internal"} {
		if err := set(bad, "10.0.0.53"); err == nil {
			t.Errorf("accepted the domain %q", bad)
		}
	}
	for _, bad := range [][]string{{}, {"127.0.0.1"}, {"0.0.0.0"}, {"::1"}, {"10.0.0.1", "10.0.0.1"}, {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}} {
		if err := set("corp.example", bad...); err == nil {
			t.Errorf("accepted the servers %v", bad)
		}
	}
	if err := set("corp.example", "10.0.0.53"); err != nil {
		t.Fatal(err)
	}
	if err := set("corp.example", "10.0.0.54", "10.0.0.55"); err != nil {
		t.Fatalf("replacing: %v", err)
	}
	if err := set(".", "9.9.9.9"); err != nil {
		t.Fatal(err)
	}
	if ds := l.DNS(); len(ds) != 2 || ds[0].Domain != "." || len(ds[1].Servers) != 2 {
		t.Fatalf("%+v", ds)
	}
	e, err := l.SignRemoveDNS(admin, "corp.example")
	if err != nil || l.Append(e) != nil || len(l.DNS()) != 1 {
		t.Fatalf("removing: %v", err)
	}
	refuse(t, l, must[Signed](t)(l.SignRemoveDNS(admin, "corp.example")), "no DNS servers")
	// The log reads back the same, and tells the story.
	again, err := Load(l.ID(), l.Since(0))
	if err != nil || len(again.DNS()) != 1 {
		t.Fatalf("reloading: %v", err)
	}
	evs, err := History(l.ID(), l.Since(0))
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, e := range evs {
		texts = append(texts, e.Text)
	}
	for _, want := range []string{"Added the exit internet: internet traffic can leave through gw", "Set the DNS servers for corp.example to 10.0.0.54, 10.0.0.55", "Set the DNS servers for devices that use an exit to 9.9.9.9", "Removed the DNS servers for corp.example"} {
		if !slices.Contains(texts, want) {
			t.Errorf("history lacks %q in %q", want, texts)
		}
	}
}
