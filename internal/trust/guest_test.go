package trust

import (
	"net/netip"
	"testing"
	"time"
)

func TestGuest(t *testing.T) {
	l, owner := newNet(t)
	nas := add(t, l, owner, "nas", 1)
	now := time.Now()
	end := now.Add(48 * time.Hour).Truncate(time.Second)
	ssh := []Access{{Proto: TCP, From: 22, To: 22}}
	make := func(change func(*Invite)) (k []byte, i Invite) {
		key := NewSigningKey()
		i = Invite{Key: PublicKey(key), Uses: 1, Expires: now.Add(time.Hour).Unix(), DevicesExpire: end.Unix(), Guest: &Guest{To: nas, Allow: ssh}}
		change(&i)
		return key, i
	}
	for want, change := range map[string]func(*Invite){
		"does not exist":    func(i *Invite) { i.Guest = &Guest{To: Key{9}, Allow: ssh} },
		"for one device":    func(i *Invite) { i.Uses = 2 },
		"in no group":       func(i *Invite) { i.Groups = []string{"admins"} },
		"must expire":       func(i *Invite) { i.DevicesExpire = 0 },
		"within a year":     func(i *Invite) { i.DevicesExpire = now.Add(400 * 24 * time.Hour).Unix() },
		"1 to 200 services": func(i *Invite) { i.Guest = &Guest{To: nas} },
	} {
		_, i := make(change)
		refuse(t, l, must[Signed](t)(l.SignInvite(owner, i)), want)
	}
	// An enroller lets devices in. It does not open doors.
	enroller := addAdmin(t, l, owner, "desk", Enroller)
	_, i := make(func(*Invite) {})
	refuse(t, l, must[Signed](t)(l.SignInvite(enroller, i)), "takes a manager")

	k, i := make(func(*Invite) {})
	if err := l.Append(must[Signed](t)(l.SignInvite(owner, i))); err != nil {
		t.Fatal(err)
	}
	id := add(t, l, k, "visitor", 2)
	d, _ := l.Device(id)
	if d.Guest == nil || d.Guest.To != nas || !d.Expires.Equal(end) || len(d.Groups) != 0 {
		t.Fatalf("%+v", d)
	}
	// No rule selects a guest, not even one that names its key.
	for _, s := range []Subject{Everyone, {Device: id}, {Group: "admins"}} {
		if s.Matches(d) {
			t.Errorf("%v matches a guest", s)
		}
	}
	// It stays a guest: no groups, no network behind it, no staying for ever,
	// and nobody is a guest of a guest.
	refuse(t, l, must[Signed](t)(l.SignSetGroups(owner, id, []string{"admins"})), "cannot be in a group")
	refuse(t, l, must[Signed](t)(l.SignSetRoute(owner, Route{Name: "lan", Prefix: netip.MustParsePrefix("10.1.0.0/24"), Via: id})), "cannot lead to a network")
	refuse(t, l, must[Signed](t)(l.SignSetExpiry(owner, id, time.Time{})), "must expire")
	refuse(t, l, must[Signed](t)(l.SignSetExpiry(enroller, id, end.Add(time.Hour))), "takes a manager")
	_, i = make(func(i *Invite) { i.Guest = &Guest{To: id, Allow: ssh} })
	refuse(t, l, must[Signed](t)(l.SignInvite(owner, i)), "does not exist")
	if err := l.Append(must[Signed](t)(l.SignSetExpiry(owner, id, end.Add(time.Hour)))); err != nil {
		t.Fatal(err)
	}

	// Where two admins must agree on what can be opened, one cannot share,
	// an invite for a guest from before stops working, and letting a guest
	// stay longer takes two as well.
	early, i := make(func(*Invite) {})
	if err := l.Append(must[Signed](t)(l.SignInvite(owner, i))); err != nil {
		t.Fatal(err)
	}
	addAdmin(t, l, owner, "second", Owner)
	if err := l.Append(must[Signed](t)(l.SignTwoPerson(owner, []string{KindRules}))); err != nil {
		t.Fatal(err)
	}
	_, i = make(func(*Invite) {})
	refuse(t, l, must[Signed](t)(l.SignInvite(owner, i)), "needs two admins")
	_, req := join(t, l, "late", 3)
	refuse(t, l, must[Signed](t)(l.SignDevice(early, req)), "no longer works")
	if e := must[Signed](t)(l.SignSetExpiry(owner, id, end.Add(2*time.Hour))); !Proposed(e) {
		t.Error("one admin let a guest stay longer where the rules need two")
	}
	if e := must[Signed](t)(l.SignSetExpiry(owner, nas, end)); Proposed(e) {
		t.Error("an ordinary device's expiry became a change to the rules")
	}

	got := must[*Log](t)(Load(l.ID(), l.Since(0)))
	if d, _ := got.Device(id); d.Guest == nil || d.Guest.To != nas {
		t.Fatalf("replayed: %+v", d)
	}
	events := must[[]Event](t)(History(l.ID(), l.Since(0)))
	found := false
	for _, e := range events {
		found = found || e.Kind == "invite" && e.Text == "Made an invite for a guest, who may open tcp/22 on nas until "+day(end.Unix())
	}
	if !found {
		t.Errorf("history does not say who was let in: %+v", events)
	}
}
