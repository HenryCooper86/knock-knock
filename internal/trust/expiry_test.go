package trust

import (
	"testing"
	"time"
)

func TestDeviceExpiry(t *testing.T) {
	l, admin := newNet(t)
	now := time.Now()
	end := now.Add(48 * time.Hour).Truncate(time.Second)

	// An invite fixes when its devices expire. Its holder cannot choose.
	k := NewSigningKey()
	bad := Invite{Key: PublicKey(k), Uses: 2, Expires: now.Add(time.Hour).Unix(), DevicesExpire: now.Add(time.Minute).Unix()}
	refuse(t, l, must[Signed](t)(l.SignInvite(admin, bad)), "after the invite")
	bad.DevicesExpire = end.Unix()
	if err := l.Append(must[Signed](t)(l.SignInvite(admin, bad))); err != nil {
		t.Fatal(err)
	}
	guest := add(t, l, k, "guest", 1)
	if d, _ := l.Device(guest); !d.Expires.Equal(end) || d.Expired(now) || !d.Expired(end) {
		t.Fatalf("%+v", d)
	}
	_, req := join(t, l, "greedy", 2)
	refuse(t, l, must[Signed](t)(l.signNext(k, payload{Device: &AddDevice{Request: req, IP: l.lastIP.Next(), Expires: end.Add(time.Hour).Unix()}})), "invalid expiry")

	// An admin can set one when admitting, and change or lift it later.
	id, req := join(t, l, "contractor", 3)
	refuse(t, l, must[Signed](t)(l.SignOwnedDevice(admin, req, "", now.Add(-time.Hour))), "invalid expiry")
	if err := l.Append(must[Signed](t)(l.SignOwnedDevice(admin, req, "", end))); err != nil {
		t.Fatal(err)
	}
	who := PublicKey(id)
	for _, by := range [][]byte{k, id, NewSigningKey()} {
		refuse(t, l, must[Signed](t)(l.SignSetExpiry(by, who, time.Time{})), "not an admin")
	}
	refuse(t, l, must[Signed](t)(l.SignSetExpiry(admin, who, now.Add(-time.Hour))), "later than the entry")
	refuse(t, l, must[Signed](t)(l.SignSetExpiry(admin, Key{7}, end)), "no such device")
	if !l.Passed(now, end) || l.Passed(end, end.Add(time.Hour)) || l.Passed(now, end.Add(-time.Second)) {
		t.Error("Passed does not see the expiry")
	}
	if err := l.Append(must[Signed](t)(l.SignSetExpiry(admin, who, time.Time{}))); err != nil {
		t.Fatal(err)
	}
	if d, _ := l.Device(who); !d.Expires.IsZero() || d.Expired(end.Add(time.Hour)) {
		t.Fatalf("still expires: %+v", d)
	}

	// Everyone who replays the log reaches the same answer, and can read it.
	got := must[*Log](t)(Load(l.ID(), l.Since(0)))
	if d, _ := got.Device(guest); !d.Expires.Equal(end) {
		t.Fatalf("replayed: %+v", d)
	}
	events := must[[]Event](t)(History(l.ID(), l.Since(0)))
	if e := events[len(events)-1]; e.Kind != "set_expiry" || e.About != "contractor" {
		t.Fatalf("%+v", e)
	}
}
