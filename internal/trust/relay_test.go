package trust

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestRelays(t *testing.T) {
	l, owner := newNet(t)
	manager := addAdmin(t, l, owner, "sam", Manager)
	enroller := addAdmin(t, l, owner, "desk", Enroller)
	box, laptop := add(t, l, owner, "box", 1), add(t, l, owner, "laptop", 2)
	if l.IsRelay(box) || len(l.Relays()) != 0 {
		t.Fatal("a relay before anyone made one")
	}

	// Who may: a manager, as for networks behind devices. Not an enroller,
	// not the device itself, not a stranger.
	refuse(t, l, must[Signed](t)(l.SignSetRelay(enroller, box, true)), "takes a manager")
	refuse(t, l, must[Signed](t)(l.SignSetRelay(NewSigningKey(), box, true)), "not an admin")
	// What: a device there is, that is not one already, or is one.
	refuse(t, l, must[Signed](t)(l.SignSetRelay(manager, Key{9}, true)), "no such device")
	refuse(t, l, must[Signed](t)(l.SignSetRelay(manager, box, false)), "is not a relay")
	if err := l.Append(must[Signed](t)(l.SignSetRelay(manager, box, true))); err != nil {
		t.Fatal(err)
	}
	refuse(t, l, must[Signed](t)(l.SignSetRelay(manager, box, true)), "a relay already")
	if !l.IsRelay(box) || l.IsRelay(laptop) || len(l.Relays()) != 1 || l.Relays()[0].Name != "box" {
		t.Fatalf("relays: %+v", l.Relays())
	}
	if err := l.CheckRelay(SetRelay{Device: laptop, On: true}); err != nil {
		t.Fatal(err)
	}

	// The log says it in words, and a log read again says the same.
	events, err := History(l.ID(), l.Since(0))
	if err != nil {
		t.Fatal(err)
	}
	if last := events[len(events)-1]; last.Kind != "set_relay" || last.About != "box" || !strings.Contains(last.Text, "Made box a relay") {
		t.Fatalf("history: %+v", last)
	}
	again := must[*Log](t)(Load(l.ID(), l.Since(0)))
	if !again.IsRelay(box) {
		t.Fatal("a log that was read again has no relay")
	}

	// Taken away, and gone with its device.
	if err := l.Append(must[Signed](t)(l.SignSetRelay(owner, box, false))); err != nil {
		t.Fatal(err)
	}
	if l.IsRelay(box) {
		t.Fatal("still a relay")
	}
	for _, k := range []Key{box, laptop} {
		if err := l.Append(must[Signed](t)(l.SignSetRelay(owner, k, true))); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Append(must[Signed](t)(l.SignRevokeDevice(owner, box))); err != nil {
		t.Fatal(err)
	}
	if l.IsRelay(box) || len(l.Relays()) != 1 || l.Relays()[0].Name != "laptop" {
		t.Fatalf("after its device was removed: %+v", l.Relays())
	}
}

func TestRelayLimits(t *testing.T) {
	l, owner := newNet(t)
	for i := range MaxRelays {
		k := add(t, l, owner, "d"+string(rune('a'+i)), byte(i+1))
		if err := l.Append(must[Signed](t)(l.SignSetRelay(owner, k, true))); err != nil {
			t.Fatal(err)
		}
	}
	one := add(t, l, owner, "more", 100)
	refuse(t, l, must[Signed](t)(l.SignSetRelay(owner, one, true)), "that is the most")

	// A guest is from outside, and carries nothing for this network.
	nas := add(t, l, owner, "nas", 101)
	key := NewSigningKey()
	end := time.Now().Add(48 * time.Hour)
	inv := Invite{Key: PublicKey(key), Uses: 1, Expires: time.Now().Add(time.Hour).Unix(), DevicesExpire: end.Unix(), Guest: &Guest{To: nas, Allow: []Access{{Proto: TCP, From: 22, To: 22}}}}
	if err := l.Append(must[Signed](t)(l.SignInvite(owner, inv))); err != nil {
		t.Fatal(err)
	}
	guest := add(t, l, ed25519.PrivateKey(key), "visitor", 102)
	if err := l.Append(must[Signed](t)(l.SignSetRelay(owner, l.Relays()[0].Identity, false))); err != nil {
		t.Fatal(err)
	}
	refuse(t, l, must[Signed](t)(l.SignSetRelay(owner, guest, true)), "a guest cannot be a relay")
}

// Where the network asks two admins for changes to networks, a relay is one:
// it decides where everyone's packets may pass.
func TestARelayTakesTwoAdminsWhereNetworksDo(t *testing.T) {
	l, owner := newNet(t)
	second := addAdmin(t, l, owner, "sam", Manager)
	box := add(t, l, owner, "box", 1)
	if err := l.Append(must[Signed](t)(l.SignTwoPerson(owner, []string{KindNetworks}))); err != nil {
		t.Fatal(err)
	}
	e := must[Signed](t)(l.SignSetRelay(owner, box, true))
	if !Proposed(e) {
		t.Fatal("one admin made a relay alone")
	}
	if err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	if l.IsRelay(box) || len(l.Proposals()) != 1 || !strings.Contains(l.Describe(l.Proposals()[0]), "Made box a relay") {
		t.Fatalf("%+v", l.Proposals())
	}
	if err := l.Append(must[Signed](t)(l.SignApprove(second, EntryHash(e)))); err != nil {
		t.Fatal(err)
	}
	if !l.IsRelay(box) {
		t.Fatal("approved, and no relay")
	}
}

// A knock from before relays stops at the entry, and says why.
func TestAnOlderKnockStopsAtARelay(t *testing.T) {
	l, owner := newNet(t)
	box := add(t, l, owner, "box", 1)
	e := must[Signed](t)(l.SignSetRelay(owner, box, true))
	// What an older knock does with a body it does not know.
	var old struct {
		Seq    uint64 `json:"seq"`
		Prev   Hash   `json:"prev"`
		Time   int64  `json:"time"`
		Signer Key    `json:"signer"`
	}
	if err := decodeStrict(e.Payload, &old); err == nil {
		t.Fatal("an entry that an older knock would read as nothing at all")
	}
	if !l.newer(e) {
		t.Fatal("not recognised as an admin's entry from a newer knock")
	}
}
