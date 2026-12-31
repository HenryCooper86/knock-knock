package trust

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func newNet(t *testing.T) (*Log, ed25519.PrivateKey) {
	admin := NewSigningKey()
	return must[*Log](t)(Create(admin, "home", netip.MustParsePrefix("100.80.0.0/16"))), admin
}

func wgKey(b byte) (k Key) { k[0] = b; return }

func join(t *testing.T, l *Log, name string, wg byte) (ed25519.PrivateKey, Signed) {
	id := NewSigningKey()
	return id, must[Signed](t)(SignJoin(id, JoinRequest{Network: l.ID(), WireGuard: wgKey(wg), Name: name}))
}

func add(t *testing.T, l *Log, by ed25519.PrivateKey, name string, wg byte) Key {
	t.Helper()
	id, req := join(t, l, name, wg)
	if err := l.Append(must[Signed](t)(l.SignDevice(by, req))); err != nil {
		t.Fatal(err)
	}
	return PublicKey(id)
}

func invite(t *testing.T, l *Log, admin ed25519.PrivateKey, uses int) ed25519.PrivateKey {
	k := NewSigningKey()
	e := must[Signed](t)(l.SignInvite(admin, Invite{Key: PublicKey(k), Uses: uses, Expires: time.Now().Add(time.Hour).Unix()}))
	if err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	return k
}

// refuse checks e is rejected for the expected reason and leaves l untouched.
func refuse(t *testing.T, l *Log, e Signed, want string) {
	t.Helper()
	n, head, devs := l.Len(), l.head, len(l.devices)
	err := l.Append(e)
	if err == nil {
		t.Fatalf("accepted; want rejection for %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("rejected with %q; want %q", err, want)
	}
	if l.Len() != n || l.head != head || len(l.devices) != devs {
		t.Fatal("rejected entry changed the log")
	}
}

func TestReplay(t *testing.T) {
	l, admin := newNet(t)
	a := add(t, l, admin, "a", 1)
	b := add(t, l, invite(t, l, admin, 1), "b", 2)
	if err := l.Append(must[Signed](t)(l.SignRevokeDevice(admin, a))); err != nil {
		t.Fatal(err)
	}
	got := must[*Log](t)(Load(l.ID(), l.Since(0)))
	if d := got.Devices(); len(d) != 1 || d[0].Identity != b || d[0].IP.String() != "100.80.0.2" {
		t.Fatalf("devices = %+v", d)
	}
	if _, err := Load(Hash{1}, l.Since(0)); err == nil {
		t.Fatal("loaded under the wrong network ID")
	}
}

func TestOutsiderCannotSign(t *testing.T) {
	l, admin := newNet(t)
	member, req := join(t, l, "a", 1)
	if err := l.Append(must[Signed](t)(l.SignDevice(admin, req))); err != nil {
		t.Fatal(err)
	}
	_, victim := join(t, l, "b", 2)
	for name, k := range map[string]ed25519.PrivateKey{"stranger": NewSigningKey(), "member": member} {
		t.Run(name, func(t *testing.T) {
			refuse(t, l, must[Signed](t)(l.SignDevice(k, victim)), "neither an admin nor an invite")
			refuse(t, l, must[Signed](t)(l.SignInvite(k, Invite{Key: wgKey(9), Uses: 1, Expires: time.Now().Unix() + 99})), "not an admin")
			refuse(t, l, must[Signed](t)(l.SignRevokeDevice(k, PublicKey(member))), "not an admin")
		})
	}
}

func TestTampering(t *testing.T) {
	l, admin := newNet(t)
	_, req := join(t, l, "a", 1)
	e := must[Signed](t)(l.SignDevice(admin, req))

	bad := Signed{Payload: []byte(strings.Replace(string(e.Payload), "100.80.0.1", "100.80.0.9", 1)), Sig: e.Sig}
	refuse(t, l, bad, "bad signature")

	// A correctly signed entry with a feature this version lacks must stop the log.
	var m map[string]any
	if err := json.Unmarshal(e.Payload, &m); err != nil {
		t.Fatal(err)
	}
	m["future_rule"] = true
	refuse(t, l, must[Signed](t)(sign(domainEntry, admin, m)), "newer version")
	// Nobody else can make it look as if an update is needed.
	refuse(t, l, must[Signed](t)(sign(domainEntry, NewSigningKey(), m)), "unknown field")
	m["seq"] = 7
	refuse(t, l, must[Signed](t)(sign(domainEntry, admin, m)), "unknown field")

	// The admin's signature does not excuse a swapped join request.
	r2 := req
	r2.Payload = []byte(strings.Replace(string(req.Payload), `"a"`, `"z"`, 1))
	refuse(t, l, must[Signed](t)(l.SignDevice(admin, r2)), "bad signature")

	// A signature for one purpose is not valid for another.
	refuse(t, l, must[Signed](t)(sign(domainJoin, admin, json.RawMessage(e.Payload))), "bad signature")
}

func TestReplayedAndReorderedEntries(t *testing.T) {
	l, admin := newNet(t)
	_, req := join(t, l, "a", 1)
	e := must[Signed](t)(l.SignDevice(admin, req))
	if err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(e); !errors.Is(err, ErrConflict) {
		t.Fatalf("replayed entry: %v", err)
	}
	if _, err := Load(l.ID(), []Signed{l.entries[0], l.entries[0]}); err == nil {
		t.Fatal("second genesis accepted")
	}
}

func TestRevokedKeysNeverReturn(t *testing.T) {
	l, admin := newNet(t)
	_, req := join(t, l, "a", 1)
	r := must[JoinRequest](t)(OpenJoin(req, l.ID()))
	for _, sign := range []func() (Signed, error){
		func() (Signed, error) { return l.SignDevice(admin, req) },
		func() (Signed, error) { return l.SignRevokeDevice(admin, r.Identity) },
	} {
		if err := l.Append(must[Signed](t)(sign())); err != nil {
			t.Fatal(err)
		}
	}
	refuse(t, l, must[Signed](t)(l.SignDevice(admin, req)), "used before")
	_, sameWG := join(t, l, "b", 1)
	refuse(t, l, must[Signed](t)(l.SignDevice(admin, sameWG)), "used before")
	if id := add(t, l, admin, "a", 3); l.devices[id].IP.String() != "100.80.0.2" {
		t.Fatalf("reused the address: %v", l.devices[id].IP)
	}
}

// An address is a name that things outside this program go by. A device
// that is removed does not leave its address to the next one, however the
// others come and go, until the network has no address left that was never
// used.
func TestAnAddressIsNotHandedOn(t *testing.T) {
	admin := NewSigningKey()
	// A network this small has six addresses for devices.
	l := must[*Log](t)(Create(admin, "tiny", netip.MustParsePrefix("10.9.9.0/29")))
	had := map[netip.Addr]string{}
	join := func(name string, operator byte) Key {
		t.Helper()
		id := add(t, l, admin, name, operator)
		ip := l.devices[id].IP
		if was, used := had[ip]; used {
			t.Fatalf("%s got %v, which was %s's", name, ip, was)
		}
		had[ip] = name
		return id
	}
	leave := func(id Key) {
		t.Helper()
		if err := l.Append(must[Signed](t)(l.SignRevokeDevice(admin, id))); err != nil {
			t.Fatal(err)
		}
	}
	a, b := join("a", 1), join("b", 2)
	leave(a) // the first one goes: the loop would come back to its address
	c := join("c", 3)
	leave(b)
	leave(c)
	join("d", 4)
	join("e", 5)
	join("f", 6)
	if len(had) != 6 {
		t.Fatalf("%d addresses were used: %v", len(had), had)
	}
	// Now every address has had a device. The next one gets one that is
	// free, and not the one that was given out last.
	id := add(t, l, admin, "g", 7)
	if ip := l.devices[id].IP; had[ip] == "" || had[ip] == "f" {
		t.Fatalf("g got %v (%s's)", ip, had[ip])
	}
}

func TestInviteLimits(t *testing.T) {
	l, admin := newNet(t)
	once := invite(t, l, admin, 1)
	add(t, l, once, "a", 1)
	_, req := join(t, l, "b", 2)
	refuse(t, l, must[Signed](t)(l.SignDevice(once, req)), "used up")

	revoked := invite(t, l, admin, 5)
	if err := l.Append(must[Signed](t)(l.SignRevokeInvite(admin, PublicKey(revoked)))); err != nil {
		t.Fatal(err)
	}
	refuse(t, l, must[Signed](t)(l.SignDevice(revoked, req)), "revoked")

	late := invite(t, l, admin, 1)
	refuse(t, l, must[Signed](t)(sign(domainEntry, late, payload{
		Seq: uint64(l.Len()), Prev: l.head, Signer: PublicKey(late), Time: time.Now().Add(2 * time.Hour).Unix(),
		Device: &AddDevice{Request: req, IP: netip.MustParseAddr("100.80.0.9")},
	})), "expired")
	refuse(t, l, must[Signed](t)(l.SignInvite(late, Invite{Key: wgKey(9), Uses: 1, Expires: time.Now().Unix() + 99})), "not an admin")
}

func TestCollisions(t *testing.T) {
	l, admin := newNet(t)
	add(t, l, admin, "a", 1)
	_, sameName := join(t, l, "a", 2)
	refuse(t, l, must[Signed](t)(l.SignDevice(admin, sameName)), "is taken")
	_, req := join(t, l, "b", 2)
	for ip, want := range map[string]string{
		"100.80.0.1": "is taken", "100.80.0.0": "outside", "100.80.255.255": "outside", "10.0.0.1": "outside", "::1": "outside",
	} {
		refuse(t, l, must[Signed](t)(l.signNext(admin, payload{Device: &AddDevice{Request: req, IP: netip.MustParseAddr(ip)}})), want)
	}
	refuse(t, l, must[Signed](t)(l.signNext(admin, payload{Device: &AddDevice{Request: req}})), "outside")
}

func TestAddressesRunOutAndWrap(t *testing.T) {
	admin := NewSigningKey()
	l := must[*Log](t)(Create(admin, "tiny", netip.MustParsePrefix("10.0.0.0/29")))
	var ids []Key
	for i := range 6 {
		ids = append(ids, add(t, l, admin, "d"+string(rune('a'+i)), byte(i+1)))
	}
	_, req := join(t, l, "x", 99)
	if _, err := l.SignDevice(admin, req); err == nil {
		t.Fatal("assigned an address from a full range")
	}
	if err := l.Append(must[Signed](t)(l.SignRevokeDevice(admin, ids[1]))); err != nil {
		t.Fatal(err)
	}
	if id := add(t, l, admin, "y", 98); l.devices[id].IP.String() != "10.0.0.2" {
		t.Fatalf("got %v", l.devices[id].IP)
	}
	// When the only free address is the newest one, it is still usable.
	last := l.lastIP
	for id, d := range l.devices {
		if d.IP == last {
			if err := l.Append(must[Signed](t)(l.SignRevokeDevice(admin, id))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if id := add(t, l, admin, "z", 97); l.devices[id].IP != last {
		t.Fatalf("got %v, want %v", l.devices[id].IP, last)
	}
}

func TestCrossNetworkRequest(t *testing.T) {
	l1, _ := newNet(t)
	l2, admin2 := newNet(t)
	_, req := join(t, l1, "a", 1)
	refuse(t, l2, must[Signed](t)(l2.SignDevice(admin2, req)), "different network")
}

func TestAnnouncement(t *testing.T) {
	l, _ := newNet(t)
	k := NewSigningKey()
	ok := must[Signed](t)(SignAnnouncement(k, Announcement{Network: l.ID(), Time: time.Now().UnixMilli()}))
	if _, err := OpenAnnouncement(ok, l.ID()); err != nil {
		t.Fatal(err)
	}
	future := must[Signed](t)(SignAnnouncement(k, Announcement{Network: l.ID(), Time: time.Now().Add(time.Hour).UnixMilli()}))
	forged := must[Signed](t)(sign(domainAnnounce, NewSigningKey(), Announcement{Network: l.ID(), Identity: PublicKey(k)}))
	for _, s := range []Signed{future, forged} {
		if _, err := OpenAnnouncement(s, l.ID()); err == nil {
			t.Fatal("accepted a bad announcement")
		}
	}
}

func TestFingerprint(t *testing.T) {
	l, _ := newNet(t)
	_, a := join(t, l, "a", 1)
	_, b := join(t, l, "a", 1)
	f := JoinFingerprint(a)
	if f == JoinFingerprint(b) || NormalizeFingerprint(strings.ToLower(strings.ReplaceAll(f, "-", " "))) != f {
		t.Fatal("fingerprint")
	}
}

func TestVersionsAndNeeds(t *testing.T) {
	for _, c := range []struct {
		have, want string
		ok         bool
	}{
		{"1.2.3", "1.2.3", true}, {"1.2.3", "1.2", true}, {"1.2", "1.2.1", false}, {"1.10", "1.9", true}, {"2", "1.99.99", true},
		{"6.8.0-45-generic", "6.8", true}, {"0.4.0-rc1", "0.4", true}, {"0.3.9", "0.4", false},
		{"", "1", false}, {"abc", "1", false}, {"1..2", "1", false}, {"1", "", false}, {"-1", "0", false}, {"99999999999", "1", false},
	} {
		if got := AtLeast(c.have, c.want); got != c.ok {
			t.Errorf("AtLeast(%q, %q) = %v", c.have, c.want, got)
		}
	}
	need := Need{Knock: "0.4", Systems: []string{"macos", "linux"}, Least: []Least{{"macos", "14"}, {"linux", "6.1"}}}
	for _, c := range []struct {
		r     Report
		unmet int
	}{
		{Report{"macos", "15.3.1", "0.4.0"}, 0},
		{Report{"linux", "6.8.0-45-generic", "1.0"}, 0},
		{Report{"macos", "13.6", "0.4"}, 1},
		{Report{"linux", "5.15.0", "0.3"}, 2},
		{Report{"windows", "11", "0.4"}, 1},
		// One that says nothing fails everything it could be asked.
		{Report{}, 4},
		{Report{System: "linux"}, 2},
	} {
		if got := need.Unmet(c.r); len(got) != c.unmet {
			t.Errorf("%+v: unmet %q", c.r, got)
		}
	}
	for _, bad := range []Need{{}, {Knock: "new"}, {Systems: []string{"beos"}}, {Least: []Least{{"macos", "x"}}}, {Least: []Least{{"amiga", "1"}}}, {Knock: "1", Who: Subject{Route: "office"}}} {
		if err := (&Policy{Rules: []Rule{}, Needs: []Need{bad}}).Check(); err == nil {
			t.Errorf("accepted the requirement %+v", bad)
		}
	}
	if err := (&Policy{Rules: []Rule{}, Needs: []Need{need}}).Check(); err != nil {
		t.Error(err)
	}
}

func TestAnnouncementCarriesAReport(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	network := Hash{1}
	say := func(r Report) error {
		s, err := SignAnnouncement(priv, Announcement{Network: network, Time: 1, Report: r})
		if err != nil {
			t.Fatal(err)
		}
		a, err := OpenAnnouncement(s, network)
		if err == nil && a.Report != r {
			t.Fatalf("said %+v, heard %+v", r, a.Report)
		}
		return err
	}
	for _, r := range []Report{{}, {"linux", "6.8.0-45-generic", "0.1.0"}, {"macos", "15.3.1", "1.2.3-rc1+build_5"}} {
		if err := say(r); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	// What a device says is shown to admins and printed, so it is plain and short.
	for _, r := range []Report{{System: "Linux"}, {System: "my own"}, {Release: "6.8 <b>"}, {Knock: "1.0\n"}, {Knock: strings.Repeat("1", 33)}, {Release: "１４"}} {
		if say(r) == nil {
			t.Errorf("accepted the report %+v", r)
		}
	}
}

// What became of an entry is read from the log and from nothing else.
func TestFateOfAnEntry(t *testing.T) {
	l, admin := newNet(t)
	is := func(e Signed, want Fate) {
		t.Helper()
		if got := l.FateOf(e); got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
	}
	a := must[Signed](t)(l.SignTwoPerson(admin, nil))
	b := must[Signed](t)(l.SignSetDNS(admin, DNS{Domain: "corp.example", Servers: []netip.Addr{netip.MustParseAddr("192.168.1.53")}}))
	is(a, Open)
	is(b, Open)
	if words := l.InWords(b); words != "Set the DNS servers for corp.example to 192.168.1.53" {
		t.Error(words)
	}
	forged := b
	forged.Sig = a.Sig
	is(forged, Apart)

	if err := l.Append(b); err != nil {
		t.Fatal(err)
	}
	is(a, Lost)
	is(b, Made)
	if words := l.InWords(b); words != "Set the DNS servers for corp.example to 192.168.1.53" {
		t.Error(words)
	}
	// One that follows an entry this log does not have.
	other, err := Load(l.ID(), l.Since(0))
	if err != nil {
		t.Fatal(err)
	}
	c := must[Signed](t)(other.SignRemoveDNS(admin, "corp.example"))
	if err := other.Append(c); err != nil {
		t.Fatal(err)
	}
	is(must[Signed](t)(other.SignTwoPerson(admin, nil)), Apart)

	// The same change in the same place, whenever it was signed.
	var p payload
	if err := decodeStrict(c.Payload, &p); err != nil {
		t.Fatal(err)
	}
	p.Time += 60
	if later := must[Signed](t)(sign(domainEntry, admin, p)); !SameChange(c, later) || EntryHash(c) == EntryHash(later) {
		t.Error("the same change at another time")
	}
	if SameChange(a, b) || SameChange(b, c) {
		t.Error("different changes")
	}
}
