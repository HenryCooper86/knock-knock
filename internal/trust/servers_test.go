package trust

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// Each thing that an unknown server has to show is needed.
func TestIntroduces(t *testing.T) {
	admin, kit, stranger := NewSigningKey(), NewSigningKey(), NewSigningKey()
	l := must[*Log](t)(Create(admin, "home", netip.MustParsePrefix("100.80.0.0/16"), PublicKey(kit)))
	genesis := l.Since(0)[0]
	at := Server{Addr: "192.0.2.1:7777", Key: Key{3}}
	list := []Server{at, {Addr: "192.0.2.2:7777", Key: Key{4}}}
	sign := func(on *Log, by ed25519.PrivateKey) Signed { return must[Signed](t)(on.SignServers(by, list)) }
	refused := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Error(what, "was accepted")
		}
	}

	good := sign(l, kit)
	if got, err := l.Introduces(genesis, good, at); err != nil || !slices.Equal(got, list) {
		t.Fatal(got, err)
	}
	_, err := l.Introduces(genesis, good, Server{at.Addr, Key{5}})
	refused("a key that is not on the list", err)
	_, err = l.Introduces(genesis, good, Server{at.Addr, list[1].Key})
	refused("another server's key at this address", err)
	if e := new(Elsewhere); !errors.As(err, &e) || e.Server != list[1] || e.Old {
		t.Error("the address that was signed for:", err)
	}
	_, err = l.Introduces(genesis, sign(l, stranger), at)
	refused("a list from a stranger", err)
	other := must[*Log](t)(Create(admin, "home", netip.MustParsePrefix("100.80.0.0/16")))
	_, err = l.Introduces(other.Since(0)[0], sign(other, admin), at)
	refused("the same admin's other network", err)
	_, err = l.Introduces(genesis, genesis, at)
	refused("an entry without a list", err)
	broken := good
	broken.Sig = append([]byte{}, good.Sig...)
	broken.Sig[0] ^= 1
	_, err = l.Introduces(genesis, broken, at)
	refused("a list with a broken signature", err)

	// The device has more than the list was signed on.
	if err := l.Append(must[Signed](t)(l.SignRemoveAdmin(admin, PublicKey(kit)))); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Introduces(genesis, good, at); !errors.Is(err, ErrKnown) {
		t.Error("an old list:", err)
	}
	_, err = l.Introduces(genesis, good, Server{at.Addr, list[1].Key})
	if e := new(Elsewhere); !errors.As(err, &e) || !e.Old {
		t.Error("an old list with another address:", err)
	}
	_, err = l.Introduces(genesis, sign(l, kit), at)
	refused("a list from a founder who was removed", err)
	_, err = l.Introduces(genesis, sign(l, kit), Server{at.Addr, list[1].Key})
	if e := new(Elsewhere); !errors.As(err, &e) || !e.Old {
		t.Error("a list from a founder who was removed, with another address:", err)
	}
	if _, err := l.Introduces(genesis, sign(l, admin), at); err != nil {
		t.Error("the owner who is left:", err)
	}
}

// Who hears the question can neither read the network's ID from it nor pass it on.
func TestQuestion(t *testing.T) {
	a, b := Question(Hash{1}, Key{1}), Question(Hash{1}, Key{2})
	if a == b || a == Question(Hash{2}, Key{1}) || a != Question(Hash{1}, Key{1}) {
		t.Fatal("the question does not depend on network and server alone")
	}
}
