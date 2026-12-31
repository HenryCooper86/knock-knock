// Package link encodes the knock:// links people pass around. They contain no
// characters that need shell quoting.
package link

import (
	"errors"
	"fmt"
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Link kinds.
const (
	Claim  = "claim"  // secret: takes ownership of a new server
	Invite = "invite" // secret: enrolls a device without approval
	Join   = "join"   // public: requests approval
	// Recover is secret and the most powerful of them: it holds an owner's
	// key, for a computer that takes over when the admin's own is lost.
	Recover = "recover"
)

// Link locates the servers and pins their keys.
type Link struct {
	Kind    string
	Servers []trust.Server // any of them will do
	Network trust.Hash     // all but Claim
	Secret  trust.Key      // claim code, or Ed25519 seed of the invite or owner key
	// SignIn is the log entry that says how people sign in, for Join. A new
	// device cannot tell whether the server gives it an outdated one.
	SignIn trust.Hash
}

func (l Link) String() string {
	var addrs, keys []string
	for _, s := range l.Servers {
		addrs, keys = append(addrs, s.Addr), append(keys, s.Key.String())
	}
	s := fmt.Sprintf("knock://%s/%s/%s", strings.Join(addrs, ","), l.Kind, strings.Join(keys, ","))
	if l.Kind != Claim {
		s += "/" + l.Network.String()
	}
	if l.Kind != Join {
		s += "/" + l.Secret.String()
	} else if l.SignIn != (trust.Hash{}) {
		s += "/" + l.SignIn.String()
	}
	return s
}

// Parse decodes a link. Errors never repeat the input, which may be secret.
func Parse(s string) (l Link, err error) {
	bad := errors.New("not a valid knock:// link; check that it was copied completely")
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "knock://")
	p := strings.Split(rest, "/")
	if !ok || len(p) < 4 {
		return l, bad
	}
	l.Kind = p[1]
	want := map[string]int{Claim: 4, Join: 4, Invite: 5, Recover: 5}[l.Kind]
	if l.Kind == Join && len(p) == 5 {
		want = 5
	}
	addrs, keys := strings.Split(p[0], ","), strings.Split(p[2], ",")
	if len(p) != want || len(addrs) != len(keys) || l.Kind == Claim && len(addrs) != 1 {
		return l, bad
	}
	for i, k := range keys {
		s := trust.Server{Addr: addrs[i]}
		if s.Key, err = trust.ParseKey(k); err != nil {
			return l, bad
		}
		l.Servers = append(l.Servers, s)
	}
	if trust.CheckServers(l.Servers) != nil {
		return l, bad
	}
	p = p[3:]
	if l.Kind != Claim {
		if l.Network, err = trust.ParseHash(p[0]); err != nil {
			return l, bad
		}
		p = p[1:]
	}
	if l.Kind != Join {
		if l.Secret, err = trust.ParseKey(p[0]); err != nil {
			return l, bad
		}
	} else if len(p) > 0 {
		if l.SignIn, err = trust.ParseHash(p[0]); err != nil {
			return l, bad
		}
	}
	return l, nil
}
