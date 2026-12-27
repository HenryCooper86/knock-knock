// Package link encodes the knock:// links people pass around. They contain no
// characters that need shell quoting.
package link

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"knock-knock/internal/trust"
)

// Link kinds.
const (
	Claim  = "claim"  // secret: takes ownership of a new server
	Invite = "invite" // secret: enrolls a device without approval
	Join   = "join"   // public: requests approval
)

// Link locates a server and pins its key.
type Link struct {
	Kind    string
	Addr    string // host:port
	Server  trust.Key
	Network trust.Hash // Invite and Join
	Secret  trust.Key  // claim code, or Ed25519 seed of the invite key
	// SignIn is the log entry that says how people sign in, for Join. A new
	// device cannot tell whether the server gives it an outdated one.
	SignIn trust.Hash
}

func (l Link) String() string {
	s := fmt.Sprintf("knock://%s/%s/%s", l.Addr, l.Kind, l.Server)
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
	l.Addr, l.Kind = p[0], p[1]
	want := map[string]int{Claim: 4, Join: 4, Invite: 5}[l.Kind]
	if l.Kind == Join && len(p) == 5 {
		want = 5
	}
	if host, port, e := net.SplitHostPort(l.Addr); e != nil || host == "" || port == "" || len(p) != want {
		return l, bad
	}
	if l.Server, err = trust.ParseKey(p[2]); err != nil {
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
