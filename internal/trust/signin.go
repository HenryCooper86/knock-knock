package trust

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// SignIn is the identity provider people can use to show who they are when
// they add a device.
type SignIn struct {
	Issuer   string `json:"issuer"` // empty turns signing in off
	ClientID string `json:"client_id"`
	// ClientSecret is required by some providers even for programs that cannot
	// keep one. Every device can read it, so it must not protect anything.
	ClientSecret string `json:"client_secret,omitempty"`
}

func (s SignIn) check() error {
	if s == (SignIn{}) {
		return nil
	}
	u, err := url.Parse(s.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !SecureURL(u) {
		return errors.New("the sign-in provider must be an https:// address")
	}
	if s.ClientID == "" || len(s.Issuer)+len(s.ClientID)+len(s.ClientSecret) > 2048 {
		return errors.New("invalid client ID")
	}
	return nil
}

// SecureURL reports whether u is HTTPS, or stays on this computer.
func SecureURL(u *url.URL) bool {
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && err == nil && ip.IsLoopback()
}

// OpenSignIn reads the settings in entry for a device that has no log yet. The
// device knows from its link which entry the admin meant.
func OpenSignIn(id Hash, entry Signed) (SignIn, error) {
	var p payload
	if EntryHash(entry) != id {
		return SignIn{}, errors.New("the server sent other sign-in settings than the link names")
	}
	if err := decodeStrict(entry.Payload, &p); err != nil {
		return SignIn{}, err
	}
	if p.SignIn == nil || p.bodies() != 1 {
		return SignIn{}, errors.New("this link does not name sign-in settings")
	}
	return *p.SignIn, p.SignIn.check()
}

// SignIn returns the current provider, if any, and the entry that set it.
func (l *Log) SignIn() (SignIn, Signed) { return l.signIn, l.signInEntry }

// ValidOwner reports whether s can be shown as a verified email address.
func ValidOwner(s string) bool {
	at := strings.LastIndexByte(s, '@')
	return at > 0 && at < len(s)-1 && len(s) <= 254 && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

// JoinNonce ties a sign-in to one join request. The provider signs it, so the
// result is worthless for any other device.
func JoinNonce(req Signed) string {
	sum := sha256.Sum256(append([]byte(domainSignIn), req.Payload...))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
