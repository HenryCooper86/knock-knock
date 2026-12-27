package oidc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"knock-knock/internal/oidc"
	"knock-knock/internal/oidc/oidctest"
	"knock-knock/internal/trust"
)

var netipPrefix = netip.MustParsePrefix("100.80.0.0/16")

type m = map[string]any

func TestVerify(t *testing.T) {
	p := oidctest.New(t)
	other := oidctest.New(t)
	v := oidc.NewVerifier(p.Config)
	good := func() m { return p.Claims("nonce", "alice@example.com") }
	with := func(k string, x any) m {
		c := good()
		if x == nil {
			delete(c, k)
		} else {
			c[k] = x
		}
		return c
	}
	for name, token := range map[string]string{
		"RS256": p.Sign(good()), "ES256": p.SignEC(good()),
		"list with one audience": p.Sign(with("aud", []string{p.Config.ClientID})),
		"verified as text":       p.Sign(with("email_verified", "true")),
		"session part expired":   p.Sign(with("exp", time.Now().Add(-time.Hour).Unix())),
	} {
		if email, err := v.Verify(t.Context(), token, "nonce"); err != nil || email != "alice@example.com" {
			t.Errorf("%s: %q %v", name, email, err)
		}
	}

	// A token the server or a stranger might make up or pass on.
	enc := base64.RawURLEncoding.EncodeToString
	raw := func(head m, sign func([]byte) []byte) string {
		h, _ := json.Marshal(head)
		c, _ := json.Marshal(good())
		s := enc(h) + "." + enc(c)
		return s + "." + enc(sign([]byte(s)))
	}
	pub, _ := x509.MarshalPKIXPublicKey(&p.RSA.PublicKey)
	parts := strings.Split(p.Sign(good()), ".")
	changed, _ := json.Marshal(with("email", "mallory@example.com"))
	for name, c := range map[string]struct{ token, nonce, want string }{
		"no signature":          {raw(m{"alg": "none"}, func([]byte) []byte { return nil }), "nonce", "did not sign"},
		"public key as HMAC":    {raw(m{"alg": "HS256", "kid": "rsa"}, func(b []byte) []byte { h := hmac.New(sha256.New, pub); h.Write(b); return h.Sum(nil) }), "nonce", "did not sign"},
		"another provider":      {other.Sign(good()), "nonce", "did not sign"},
		"key inside the token":  {raw(m{"alg": "ES256", "kid": "x", "jwk": m{}}, strangerSign(t)), "nonce", "did not sign"},
		"changed email":         {parts[0] + "." + enc(changed) + "." + parts[2], "nonce", "did not sign"},
		"another issuer":        {p.Sign(with("iss", other.Config.Issuer)), "nonce", "different provider"},
		"another program":       {p.Sign(with("aud", "other")), "nonce", "different program"},
		"several programs":      {p.Sign(with("aud", []string{p.Config.ClientID, "other"})), "nonce", "different program"},
		"issued to another":     {p.Sign(with("azp", "other")), "nonce", "different program"},
		"another device":        {p.Sign(good()), "nonce2", "different device"},
		"no nonce":              {p.Sign(with("nonce", nil)), "", "different device"},
		"old":                   {p.Sign(with("iat", time.Now().Add(-25*time.Hour).Unix())), "nonce", "too old"},
		"future":                {p.Sign(with("iat", time.Now().Add(time.Hour).Unix())), "nonce", "too old"},
		"unverified":            {p.Sign(with("email_verified", false)), "nonce", "not verified"},
		"says nothing about it": {p.Sign(with("email_verified", nil)), "nonce", "not verified"},
		"no email":              {p.Sign(with("email", nil)), "nonce", "email address"},
		"lookalike letters":     {p.Sign(with("email", "аlice@example.com")), "nonce", "email address"},
		"hidden characters":     {p.Sign(with("email", "alice@example.com\u202e")), "nonce", "email address"},
		"critical extension":    {raw(m{"alg": "RS256", "crit": []string{"x"}}, func([]byte) []byte { return nil }), "nonce", "malformed"},
		"empty":                 {"", "nonce", "malformed"},
		"huge":                  {p.Sign(with("x", strings.Repeat("a", oidc.MaxToken))), "nonce", "malformed"},
	} {
		if email, err := v.Verify(t.Context(), c.token, c.nonce); err == nil || email != "" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %q, %v; want an error with %q", name, email, err, c.want)
		}
	}
	if n := p.Requests.Load(); n > 4 {
		t.Errorf("bad tokens caused %d requests to the provider", n)
	}
}

func strangerSign(t *testing.T) func([]byte) []byte {
	return func(b []byte) []byte {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
}

func TestWeakKeysAreIgnored(t *testing.T) {
	p := oidctest.New(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip("this Go version cannot make weak keys: ", err)
	}
	p.RSA = small
	if _, err := oidc.NewVerifier(p.Config).Verify(t.Context(), p.Sign(p.Claims("n", "a@b.c")), "n"); err == nil {
		t.Error("accepted a 1024-bit key")
	}
}

func TestSignIn(t *testing.T) {
	p := oidctest.New(t)
	get := func(u string) (int, string) {
		r, err := http.Get(u)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	token, err := oidc.SignIn(t.Context(), p.Config, "nonce", 0, func(u string) {
		go func() {
			a, _ := url.Parse(u)
			back := a.Query().Get("redirect_uri")
			// Another page or program cannot answer for the person.
			if code, _ := get(back + "?code=stolen&state=guess"); code != 404 {
				t.Errorf("accepted an answer with the wrong state: %d", code)
			}
			if code, body := get(u); code != 200 || !strings.Contains(body, "You are signed in") {
				t.Errorf("%d %s", code, body)
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	if email, err := oidc.NewVerifier(p.Config).Verify(t.Context(), token, "nonce"); err != nil || email != p.Email {
		t.Errorf("%q %v", email, err)
	}

	p.Refuse.Store(true)
	if _, err := oidc.SignIn(t.Context(), p.Config, "nonce", 0, func(u string) { go get(u) }); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Errorf("refusal: %v", err)
	}
	wrong := p.Config
	wrong.Issuer += "/"
	if err := oidc.Check(t.Context(), wrong.Issuer); err == nil {
		t.Error("accepted a provider with another name")
	}
}

func TestSettings(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://accounts.example.com": true, "https://id.example.com/realms/home": true, "http://127.0.0.1:9": true,
		"http://accounts.example.com": false, "http://localhost:9": false, "file:///etc/passwd": false, "https://u:p@example.com": false, "https://example.com/?x": false, "": false,
	} {
		admin := trust.NewSigningKey()
		l, err := trust.Create(admin, "home", netipPrefix)
		if err != nil {
			t.Fatal(err)
		}
		e, err := l.SignSignIn(admin, trust.SignIn{Issuer: issuer, ClientID: "x"})
		if err == nil {
			err = l.Append(e)
		}
		if (err == nil) != ok {
			t.Errorf("%q: %v", issuer, err)
		}
	}
	// A new device accepts only the entry its link names, not an outdated one or
	// one the server made up.
	admin, stranger := trust.NewSigningKey(), trust.NewSigningKey()
	l, _ := trust.Create(admin, "home", netipPrefix)
	x, _ := trust.Create(stranger, "home", netipPrefix)
	c := trust.SignIn{Issuer: "https://id.example.com", ClientID: "x"}
	old, _ := l.SignSignIn(admin, trust.SignIn{Issuer: "https://old.example.com", ClientID: "x"})
	forged, _ := x.SignSignIn(stranger, c)
	real, _ := l.SignSignIn(admin, c)
	id := trust.EntryHash(real)
	if got, err := trust.OpenSignIn(id, real); err != nil || got != c {
		t.Error(got, err)
	}
	for name, e := range map[string]trust.Signed{"old": old, "forged": forged, "none": {}} {
		if _, err := trust.OpenSignIn(id, e); err == nil {
			t.Errorf("accepted %s settings", name)
		}
	}
	other := l.Since(0)[0]
	if _, err := trust.OpenSignIn(trust.EntryHash(other), other); err == nil {
		t.Error("accepted an entry that is not about signing in")
	}
}

// A provider that sends this computer to an insecure address is refused.
func TestInsecureRedirect(t *testing.T) {
	reached := false
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	defer s.Close()
	mux.HandleFunc("/there", func(http.ResponseWriter, *http.Request) { reached = true })
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		// "localhost" is a name, which could lead anywhere.
		http.Redirect(w, r, strings.Replace(s.URL, "127.0.0.1", "localhost", 1)+"/there", http.StatusFound)
	})
	if err := oidc.Check(t.Context(), s.URL); err == nil || !strings.Contains(err.Error(), "refused redirect") || reached {
		t.Errorf("%v, reached: %v", err, reached)
	}
}
