package oidc_test

import (
	"context"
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
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/oidc"
	"github.com/HenryCooper86/knock-knock/internal/oidc/oidctest"
	"github.com/HenryCooper86/knock-knock/internal/trust"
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
		if who, err := v.Verify(t.Context(), token, "nonce"); err != nil || who.Email != "alice@example.com" || who.Groups != nil {
			t.Errorf("%s: %+v %v", name, who, err)
		}
	}

	// The provider's groups are an offer, in the words a group has here. What
	// cannot be a group is left out, and a claim of another shape spoils nothing.
	for name, c := range map[string]struct {
		groups any
		want   []string
	}{
		"as they are":       {[]string{"staff", "it"}, []string{"staff", "it"}},
		"written as here":   {[]string{"Family_Members", " Guests ", "night shift"}, []string{"family-members", "guests", "night-shift"}},
		"not a group here":  {[]string{"staff", "", "-x", "a/b", "ünder", strings.Repeat("a", 64)}, []string{"staff"}},
		"repeated":          {[]string{"it", "IT", "it"}, []string{"it"}},
		"one, not a list":   {"staff", nil},
		"a list of numbers": {[]int{1, 2}, nil},
		"an object":         {m{"staff": true}, nil},
	} {
		who, err := v.Verify(t.Context(), p.Sign(with("groups", c.groups)), "nonce")
		if err != nil || who.Email != "alice@example.com" || !slices.Equal(who.Groups, c.want) {
			t.Errorf("groups %s: %+v %v, want %v", name, who, err, c.want)
		}
	}
	var many []string
	for i := range 40 {
		many = append(many, "g"+strconv.Itoa(i))
	}
	if who, err := v.Verify(t.Context(), p.Sign(with("groups", many)), "nonce"); err != nil || len(who.Groups) != trust.MaxOfferedGroups {
		t.Errorf("many groups: %d offered, %v", len(who.Groups), err)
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
		if who, err := v.Verify(t.Context(), c.token, c.nonce); err == nil || who.Email != "" || who.Groups != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %+v, %v; want an error with %q", name, who, err, c.want)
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
	// The program that asked hears that the browser is done with, once, and
	// only from the provider's own answer.
	var back atomic.Int64
	token, who, err := oidc.SignIn(t.Context(), p.Config, "nonce", oidc.Browser{Back: func() { back.Add(1) }, Open: func(u string) {
		go func() {
			a, _ := url.Parse(u)
			to := a.Query().Get("redirect_uri")
			// Another page or program cannot answer for the person.
			if code, _ := get(to + "?code=stolen&state=guess"); code != 404 || back.Load() != 0 {
				t.Errorf("accepted an answer with the wrong state: %d", code)
			}
			if code, body := get(u); code != 200 || !strings.Contains(body, "You are signed in. Close this page and return to the terminal.") {
				t.Errorf("%d %s", code, body)
			}
		}()
	}})
	if err != nil {
		t.Fatal(err)
	}
	if who.Email != p.Email || back.Load() != 1 {
		t.Errorf("signed in as %+v, and the browser was said to be done with %d times", who, back.Load())
	}
	if who, err := oidc.NewVerifier(p.Config).Verify(t.Context(), token, "nonce"); err != nil || who.Email != p.Email || who.Groups != nil {
		t.Errorf("%+v %v", who, err)
	}
	// A provider that does not say it knows groups is not asked for them: some
	// refuse a sign-in that asks for what they do not know.
	if asked := *p.Asked.Load(); asked != "openid email" {
		t.Errorf("asked a provider without groups for %q", asked)
	}

	// A refusal comes back too, and the page says where to read about it:
	// in an app, that is not a terminal.
	p.Refuse.Store(true)
	said := make(chan string, 1)
	if _, _, err := oidc.SignIn(t.Context(), p.Config, "nonce", oidc.Browser{Return: "the knock app", Back: func() { back.Add(1) }, Open: func(u string) {
		go func() { _, body := get(u); said <- body }()
	}}); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Errorf("refusal: %v", err)
	}
	if body := <-said; !strings.Contains(body, "Signing in did not work. See the knock app.") || back.Load() != 2 {
		t.Errorf("after a refusal the page said %q, and the browser was said to be done with %d times", body, back.Load())
	}
	wrong := p.Config
	wrong.Issuer += "/"
	if err := oidc.Check(t.Context(), wrong); err == nil {
		t.Error("accepted a provider with another name")
	}
}

// A provider that has groups is asked for them, and they come back with the
// person, for the admin to choose from.
func TestSignInBringsTheProvidersGroups(t *testing.T) {
	p := oidctest.New(t)
	p.Groups = []string{"staff", "night_shift"}
	token, _, err := oidc.SignIn(t.Context(), p.Config, "nonce", oidc.Browser{Open: func(u string) { go http.Get(u) }})
	if err != nil {
		t.Fatal(err)
	}
	who, err := oidc.NewVerifier(p.Config).Verify(t.Context(), token, "nonce")
	if err != nil || who.Email != p.Email || !slices.Equal(who.Groups, []string{"staff", "night-shift"}) {
		t.Errorf("%+v %v", who, err)
	}
	if asked := *p.Asked.Load(); asked != "openid email groups" {
		t.Errorf("asked for %q", asked)
	}
}

// A provider can know groups and still not tell them to this program. It
// says so, and the browser is sent to sign in once more without them: a
// sign-in that worked before groups were asked for goes on working.
func TestSignInAsksAgainWithoutGroups(t *testing.T) {
	p := oidctest.New(t)
	p.Groups = []string{"staff"}
	p.RefuseGroups.Store(true)
	token, _, err := oidc.SignIn(t.Context(), p.Config, "nonce", oidc.Browser{Open: func(u string) { go http.Get(u) }})
	if err != nil {
		t.Fatal(err)
	}
	if who, err := oidc.NewVerifier(p.Config).Verify(t.Context(), token, "nonce"); err != nil || who.Email != p.Email || who.Groups != nil {
		t.Errorf("%+v %v", who, err)
	}
	if asked := *p.Asked.Load(); asked != "openid email" {
		t.Errorf("signed in with %q", asked)
	}
	// Another refusal is not asked about twice.
	p.Refuse.Store(true)
	if _, _, err := oidc.SignIn(t.Context(), p.Config, "nonce", oidc.Browser{Open: func(u string) { go http.Get(u) }}); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Errorf("refusal: %v", err)
	}
}

// A provider that writes what is optional in a way of its own is still one to
// sign in with: only what it offers besides is not used.
func TestOddSettingsOfAProvider(t *testing.T) {
	p := oidctest.New(t)
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	defer s.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(m{"issuer": s.URL, "authorization_endpoint": p.Config.Issuer + "/auth", "token_endpoint": p.Config.Issuer + "/token", "jwks_uri": p.Config.Issuer + "/keys",
			"scopes_supported": "openid email groups", "device_authorization_endpoint": []string{"http://example.com/device"}})
	})
	c := trust.SignIn{Issuer: s.URL, ClientID: "x"}
	if err := oidc.Check(t.Context(), c); err != nil {
		t.Errorf("refused for what it need not have: %v", err)
	}
	c.ByCode = true
	if err := oidc.Check(t.Context(), c); err == nil {
		t.Error("an address for codes that cannot be read was taken for one")
	}
}

// A person signs in on another device by typing a code. The answer is still
// for one device's own request, and only where the admins allowed this way.
func TestSignInByCode(t *testing.T) {
	p := oidctest.New(t)
	p.Groups = []string{"staff"}
	c := p.Config
	if _, err := oidc.SignInByCode(t.Context(), c, "nonce", func(oidc.Code) { t.Error("showed a code that the settings do not allow") }); err == nil {
		t.Error("signed in by a code without the admins' leave")
	}
	c.ByCode = true
	if err := oidc.Check(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	typed := func(code oidc.Code) {
		if !strings.HasPrefix(code.Address, c.Issuer) || !strings.HasSuffix(code.Link, code.Code) || len(code.Code) != 8 {
			t.Errorf("shown: %+v", code)
		}
		if p.Type("not the code") {
			t.Error("another code was taken")
		}
		go func() {
			time.Sleep(1500 * time.Millisecond) // it has asked once by now, and was told to wait
			p.Type(code.Code)
		}()
	}
	token, err := oidc.SignInByCode(t.Context(), c, "nonce", typed)
	if err != nil {
		t.Fatal(err)
	}
	who, err := oidc.NewVerifier(c).Verify(t.Context(), token, "nonce")
	if err != nil || who.Email != p.Email || !slices.Equal(who.Groups, []string{"staff"}) {
		t.Errorf("%+v %v", who, err)
	}
	if _, err := oidc.NewVerifier(c).Verify(t.Context(), token, "another"); err == nil {
		t.Error("the statement counts for another device's request")
	}

	now := func(code oidc.Code) { p.Type(code.Code) }
	// A provider that does not tie its answer to the device is of no use.
	p.DropNonce.Store(true)
	if _, err := oidc.SignInByCode(t.Context(), c, "nonce", now); err == nil || !strings.Contains(err.Error(), "different device") {
		t.Errorf("a statement for no device in particular: %v", err)
	}
	p.DropNonce.Store(false)
	p.Refuse.Store(true)
	if _, err := oidc.SignInByCode(t.Context(), c, "nonce", now); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("refusal: %v", err)
	}
	p.Refuse.Store(false)
	// What stands in front of the provider restarts for a moment: it is asked again.
	p.Hiccups.Store(2)
	if _, err := oidc.SignInByCode(t.Context(), c, "nonce", now); err != nil {
		t.Errorf("after two answers that were not the provider's: %v", err)
	}
	if left := p.Hiccups.Load(); left >= 0 {
		t.Errorf("it was not asked while it was away: %d left", left)
	}
	// It knows groups and does not tell them to this program: the code is
	// asked for once more without them.
	p.RefuseGroups.Store(true)
	token, err = oidc.SignInByCode(t.Context(), c, "nonce", now)
	if who, _ := oidc.NewVerifier(c).Verify(t.Context(), token, "nonce"); err != nil || who.Email != p.Email || who.Groups != nil {
		t.Errorf("without the groups it may not have: %+v %v", who, err)
	}
	p.RefuseGroups.Store(false)
	// Nobody types it: it ends when the one who waits does.
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	if _, err := oidc.SignInByCode(ctx, c, "nonce", func(oidc.Code) {}); err == nil || !strings.Contains(err.Error(), "nobody signed in") {
		t.Errorf("nobody typed the code: %v", err)
	}
	p.NoCode.Store(true)
	if err := oidc.Check(t.Context(), c); err == nil || !strings.Contains(err.Error(), "by a code") {
		t.Errorf("a provider that cannot: %v", err)
	}
	if _, err := oidc.SignInByCode(t.Context(), c, "nonce", func(oidc.Code) { t.Error("showed a code") }); err == nil {
		t.Error("signed in by a code at a provider that has none")
	}
	plain := c
	plain.ByCode = false
	if err := oidc.Check(t.Context(), plain); err != nil {
		t.Errorf("a provider without codes is refused for signing in on the device: %v", err)
	}
}

// A provider that says to ask less often is asked less often.
func TestSignInByCodeSlowsDownWhenTold(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t)
	p.SlowDown.Store(true)
	c := p.Config
	c.ByCode = true
	began := time.Now()
	told := make(chan time.Time, 1)
	_, err := oidc.SignInByCode(t.Context(), c, "nonce", func(code oidc.Code) {
		go func() {
			for p.Slowed.Load() == 0 {
				time.Sleep(20 * time.Millisecond)
			}
			told <- time.Now()
			p.Type(code.Code)
		}()
	})
	// It asked every second, and now waits six before it asks again.
	if since := time.Since(<-told); err != nil || since < 5*time.Second || time.Since(began) < 7*time.Second {
		t.Errorf("signed in %v after it was told to ask less often, %v", since.Round(time.Millisecond), err)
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
	if err := oidc.Check(t.Context(), trust.SignIn{Issuer: s.URL, ClientID: "x"}); err == nil || !strings.Contains(err.Error(), "refused redirect") || reached {
		t.Errorf("%v, reached: %v", err, reached)
	}
}
