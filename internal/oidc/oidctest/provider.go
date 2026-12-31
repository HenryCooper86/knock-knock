// Package oidctest is a small identity provider for tests.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Provider signs in anyone as Email, without asking.
type Provider struct {
	Config trust.SignIn
	Email  string
	// Groups are the groups it has that person in. It tells them only to a
	// program that asks, and says that it can only if there are any.
	Groups []string
	// NoCode makes it a provider that cannot sign people in by a code, and
	// DropNonce one that does so without tying the answer to a device.
	NoCode, DropNonce atomic.Bool
	SlowDown          atomic.Bool  // it tells a program that asks for the second time to ask less often
	Slowed            atomic.Int64 // how often it has said so
	// RefuseGroups makes it one that knows groups and does not tell them to
	// this program, and Hiccups is how many of the next questions about a
	// code are answered by something in front of it that is restarting.
	RefuseGroups atomic.Bool
	Hiccups      atomic.Int64
	Asked        atomic.Pointer[string] // the scope of the last sign-in
	RSA          *rsa.PrivateKey
	EC           *ecdsa.PrivateKey
	Refuse       atomic.Bool
	Hold         atomic.Pointer[chan struct{}] // delays keys until it closes
	Requests     atomic.Int64                  // for settings and keys

	t       testing.TB
	mu      sync.Mutex
	codes   map[string]url.Values
	waiting map[string]*byCode // by device code
}

type byCode struct {
	user         string
	asked        url.Values
	typed, polls int
}

var enc = base64.RawURLEncoding.EncodeToString

// New starts a provider on this computer.
func New(t testing.TB) *Provider {
	p := &Provider{Email: "alice@example.com", t: t, codes: map[string]url.Values{}, waiting: map[string]*byCode{}}
	var err error
	if p.RSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if p.EC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	p.Config = trust.SignIn{Issuer: s.URL, ClientID: "knock", ClientSecret: "not-a-secret"}
	reply := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		p.Requests.Add(1)
		m := map[string]any{"issuer": s.URL, "authorization_endpoint": s.URL + "/auth", "token_endpoint": s.URL + "/token", "jwks_uri": s.URL + "/keys"}
		if !p.NoCode.Load() {
			m["device_authorization_endpoint"] = s.URL + "/device"
		}
		if p.Groups != nil {
			m["scopes_supported"] = []string{"openid", "email", "groups"}
		}
		reply(w, m)
	})
	mux.HandleFunc("POST /device", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if p.NoCode.Load() || r.FormValue("client_id") != p.Config.ClientID {
			w.WriteHeader(http.StatusBadRequest)
			reply(w, map[string]string{"error": "unauthorized_client"})
			return
		}
		if p.refuses(r.FormValue("scope")) {
			w.WriteHeader(http.StatusBadRequest)
			reply(w, map[string]string{"error": "invalid_scope"})
			return
		}
		device, user := rand.Text(), rand.Text()[:8]
		p.mu.Lock()
		p.waiting[device] = &byCode{user: user, asked: r.PostForm}
		p.mu.Unlock()
		reply(w, map[string]any{"device_code": device, "user_code": user, "verification_uri": s.URL + "/type", "verification_uri_complete": s.URL + "/type?code=" + user, "expires_in": 600, "interval": 1})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		p.Requests.Add(1)
		if c := p.Hold.Load(); c != nil {
			<-*c
		}
		pt, _ := p.EC.PublicKey.Bytes()
		reply(w, map[string]any{"keys": []map[string]string{
			{"kty": "OKP", "kid": "unknown kind"},
			{"kty": "RSA", "kid": "rsa", "use": "sig", "n": enc(p.RSA.N.Bytes()), "e": enc(big.NewInt(int64(p.RSA.E)).Bytes())},
			{"kty": "EC", "kid": "ec", "crv": "P-256", "x": enc(pt[1:33]), "y": enc(pt[33:])},
		}})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		back := url.Values{"state": {q.Get("state")}}
		if p.Refuse.Load() {
			back.Set("error", "access_denied")
		} else if p.refuses(q.Get("scope")) {
			back.Set("error", "invalid_scope")
		} else {
			code := rand.Text()
			p.mu.Lock()
			p.codes[code] = q
			p.mu.Unlock()
			back.Set("code", code)
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("grant_type") == "urn:ietf:params:oauth:grant-type:device_code" {
			if p.Hiccups.Add(-1) >= 0 {
				http.Error(w, "<html>502 Bad Gateway</html>", http.StatusBadGateway)
				return
			}
			p.mu.Lock()
			c := p.waiting[r.FormValue("device_code")]
			problem := ""
			switch {
			case c == nil:
				problem = "expired_token"
			case c.typed == 0:
				if c.polls++; c.polls == 2 && p.SlowDown.Load() {
					problem = "slow_down"
					p.Slowed.Add(1)
				} else {
					problem = "authorization_pending"
				}
			case p.Refuse.Load():
				problem = "access_denied"
			}
			if c != nil && c.typed > 0 {
				delete(p.waiting, r.FormValue("device_code"))
			}
			p.mu.Unlock()
			if problem != "" {
				w.WriteHeader(http.StatusBadRequest)
				reply(w, map[string]string{"error": problem})
				return
			}
			nonce := c.asked.Get("nonce")
			if p.DropNonce.Load() {
				nonce = ""
			}
			reply(w, map[string]string{"id_token": p.Sign(p.asked(c.asked.Get("scope"), nonce))})
			return
		}
		p.mu.Lock()
		q, ok := p.codes[r.FormValue("code")]
		delete(p.codes, r.FormValue("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || q.Get("code_challenge") != enc(sum[:]) || q.Get("redirect_uri") != r.FormValue("redirect_uri") || r.FormValue("client_secret") != p.Config.ClientSecret {
			w.WriteHeader(http.StatusBadRequest)
			reply(w, map[string]string{"error": "invalid_grant"})
			return
		}
		reply(w, map[string]string{"id_token": p.Sign(p.asked(q.Get("scope"), q.Get("nonce")))})
	})
	return p
}

// asked are the claims for a sign-in that asked for scope.
func (p *Provider) asked(scope, nonce string) map[string]any {
	p.Asked.Store(&scope)
	c := p.Claims(nonce, p.Email)
	if slices.Contains(strings.Fields(scope), "groups") {
		c["groups"] = p.Groups
	}
	return c
}

func (p *Provider) refuses(scope string) bool {
	return p.RefuseGroups.Load() && slices.Contains(strings.Fields(scope), "groups")
}

// Codes are the codes that devices show and nobody has typed yet.
func (p *Provider) Codes() (out []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.waiting {
		if c.typed == 0 {
			out = append(out, c.user)
		}
	}
	return out
}

// Type is the person typing a code on another device, after signing in
// there. It reports whether a device waits for that code.
func (p *Provider) Type(code string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.waiting {
		if c.user == code {
			c.typed++
			return true
		}
	}
	return false
}

// Claims are what a well-behaved provider says.
func (p *Provider) Claims(nonce, email string) map[string]any {
	return map[string]any{"iss": p.Config.Issuer, "aud": p.Config.ClientID, "sub": "1", "nonce": nonce, "email": email, "email_verified": true,
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
}

func (p *Provider) sign(alg, kid string, claims map[string]any, f func(sum []byte) ([]byte, error)) string {
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	s := enc(h) + "." + enc(c)
	sum := sha256.Sum256([]byte(s))
	sig, err := f(sum[:])
	if err != nil {
		p.t.Error(err)
	}
	return s + "." + enc(sig)
}

// Sign makes an RS256 token.
func (p *Provider) Sign(claims map[string]any) string {
	return p.sign("RS256", "rsa", claims, func(sum []byte) ([]byte, error) { return rsa.SignPKCS1v15(rand.Reader, p.RSA, crypto.SHA256, sum) })
}

// SignEC makes an ES256 token.
func (p *Provider) SignEC(claims map[string]any) string {
	return p.sign("ES256", "ec", claims, func(sum []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, p.EC, sum)
		if err != nil {
			return nil, err
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...), nil
	})
}
