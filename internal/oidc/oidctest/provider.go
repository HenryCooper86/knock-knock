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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"knock-knock/internal/trust"
)

// Provider signs in anyone as Email, without asking.
type Provider struct {
	Config   trust.SignIn
	Email    string
	RSA      *rsa.PrivateKey
	EC       *ecdsa.PrivateKey
	Refuse   atomic.Bool
	Hold     atomic.Pointer[chan struct{}] // delays keys until it closes
	Requests atomic.Int64                  // for settings and keys

	t     testing.TB
	mu    sync.Mutex
	codes map[string]url.Values
}

var enc = base64.RawURLEncoding.EncodeToString

// New starts a provider on this computer.
func New(t testing.TB) *Provider {
	p := &Provider{Email: "alice@example.com", t: t, codes: map[string]url.Values{}}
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
		reply(w, map[string]string{"issuer": s.URL, "authorization_endpoint": s.URL + "/auth", "token_endpoint": s.URL + "/token", "jwks_uri": s.URL + "/keys"})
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
		reply(w, map[string]string{"id_token": p.Sign(p.Claims(q.Get("nonce"), p.Email))})
	})
	return p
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
