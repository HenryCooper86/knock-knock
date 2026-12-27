// Package oidc proves who is adding a device, using an OpenID Connect
// provider. The control server only carries the result: the device talks to
// the provider directly, and so does the admin's computer that verifies it.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"knock-knock/internal/trust"
)

const (
	signInTime = 10 * time.Minute
	maxReply   = 1 << 20
	// MaxToken is the largest ID token accepted.
	MaxToken = 16 << 10
)

var client = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || !trust.SecureURL(r.URL) {
			return errors.New("refused redirect")
		}
		return nil
	},
}

type metadata struct {
	Issuer string `json:"issuer"`
	Auth   string `json:"authorization_endpoint"`
	Token  string `json:"token_endpoint"`
	Keys   string `json:"jwks_uri"`
}

func fetch(req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
			Text  string `json:"error_description"`
		}
		json.Unmarshal(b, &e)
		return fmt.Errorf("%s replied %d %q %q", req.URL.Host, resp.StatusCode, e.Error, e.Text)
	}
	return json.Unmarshal(b, out)
}

func get(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	return fetch(req, out)
}

func discover(ctx context.Context, issuer string) (m metadata, err error) {
	if err := get(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &m); err != nil {
		return m, fmt.Errorf("contacting the sign-in provider: %w", err)
	}
	if m.Issuer != issuer {
		return m, fmt.Errorf("the provider calls itself %q, not %q", m.Issuer, issuer)
	}
	for _, s := range []string{m.Auth, m.Token, m.Keys} {
		if u, err := url.Parse(s); err != nil || u.Host == "" || !trust.SecureURL(u) {
			return m, errors.New("the provider has an insecure or missing address")
		}
	}
	return m, nil
}

// Check reports whether a provider can be reached and looks usable.
func Check(ctx context.Context, issuer string) error {
	_, err := discover(ctx, issuer)
	return err
}

// SignIn has a person sign in and returns the provider's signed statement
// about them, which includes nonce. open is given the address to visit. The
// answer comes back to a port on this computer, so a link sent to someone else
// is useless to the sender.
func SignIn(ctx context.Context, c trust.SignIn, nonce string, port int, open func(string)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, signInTime)
	defer cancel()
	m, err := discover(ctx, c.Issuer)
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", err
	}
	redirect := "http://" + ln.Addr().String() + "/callback"
	state, verifier := rand.Text(), rand.Text()+rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	u, err := url.Parse(m.Auth)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range map[string]string{
		"response_type": "code", "client_id": c.ClientID, "redirect_uri": redirect, "scope": "openid email",
		"state": state, "nonce": nonce, "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
		"prompt": "select_account",
	} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()

	type answer struct {
		code string
		err  error
	}
	got := make(chan answer, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		if r.URL.Path != "/callback" || subtle.ConstantTimeCompare([]byte(v.Get("state")), []byte(state)) != 1 {
			http.NotFound(w, r)
			return
		}
		a := answer{code: v.Get("code")}
		text := "You are signed in. Close this page and return to the terminal."
		if a.code == "" {
			a.err = fmt.Errorf("the provider refused: %q", v.Get("error"))
			text = "Signing in did not work. See the terminal."
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		fmt.Fprintf(w, "<!doctype html><title>knock-knock</title><p>%s</p>", html.EscapeString(text))
		select {
		case got <- a:
		default:
		}
	})}
	go srv.Serve(ln)
	defer func() {
		// Let the browser receive the page.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	open(u.String())
	var a answer
	select {
	case a = <-got:
	case <-ctx.Done():
		return "", errors.New("nobody signed in")
	}
	if a.err != nil {
		return "", a.err
	}

	form := url.Values{"grant_type": {"authorization_code"}, "code": {a.code}, "redirect_uri": {redirect}, "client_id": {c.ClientID}, "code_verifier": {verifier}}
	if c.ClientSecret != "" {
		form.Set("client_secret", c.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", m.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var t struct {
		ID string `json:"id_token"`
	}
	if err := fetch(req, &t); err != nil {
		return "", fmt.Errorf("finishing sign-in: %w", err)
	}
	// Notice problems here, where someone can act on them.
	if _, err := NewVerifier(c).Verify(ctx, t.ID, nonce); err != nil {
		return "", err
	}
	return t.ID, nil
}

// Verifier checks statements from one provider.
type Verifier struct {
	c       trust.SignIn
	mu      sync.Mutex
	keys    []key
	tried   time.Time
	problem error
}

// NewVerifier returns a Verifier. It contacts the provider when first used.
func NewVerifier(c trust.SignIn) *Verifier { return &Verifier{c: c} }

// For reports whether v checks statements for these settings.
func (v *Verifier) For(c trust.SignIn) bool { return v != nil && v.c == c }

// maxAge is how old a sign-in may be when an admin looks at it. A statement's
// own expiry is for sessions and is often a few minutes. This one is bound to a
// single device key, so its age matters little.
const maxAge = 24 * time.Hour

// Verify returns the email address a token proves for this nonce.
func (v *Verifier) Verify(ctx context.Context, token, nonce string) (email string, err error) {
	head, claims, signed, sig, err := split(token)
	if err != nil {
		return "", err
	}
	if err := v.checkSignature(ctx, head, signed, sig); err != nil {
		return "", err
	}
	now := time.Now()
	issued := time.Unix(claims.Issued, 0)
	switch {
	case claims.Issuer != v.c.Issuer:
		return "", errors.New("sign-in is from a different provider")
	case !claims.Audience.only(v.c.ClientID) || claims.Party != "" && claims.Party != v.c.ClientID:
		return "", errors.New("sign-in was for a different program")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1:
		return "", errors.New("sign-in was for a different device")
	case issued.After(now.Add(trust.MaxClockSkew)) || now.Sub(issued) > maxAge:
		return "", errors.New("sign-in is too old, or a clock is wrong")
	case !trust.ValidOwner(claims.Email):
		return "", errors.New("the provider did not give an email address")
	case !bool(claims.Verified):
		return "", errors.New("the provider has not verified this person's email address")
	}
	return claims.Email, nil
}
