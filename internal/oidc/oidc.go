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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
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
	// What follows is used if it is there and can be read. A provider that
	// writes it in another way is still a provider to sign in with.
	Device text  `json:"device_authorization_endpoint"`
	Scopes names `json:"scopes_supported"`
}

// text is a string, or nothing if the provider sent something else.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = text(s)
	}
	return nil
}

// plainScope asks who signed in, and nothing else.
const plainScope = "openid email"

// scope is what a sign-in asks for: who it is, and their groups where the
// provider says it can tell. Some providers refuse a scope they do not know.
// One that knows groups may still not tell them to this program; it then
// answers invalid_scope, and the sign-in is asked for again with plainScope.
func (m metadata) scope() string {
	if slices.Contains(m.Scopes, "groups") {
		return plainScope + " groups"
	}
	return plainScope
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
	if u, err := url.Parse(string(m.Device)); err != nil || u.Host == "" || !trust.SecureURL(u) {
		m.Device = "" // it is not offered, or not in a way that can be used
	}
	return m, nil
}

// Check reports whether a provider can be reached and can do what the
// settings ask of it.
func Check(ctx context.Context, c trust.SignIn) error {
	m, err := discover(ctx, c.Issuer)
	if err == nil && c.ByCode && m.Device == "" {
		err = errors.New("this provider does not offer signing in by a code on another device")
	}
	return err
}

// Browser is where a person signs in, on the device that asks.
type Browser struct {
	// Port is where the answer returns to on this device. 0 is any free one.
	Port int
	// Open is given the address to visit.
	Open func(url string)
	// Back, if set, is called once the browser has brought the provider's
	// answer, before that is checked. The browser is not needed after it.
	Back func()
	// Return is where the person goes on from the page that ends the
	// sign-in: "the terminal" if it is empty.
	Return string
}

// SignIn has a person sign in and returns the provider's signed statement
// about them, which includes nonce, and who it names. The answer comes back
// to a port on this device, so a link sent to someone else is useless to the
// sender.
func SignIn(ctx context.Context, c trust.SignIn, nonce string, b Browser) (string, Person, error) {
	none := Person{}
	if b.Return == "" {
		b.Return = "the terminal"
	}
	ctx, cancel := context.WithTimeout(ctx, signInTime)
	defer cancel()
	m, err := discover(ctx, c.Issuer)
	if err != nil {
		return "", none, err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", b.Port))
	if err != nil {
		return "", none, err
	}
	redirect := "http://" + ln.Addr().String() + "/callback"
	state, verifier := rand.Text(), rand.Text()+rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	u, err := url.Parse(m.Auth)
	if err != nil {
		ln.Close()
		return "", none, err
	}
	q := u.Query()
	for k, v := range map[string]string{
		"response_type": "code", "client_id": c.ClientID, "redirect_uri": redirect, "scope": m.scope(),
		"state": state, "nonce": nonce, "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "code_challenge_method": "S256",
		"prompt": "select_account",
	} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	first := u.String()
	q.Set("scope", plainScope)
	u.RawQuery = q.Encode()
	plain := u.String()
	var again atomic.Bool

	type answer struct {
		code string
		err  error
	}
	got := make(chan answer, 1)
	var back sync.Once
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		if r.URL.Path != "/callback" || subtle.ConstantTimeCompare([]byte(v.Get("state")), []byte(state)) != 1 {
			http.NotFound(w, r)
			return
		}
		// The provider knows groups and does not tell them to this program:
		// the browser is sent back to sign in without them, once.
		if v.Get("error") == "invalid_scope" && first != plain && again.CompareAndSwap(false, true) {
			http.Redirect(w, r, plain, http.StatusFound)
			return
		}
		a := answer{code: v.Get("code")}
		text := "You are signed in. Close this page and return to " + b.Return + "."
		if a.code == "" {
			a.err = fmt.Errorf("the provider refused: %q", v.Get("error"))
			text = "Signing in did not work. See " + b.Return + "."
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		fmt.Fprintf(w, "<!doctype html><meta name=viewport content=\"width=device-width\"><title>knock-knock</title><p>%s</p>", html.EscapeString(text))
		select {
		case got <- a:
		default:
		}
		if b.Back != nil {
			back.Do(b.Back)
		}
	})}
	go srv.Serve(ln)
	defer func() {
		// Let the browser receive the page.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	b.Open(first)
	var a answer
	select {
	case a = <-got:
	case <-ctx.Done():
		return "", none, errors.New("nobody signed in")
	}
	if a.err != nil {
		return "", none, a.err
	}

	form := url.Values{"grant_type": {"authorization_code"}, "code": {a.code}, "redirect_uri": {redirect}, "client_id": {c.ClientID}, "code_verifier": {verifier}}
	if c.ClientSecret != "" {
		form.Set("client_secret", c.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", m.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", none, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var t struct {
		ID string `json:"id_token"`
	}
	if err := fetch(req, &t); err != nil {
		return "", none, fmt.Errorf("finishing sign-in: %w", err)
	}
	// Notice problems here, where someone can act on them.
	who, err := NewVerifier(c).Verify(ctx, t.ID, nonce)
	if err != nil {
		return "", none, err
	}
	return t.ID, who, nil
}

// Code is what a person needs to sign in on another device.
type Code struct {
	Address string // the page to open there
	Code    string // what to type on it
	Link    string // the same page with the code filled in, if the provider has one
}

// shown reports whether a provider's text can be printed and read aloud: it
// goes to a terminal, and a person types it.
func shown(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

// SignInByCode has a person sign in on another device and returns the
// provider's signed statement about them, which includes nonce. show is given
// the page to open there and the code to type. Unlike SignIn, the answer does
// not return to the device that asked: whoever types the code signs in for
// it. The settings must allow it.
func SignInByCode(ctx context.Context, c trust.SignIn, nonce string, show func(Code)) (string, error) {
	if !c.ByCode {
		return "", errors.New("this network does not let people sign in by a code")
	}
	ctx, cancel := context.WithTimeout(ctx, signInTime)
	defer cancel()
	m, err := discover(ctx, c.Issuer)
	if err != nil {
		return "", err
	}
	if m.Device == "" {
		return "", errors.New("the provider does not offer signing in by a code")
	}
	// post returns what the provider refused with, if it did. A refusal that
	// is no answer of the provider's own, such as a proxy's while it restarts,
	// is an error instead: it may be over in a moment.
	post := func(to string, form url.Values, out any) (string, error) {
		form.Set("client_id", c.ClientID)
		if c.ClientSecret != "" {
			form.Set("client_secret", c.ClientSecret)
		}
		req, err := http.NewRequestWithContext(ctx, "POST", to, strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
		if err != nil {
			return "", err
		}
		if resp.StatusCode != http.StatusOK {
			var e struct {
				Error string `json:"error"`
			}
			json.Unmarshal(b, &e)
			switch {
			case e.Error == "" && (resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests):
				return "", fmt.Errorf("%s replied %d", req.URL.Host, resp.StatusCode)
			case e.Error == "":
				e.Error = strconv.Itoa(resp.StatusCode)
			}
			return e.Error, nil
		}
		return "", json.Unmarshal(b, out)
	}

	var asked struct {
		Device   string `json:"device_code"`
		User     string `json:"user_code"`
		Address  string `json:"verification_uri"`
		Link     string `json:"verification_uri_complete"`
		Interval int    `json:"interval"`
	}
	refused, err := post(string(m.Device), url.Values{"scope": {m.scope()}, "nonce": {nonce}}, &asked)
	if err == nil && refused == "invalid_scope" && m.scope() != plainScope {
		refused, err = post(string(m.Device), url.Values{"scope": {plainScope}, "nonce": {nonce}}, &asked)
	}
	if err != nil {
		return "", fmt.Errorf("asking for a code: %w", err)
	} else if refused != "" {
		return "", fmt.Errorf("the provider gives this program no code to sign in with: %q", refused)
	}
	page := func(s string) bool {
		u, err := url.Parse(s)
		return err == nil && u.Host != "" && trust.SecureURL(u) && shown(s, 512)
	}
	if asked.Device == "" || !shown(asked.User, 32) || !page(asked.Address) {
		return "", errors.New("the provider's answer cannot be used to sign in by a code")
	}
	if !page(asked.Link) {
		asked.Link = ""
	}
	show(Code{Address: asked.Address, Code: asked.User, Link: asked.Link})

	// The provider says how often to ask. One that says nothing means five seconds.
	// One that says something absurd is not believed.
	wait := time.Duration(min(max(asked.Interval, 1), 60)) * time.Second
	if asked.Interval <= 0 {
		wait = 5 * time.Second
	}
	for {
		select {
		case <-ctx.Done():
			return "", errors.New("nobody signed in")
		case <-time.After(min(wait, time.Minute)):
		}
		var t struct {
			ID string `json:"id_token"`
		}
		refused, err := post(m.Token, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {asked.Device}}, &t)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return "", errors.New("nobody signed in")
			}
			continue // the provider may be away for a moment
		case refused == "authorization_pending":
			continue
		case refused == "slow_down":
			wait += 5 * time.Second
			continue
		case refused == "access_denied":
			return "", errors.New("the person at the other device refused")
		case refused == "expired_token":
			return "", errors.New("the code ran out before anyone typed it")
		case refused != "":
			return "", fmt.Errorf("the provider refused: %q", refused)
		}
		// The statement must be for this device's own request, or it is worth
		// nothing to the admin. A provider that leaves the nonce out fails here.
		if _, err := NewVerifier(c).Verify(ctx, t.ID, nonce); err != nil {
			return "", err
		}
		return t.ID, nil
	}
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

// Person is what a provider's statement says about who signed in.
type Person struct {
	Email string
	// Groups are the provider's groups for them that can be groups here. They
	// are an offer to the admin who lets the device in, and nothing more.
	Groups []string
}

// Verify returns who a token proves signed in, for this nonce.
func (v *Verifier) Verify(ctx context.Context, token, nonce string) (who Person, err error) {
	none := Person{}
	head, claims, signed, sig, err := split(token)
	if err != nil {
		return none, err
	}
	if err := v.checkSignature(ctx, head, signed, sig); err != nil {
		return none, err
	}
	now := time.Now()
	issued := time.Unix(claims.Issued, 0)
	switch {
	case claims.Issuer != v.c.Issuer:
		return none, errors.New("sign-in is from a different provider")
	case !claims.Audience.only(v.c.ClientID) || claims.Party != "" && claims.Party != v.c.ClientID:
		return none, errors.New("sign-in was for a different program")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1:
		return none, errors.New("sign-in was for a different device")
	case issued.After(now.Add(trust.MaxClockSkew)) || now.Sub(issued) > maxAge:
		return none, errors.New("sign-in is too old, or a clock is wrong")
	case !trust.ValidOwner(claims.Email):
		return none, errors.New("the provider did not give an email address")
	case !bool(claims.Verified):
		return none, errors.New("the provider has not verified this person's email address")
	}
	return Person{Email: claims.Email, Groups: trust.OfferedGroups(claims.Groups)}, nil
}
