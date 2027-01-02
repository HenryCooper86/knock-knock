package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/oidc"
	"github.com/HenryCooper86/knock-knock/internal/oidc/oidctest"
	"github.com/HenryCooper86/knock-knock/internal/server"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// testNet is a real server with an admin on this computer.
type testNet struct {
	*testing.T
	link link.Link
	dash *dash
	// server is the honest server's side of every request.
	server http.Handler
	// lie may answer a request in the server's place. It reports whether it did.
	lie atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
	gone
}

// gone makes a server refuse every connection, like one that is lost. Before
// that, seen is told that somebody looked.
type gone struct {
	atomic.Bool
	seen func()
}

func (g *gone) unlessGone(*tls.ClientHelloInfo) (*tls.Config, error) {
	if g.seen != nil {
		g.seen()
	}
	if g.Load() {
		return nil, errors.New("this server is gone")
	}
	return nil, nil // as it is set up
}

// newTestNet creates a network. More arguments go to 'knk create'.
func newTestNet(t *testing.T, flags ...string) *testNet {
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	s, err := server.Open(server.Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond})
	n := &testNet{T: t, dash: &dash{host: "127.0.0.1:1", token: "TOKEN"}}
	n.ok(err)
	t.Cleanup(func() { s.Close() })
	key := trust.NewSigningKey()
	cfg, err := transport.ServerConfig(key)
	n.ok(err)
	n.server = s.Handler()
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lie := n.lie.Load(); lie == nil || !(*lie)(w, r) {
			n.server.ServeHTTP(w, r)
		}
	}))
	cfg.GetConfigForClient = n.unlessGone
	h.TLS = cfg
	h.StartTLS()
	t.Cleanup(h.Close)
	code, _ := s.ClaimCode()
	addr := h.Listener.Addr().String()
	n.ok(dispatch(t.Context(), "create", append(flags, link.Link{Kind: link.Claim, Servers: []trust.Server{{Addr: addr, Key: trust.PublicKey(key)}}, Secret: code}.String())))
	n.relink()
	return n
}

// newServer starts a server that nobody has claimed, as knock-server does,
// and returns its claim link. Two of these vote for each other within a
// heartbeat, so it is longer than for a server that is alone.
func newServer(t *testing.T) link.Link {
	t.Helper()
	s, err := server.Open(server.Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		stop()
		<-done
		s.Close()
	})
	code, _ := s.ClaimCode()
	return link.Link{Kind: link.Claim, Servers: []trust.Server{{Addr: ln.Addr().String(), Key: s.Key()}}, Secret: code}
}

// relink gets a new join link, as an admin does after changing how to sign in.
func (n *testNet) relink() {
	n.Helper()
	s, err := open(n.Context())
	n.ok(err)
	n.link = s.link(link.Join, trust.Key{})
}

func (n *testNet) ok(err error) {
	n.Helper()
	if err != nil {
		n.Fatal(err)
	}
}

// call uses the dashboard as the page does.
func (n *testNet) call(path string, in, out any) string {
	n.Helper()
	b, _ := json.Marshal(in)
	r := httptest.NewRequest("POST", "http://127.0.0.1:1/api/"+path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer TOKEN")
	w := httptest.NewRecorder()
	n.dash.handler().ServeHTTP(w, r)
	if w.Code != 200 {
		var e struct{ Error string }
		n.ok(json.Unmarshal(w.Body.Bytes(), &e))
		return e.Error
	}
	if out != nil {
		n.ok(json.Unmarshal(w.Body.Bytes(), out))
	}
	return ""
}

func (n *testNet) must(path string, in, out any) {
	n.Helper()
	if e := n.call(path, in, out); e != "" {
		n.Fatalf("%s: %s", path, e)
	}
}

type m = map[string]any

// enroll invites and joins a device through the dashboard's own link.
func (n *testNet) enroll(name string, groups ...string) node.Dir {
	n.Helper()
	var v struct{ Link string }
	n.must("invite", m{"uses": 1, "hours": 1, "groups": groups}, &v)
	l, err := link.Parse(v.Link)
	n.ok(err)
	dir := node.Dir(n.TempDir())
	_, err = node.Join(n.Context(), dir, l, name, -1, nil, nil)
	n.ok(err)
	return dir
}

func (n *testNet) announce(dir node.Dir, head trust.Hash, entries int) {
	n.Helper()
	id, err := dir.LoadIdentity()
	n.ok(err)
	a, err := trust.SignAnnouncement(id.Key(), trust.Announcement{Network: id.Network, Time: time.Now().UnixMilli(), ProbeKey: trust.Key{1},
		Endpoints: []netip.AddrPort{}, Entries: uint64(entries), Head: head})
	n.ok(err)
	c, err := api.NewClient(id.Key(), trust.Server{Addr: id.Server, Key: id.ServerKey})
	n.ok(err)
	defer c.Close()
	n.ok(c.Announce(n.Context(), a))
}

type stateView struct {
	Servers []webServer
	Devices []webDevice
	Waiting []webWaiting
	Policy  string
	Rules   int
	Access  []webAccess
	Routes  []webRoute
	Invites []webInvite
}

func TestDashboardRefusesOthers(t *testing.T) {
	n := newTestNet(t)
	for _, c := range []struct {
		name, method, url, auth string
		want                    int
	}{
		{"no token", "POST", "http://127.0.0.1:1/api/state", "", 401},
		{"wrong token", "POST", "http://127.0.0.1:1/api/state", "Bearer TOKEM", 401},
		{"another site pointing its name here", "POST", "http://evil.example:1/api/state", "Bearer TOKEN", 403},
		{"localhost by name", "GET", "http://localhost:1/", "", 403},
		{"a plain link", "GET", "http://127.0.0.1:1/api/state", "Bearer TOKEN", 404},
		{"page", "GET", "http://127.0.0.1:1/", "", 200},
		{"right", "POST", "http://127.0.0.1:1/api/state", "Bearer TOKEN", 200},
	} {
		r := httptest.NewRequest(c.method, c.url, strings.NewReader("{}"))
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		n.dash.handler().ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
		if c.want == 200 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: no content security policy", c.name)
		}
		if strings.Contains(w.Body.String(), "TOKEN") {
			t.Errorf("%s: the page contains the token", c.name)
		}
	}
	s, err := open(t.Context())
	n.ok(err)
	var raw json.RawMessage
	n.must("state", m{}, &raw)
	if seed, _ := json.Marshal(s.Seed); strings.Contains(string(raw), strings.Trim(string(seed), `"`)) {
		t.Error("the state contains the admin key")
	}
}

func TestDashboard(t *testing.T) {
	n := newTestNet(t)
	laptop := n.enroll("laptop")
	n.enroll("nas", "servers")
	var s stateView
	n.must("state", m{}, &s)
	if len(s.Devices) != 2 || s.Rules != 0 || len(s.Access) != 0 || s.Devices[0].Online {
		t.Fatalf("%+v", s)
	}

	// Online comes from signed announcements, including how far a device is.
	st, err := open(t.Context())
	n.ok(err)
	n.announce(laptop, st.log.Head(), st.log.Len())
	n.must("state", m{}, &s)
	if d := s.Devices[0]; !d.Online || d.Behind || d.Forked {
		t.Errorf("up to date: %+v", d)
	}

	// Rules: preview, then apply exactly what was previewed.
	if e := n.call("policy-check", m{"text": "allow laptop -> nowhere: any"}, nil); !strings.Contains(e, "nowhere") {
		t.Errorf("bad rule: %q", e)
	}
	text := "allow laptop -> @servers: tcp/22   # admin\n"
	var stalePreview, p policyPreview
	n.must("policy-check", m{"text": text}, &stalePreview)
	if len(stalePreview.Changes) != 1 || stalePreview.Changes[0].Gains != "tcp/22" {
		t.Fatalf("%+v", stalePreview)
	}
	n.enroll("nas2", "servers")
	if e := n.call("policy-apply", m{"text": text, "id": stalePreview.ID}, nil); !strings.Contains(e, "preview it again") {
		t.Errorf("applied more than was shown: %q", e)
	}
	n.must("policy-check", m{"text": text}, &p)
	for _, in := range []m{{"text": text, "id": ""}, {"text": "allow * -> *: any", "id": p.ID}} {
		if n.call("policy-apply", in, nil) == "" {
			t.Errorf("applied without a matching preview: %v", in)
		}
	}
	n.must("policy-apply", m{"text": text, "id": p.ID}, nil)
	n.must("state", m{}, &s)
	if s.Rules != 1 || len(s.Access) != 2 || s.Access[0] != (webAccess{"laptop", "nas", "tcp/22"}) || !s.Devices[0].Behind {
		t.Errorf("%+v", s)
	}
	n.announce(laptop, trust.Hash{9}, st.log.Len())
	n.must("state", m{}, &s)
	if !s.Devices[0].Forked || s.Devices[0].Ahead {
		t.Errorf("a different history is not shown: %+v", s.Devices[0])
	}
	// A device that has more than the server gives us shows that it hides something.
	n.announce(laptop, trust.Hash{9}, 99)
	n.must("state", m{}, &s)
	if !s.Devices[0].Ahead || s.Devices[1].Ahead {
		t.Errorf("a hidden change is not shown: %+v", s.Devices)
	}

	var why struct {
		Allow string
		Rules []struct{ Text string }
	}
	n.must("explain", m{"from": "laptop", "to": "nas"}, &why)
	if why.Allow != "tcp/22" || len(why.Rules) != 1 || !strings.HasPrefix(why.Rules[0].Text, "allow laptop -> @servers") {
		t.Errorf("%+v", why)
	}
	var list []webAccess
	n.must("access", m{"device": "nas"}, &list)
	if len(list) != 1 || list[0].From != "laptop" {
		t.Errorf("%+v", list)
	}

	n.must("route-add", m{"name": "office", "prefix": "192.168.1.0/24", "via": "nas"}, nil)
	// Rules for a removed route come back with its name, so they are shown first,
	// even while they match no device.
	text = "allow @ops -> office: any"
	n.must("policy-check", m{"text": text}, &p)
	n.must("policy-apply", m{"text": text, "id": p.ID}, nil)
	n.must("route-remove", m{"name": "office"}, nil)
	add := m{"name": "office", "prefix": "10.9.0.0/16", "via": "nas"}
	var ask struct{ Confirm *routePreview }
	n.must("route-add", add, &ask)
	n.must("state", m{}, &s)
	if ask.Confirm == nil || len(ask.Confirm.Rules) != 1 || len(s.Routes) != 0 {
		t.Fatalf("added a route without showing its rules: %+v %+v", ask.Confirm, s.Routes)
	}
	add["confirmed"] = ask.Confirm.ID
	add["prefix"] = "10.0.0.0/8"
	ask.Confirm = nil
	n.must("route-add", add, &ask)
	if ask.Confirm == nil {
		t.Fatal("a confirmation for one network added another")
	}
	add["prefix"] = "10.9.0.0/16"
	n.must("route-add", add, nil)
	n.must("groups", m{"id": s.Devices[1].ID, "groups": []string{"web"}}, nil)
	n.must("revoke", m{"id": s.Devices[2].ID}, nil)
	n.must("state", m{}, &s)
	if len(s.Routes) != 1 || len(s.Devices) != 2 || s.Devices[1].Groups[0] != "web" || len(s.Access) != 0 {
		t.Errorf("%+v", s)
	}
	n.must("invite", m{"uses": 2, "hours": 1, "groups": []string{}}, nil)
	n.must("state", m{}, &s)
	n.must("revoke-invite", m{"id": s.Invites[0].ID}, nil)
	n.must("route-remove", m{"name": "office"}, nil)
	if e := n.call("revoke", m{"id": s.Devices[0].ID, "extra": 1}, nil); e != "malformed request" {
		t.Errorf("unknown field: %q", e)
	}
}

func TestDashboardApproval(t *testing.T) {
	n := newTestNet(t)
	code := make(chan string, 1)
	joined := make(chan error, 1)
	go func() {
		_, err := node.Join(t.Context(), node.Dir(t.TempDir()), n.link, "tablet", -1, nil, func(c string) { code <- c })
		joined <- err
	}()
	c := <-code
	var raw json.RawMessage
	n.must("state", m{}, &raw)
	if !strings.Contains(string(raw), `"name":"tablet"}]`) || strings.Contains(string(raw), c) {
		t.Errorf("the code must come from the device, not from here: %s", raw)
	}
	for _, bad := range []string{"", "tablet", "AAAA-AAAA-AAAA-AAAA"} {
		if n.call("approve", m{"code": bad, "groups": []string{}}, nil) == "" {
			t.Errorf("approved %q", bad)
		}
	}
	n.must("approve", m{"code": strings.ToLower(strings.ReplaceAll(c, "-", " ")), "groups": []string{"guests"}}, nil)
	n.ok(<-joined)
	var s stateView
	n.must("state", m{}, &s)
	if len(s.Waiting) != 0 || len(s.Devices) != 1 || s.Devices[0].Groups[0] != "guests" {
		t.Errorf("%+v", s)
	}
}

// A person signs in on a new device, and an admin lets it in by email address.
func TestDashboardSignIn(t *testing.T) {
	n := newTestNet(t)
	p := oidctest.New(t)
	p.Groups = []string{"family", "Night_Shift", "not a group!"}
	n.ok(dispatch(t.Context(), "sign-in", []string{"set", p.Config.Issuer, p.Config.ClientID, "--client-secret", p.Config.ClientSecret}))
	n.relink()
	joined := make(chan error, 2)
	waiting := make(chan string, 2)
	join := func(name string, f node.SignInFunc) {
		dir := node.Dir(t.TempDir())
		go func() {
			_, err := node.Join(t.Context(), dir, n.link, name, -1, f, func(c string) { waiting <- c })
			joined <- err
		}()
		<-waiting
	}
	stolen := make(chan string, 1)
	join("tablet", func(ctx context.Context, s trust.SignIn, nonce string) (string, error) {
		token, _, err := oidc.SignIn(ctx, s, nonce, oidc.Browser{Open: func(u string) { go http.Get(u) }})
		stolen <- token
		return token, err
	})
	// The server hands Alice's sign-in to a device of its own.
	join("tablet", func(context.Context, trust.SignIn, string) (string, error) { return <-stolen, nil })
	var s stateView
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		n.must("state", m{}, &s)
		if len(s.Waiting) == 2 && s.Waiting[0].Email+s.Waiting[1].Email != "" && s.Waiting[0].Problem+s.Waiting[1].Problem != "" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%+v", s.Waiting)
		}
	}
	real, fake := s.Waiting[0], s.Waiting[1]
	if real.Email == "" {
		real, fake = fake, real
	}
	if real.Email != "alice@example.com" || fake.Email != "" || !strings.Contains(fake.Problem, "different device") {
		t.Fatalf("%+v %+v", real, fake)
	}
	// The provider's groups for Alice are offered with her, as groups are
	// written here. A sign-in that does not count offers nothing.
	if !slices.Equal(real.Offered, []string{"family", "night-shift"}) || fake.Offered != nil {
		t.Fatalf("offered: %v, and with the stolen sign-in: %v", real.Offered, fake.Offered)
	}
	for name, in := range map[string]m{
		"stolen sign-in": {"id": fake.ID, "email": "alice@example.com", "groups": []string{}},
		"no email":       {"id": fake.ID, "email": "", "groups": []string{}},
		"other person":   {"id": real.ID, "email": "bob@example.com", "groups": []string{}},
	} {
		if n.call("approve-person", in, nil) == "" {
			t.Errorf("%s: approved", name)
		}
	}
	n.must("approve-person", m{"id": real.ID, "email": real.Email, "groups": []string{"family"}}, nil)
	n.ok(<-joined)
	n.must("state", m{}, &s)
	if len(s.Devices) != 1 || s.Devices[0].Owner != "alice@example.com" {
		t.Fatalf("%+v", s.Devices)
	}
	// It is in the group the admin named, and in no other the provider has her in.
	if !slices.Equal(s.Devices[0].Groups, []string{"family"}) {
		t.Fatalf("the device is in %v", s.Devices[0].Groups)
	}
	// When Alice leaves, everything she signed in with goes in one step,
	// and only if the page showed exactly those devices.
	alice := s.Devices[0].ID
	n.enroll("nas")
	n.must("state", m{}, &s)
	other := s.Devices[0].ID
	if other == alice {
		other = s.Devices[1].ID
	}
	for name, in := range map[string]m{
		"nobody":         {"owner": "", "ids": []string{alice}},
		"a stranger":     {"owner": "bob@example.com", "ids": []string{}},
		"an old list":    {"owner": "alice@example.com", "ids": []string{}},
		"another device": {"owner": "alice@example.com", "ids": []string{other}},
		"one too many":   {"owner": "alice@example.com", "ids": []string{alice, other}},
	} {
		if n.call("revoke-person", in, nil) == "" {
			t.Errorf("%s: removed", name)
		}
	}
	n.must("revoke-person", m{"owner": "alice@example.com", "ids": []string{alice}}, nil)
	n.must("state", m{}, &s)
	if len(s.Devices) != 1 || s.Devices[0].Name != "nas" {
		t.Errorf("after Alice left: %+v", s.Devices)
	}
}

// Someone who has not signed in must not be admitted as a person without a name.
func TestApprovePersonNeedsAnEmail(t *testing.T) {
	n := newTestNet(t)
	key := trust.NewSigningKey()
	req, c := n.request(key, "tablet")
	n.ok(c.RequestJoin(t.Context(), req, ""))
	var s stateView
	n.must("state", m{}, &s)
	if len(s.Waiting) != 1 {
		t.Fatalf("%+v", s.Waiting)
	}
	if e := n.call("approve-person", m{"id": s.Waiting[0].ID, "email": "", "groups": []string{}}, nil); !strings.Contains(e, "owner has changed") {
		t.Errorf("admitted nobody in particular: %q", e)
	}
}

// request is what a waiting device sends, for a server that behaves badly.
func (n *testNet) request(key ed25519.PrivateKey, name string) (trust.Signed, *api.Client) {
	n.Helper()
	wg := trust.Key{1}
	rand.Read(wg[1:9])
	req, err := trust.SignJoin(key, trust.JoinRequest{Network: n.link.Network, Name: name, WireGuard: wg})
	n.ok(err)
	c, err := api.NewClient(key, n.link.Servers...)
	n.ok(err)
	n.Cleanup(c.Close)
	return req, c
}

// An approval is for the request that was on the screen. The same device and
// person asking under another name is a different request.
func TestApprovalIsForTheRequestShown(t *testing.T) {
	n := newTestNet(t)
	p := oidctest.New(t)
	n.ok(dispatch(t.Context(), "sign-in", []string{"set", p.Config.Issuer, p.Config.ClientID}))
	key := trust.NewSigningKey()
	ask := func(name string) webWaiting {
		req, c := n.request(key, name)
		n.ok(c.RequestJoin(t.Context(), req, p.Sign(p.Claims(trust.JoinNonce(req), p.Email))))
		var s stateView
		n.must("state", m{}, &s)
		if len(s.Waiting) != 1 || s.Waiting[0].Email != p.Email {
			t.Fatalf("%+v", s.Waiting)
		}
		return s.Waiting[0]
	}
	first, second := ask("tablet"), ask("office-nas")
	if e := n.call("approve-person", m{"id": first.ID, "email": p.Email, "groups": []string{}}, nil); !strings.Contains(e, "no longer waiting") {
		t.Errorf("approved a request that was replaced: %q", e)
	}
	n.must("approve-person", m{"id": second.ID, "email": p.Email, "groups": []string{}}, nil)
}

// A slow provider must not hold up the page, and the code still works.
func TestSlowProvider(t *testing.T) {
	n := newTestNet(t)
	p := oidctest.New(t)
	n.ok(dispatch(t.Context(), "sign-in", []string{"set", p.Config.Issuer, p.Config.ClientID}))
	req, c := n.request(trust.NewSigningKey(), "tablet")
	n.ok(c.RequestJoin(t.Context(), req, p.Sign(p.Claims(trust.JoinNonce(req), p.Email))))
	for range 8 {
		other, oc := n.request(trust.NewSigningKey(), "with-code")
		n.ok(oc.RequestJoin(t.Context(), other, ""))
	}
	release := make(chan struct{})
	p.Hold.Store(&release)
	var s stateView
	n.must("state", m{}, &s)
	if len(s.Waiting) != 9 || !strings.Contains(s.Waiting[0].Problem, "not answered yet") {
		t.Fatalf("%+v", s.Waiting)
	}
	for _, w := range s.Waiting[1:] {
		if w.Problem != "" {
			t.Errorf("did not sign in, but has a problem with it: %+v", w)
		}
	}
	p.Hold.Store(nil)
	close(release)
	n.must("state", m{}, &s)
	if s.Waiting[0].Email != p.Email {
		t.Errorf("%+v", s.Waiting)
	}
}

// Two knk commands at once: neither may save an older log over a newer one,
// or a server could then hide the difference.
func TestSavedLogNeverShrinks(t *testing.T) {
	n := newTestNet(t)
	a, err := open(t.Context())
	n.ok(err)
	b, err := open(t.Context())
	n.ok(err)
	_, _, err = b.invite(t.Context(), 1, time.Hour, time.Time{}, nil)
	n.ok(err)
	n.ok(a.merge()) // a is behind
	saved, err := b.dir.LoadLog(b.Network)
	n.ok(err)
	if saved.Len() != b.log.Len() || a.log.Head() != b.log.Head() {
		t.Fatalf("saved %d entries, a has %d, b has %d", saved.Len(), a.log.Len(), b.log.Len())
	}

	// A server that gives each of them a different next entry is noticed.
	entry := func(s *session) {
		e, err := s.log.SignInvite(s.key, trust.Invite{Key: trust.PublicKey(trust.NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 60})
		n.ok(err)
		n.ok(s.log.Append(e))
	}
	entry(a)
	entry(b)
	n.ok(b.merge())
	for _, more := range []bool{false, true} {
		if more {
			entry(b)
			n.ok(b.merge())
		}
		if err := a.merge(); err == nil || !strings.Contains(err.Error(), "two different histories") {
			t.Errorf("not noticed: %v", err)
		}
	}
	if saved, err = b.dir.LoadLog(b.Network); err != nil || saved.Head() != b.log.Head() {
		t.Errorf("the saved log changed: %v", err)
	}
}

// Changes to the saved log take turns.
func TestLogLock(t *testing.T) {
	n := newTestNet(t)
	s, err := open(t.Context())
	n.ok(err)
	for name, f := range map[string]func() error{
		"update": func() error { return s.update(t.Context()) },
		"submit": func() error { _, _, err := s.invite(t.Context(), 1, time.Hour, time.Time{}, nil); return err },
	} {
		unlock, err := s.dir.LockLog(t.Context())
		n.ok(err)
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case <-done:
			t.Errorf("%s did not wait", name)
			unlock()
			continue
		case <-time.After(300 * time.Millisecond):
		}
		unlock()
		n.ok(<-done)
	}
}

// If the server hides an entry that another command saved, nothing is signed on
// top of the older log. Doing so would split the network's history.
func TestNothingIsSignedOnAnOldLog(t *testing.T) {
	n := newTestNet(t)
	a, err := open(t.Context())
	n.ok(err)
	b, err := open(t.Context())
	n.ok(err)
	hidden, err := b.log.SignInvite(b.key, trust.Invite{Key: trust.PublicKey(trust.NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 60})
	n.ok(err)
	n.ok(b.log.Append(hidden))
	n.ok(b.merge())
	if _, _, err := a.invite(t.Context(), 1, time.Hour, time.Time{}, nil); err == nil {
		t.Error("signed on top of an outdated log")
	}
	if l, err := node.Update(t.Context(), a.client, a.Network, nil); err != nil || l.Len() != 1 {
		t.Errorf("an entry was sent anyway: %d entries, %v", l.Len(), err)
	}
}

// Things that change while a request is being handled.
func TestChangeDuringRequest(t *testing.T) {
	n := newTestNet(t)
	laptop := n.enroll("laptop")
	old := func() *session {
		s, err := open(t.Context())
		n.ok(err)
		return s
	}

	// A device that is merely quicker than this page does not cause a warning.
	s := old()
	n.enroll("nas")
	now := old()
	n.announce(laptop, now.log.Head(), now.log.Len())
	out, err := n.dash.state(t.Context(), s, nil)
	n.ok(err)
	b, _ := json.Marshal(out)
	var v stateView
	n.ok(json.Unmarshal(b, &v))
	if len(v.Devices) != 2 || v.Devices[0].Ahead || v.Devices[0].Forked {
		t.Errorf("%+v", v.Devices)
	}

	// Rules that were checked against an older network are not applied.
	s = old()
	text := "allow laptop -> *: any"
	p, _, err := preview(s, text)
	n.ok(err)
	n.enroll("desk")
	body, _ := json.Marshal(m{"text": text, "id": p.ID})
	if _, err := applyPolicy(t.Context(), s, body); err == nil || !strings.Contains(err.Error(), "preview it again") {
		t.Errorf("applied: %v", err)
	}
}

// Many changes at once, from the dashboard and commands, must all arrive.
func TestChangesAtOnce(t *testing.T) {
	n := newTestNet(t)
	errs := make(chan error)
	for range 6 {
		go func() {
			s, err := open(t.Context())
			if err == nil {
				_, _, err = s.invite(t.Context(), 1, time.Hour, time.Time{}, nil)
			}
			errs <- err
		}()
	}
	for range 6 {
		n.ok(<-errs)
	}
	var s stateView
	n.must("state", m{}, &s)
	if len(s.Invites) != 6 {
		t.Errorf("%d of 6 invites", len(s.Invites))
	}
}

func TestBrowserPageHidesTheAddress(t *testing.T) {
	file, err := writePage(t.TempDir(), `https://id.example.com/?a=1&b="><script>`, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if i, _ := os.Stat(file); !private(i.Mode()) || strings.Contains(string(b), "<script>") || !strings.Contains(string(b), "a=1&amp;b=") {
		t.Errorf("%v %s", i.Mode(), b)
	}
}

func TestDashboardShowsServers(t *testing.T) {
	n := newNetwork(t)
	var v stateView
	n.must("state", nil, &v)
	if len(v.Servers) != 1 || v.Servers[0].Addr != n.link.Servers[0].Addr || !v.Servers[0].Working {
		t.Fatalf("got %+v", v.Servers)
	}
	s, err := open(t.Context())
	n.ok(err)
	gone := trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{7}}
	n.ok(s.submit(t.Context(), func(l *trust.Log) (trust.Signed, error) {
		return l.SignServers(s.key, append(s.servers(), gone))
	}))
	n.must("state", nil, &v)
	if len(v.Servers) != 2 || v.Servers[1].Addr != gone.Addr || v.Servers[1].Working {
		t.Fatalf("got %+v", v.Servers)
	}
	// Links name every server from now on.
	n.relink()
	if len(n.link.Servers) != 2 {
		t.Fatalf("got %s", n.link)
	}
	if err := dispatch(t.Context(), "server", []string{"remove", "nobody:1"}); err == nil || !strings.Contains(err.Error(), "no server") {
		t.Fatal(err)
	}
	n.ok(s.removeServer(t.Context(), gone.Addr))
	if err := s.removeServer(t.Context(), n.link.Servers[0].Addr); err == nil || !strings.Contains(err.Error(), "only server") {
		t.Fatal(err)
	}
}

// What a server says about the others is shown on a terminal.
func TestServerListIsMadeSafe(t *testing.T) {
	key, admin := trust.NewSigningKey(), trust.NewSigningKey()
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"servers":[{"addr":"\u001b[2Jevil:1","key":%q,"active":true,"knock":"99.0-\u001b[2J"},{"addr":"\u001b[2Jevil:2","key":%q}]}`, trust.PublicKey(key), trust.Key{1})
	}))
	h.TLS, _ = transport.ServerConfig(key)
	h.StartTLS()
	defer h.Close()
	l, err := trust.Create(admin, "home", netip.MustParsePrefix("100.80.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	srv := trust.Server{Addr: h.Listener.Addr().String(), Key: trust.PublicKey(key)}
	c, _ := api.NewClient(admin, srv)
	s := &session{client: c, log: l, adminState: adminState{Server: srv.Addr, ServerKey: srv.Key}}
	for _, listed := range []bool{false, true} { // at first a network has no list of servers
		if listed {
			e, _ := l.SignServers(admin, []trust.Server{srv})
			l.Append(e)
			s.Server, s.ServerKey = "", trust.Key{}
		}
		list, err := s.serverStates(t.Context())
		if err != nil || len(list) != 1 || list[0].Server != srv || list[0].Knock != "" {
			t.Fatalf("got %+v, %v", list, err)
		}
	}
	if a := advice(4, 3, 2); strings.Contains(a, "can fail without") {
		t.Errorf("four servers, one voter down: %s", a)
	}
}

// The activity list is the signed log in words, newest first.
func TestDashboardActivity(t *testing.T) {
	n := newTestNet(t)
	n.enroll("laptop", "family")
	n.enroll("nas")
	var s struct {
		stateView
		Entries int
		Head    string
	}
	n.must("state", m{}, &s)
	n.must("revoke", m{"id": s.Devices[1].ID}, nil)
	var list []webEvent
	n.must("activity", m{}, &list)
	n.must("state", m{}, &s)
	if len(list) != s.Entries || list[0].Hash != s.Head || list[len(list)-1].Kind != "genesis" {
		t.Fatalf("%+v", list)
	}
	if list[0].Text != "Removed nas" || list[0].By != "founder" {
		t.Errorf("removal: %+v", list[0])
	}
	if e := list[1]; e.About != "nas" || !strings.HasPrefix(e.By, "invite ") || !strings.Contains(list[3].Text, "Added laptop") || !strings.Contains(list[3].Text, "@family") {
		t.Errorf("enrolling: %+v, %+v", e, list[3])
	}

	// A question about one service is answered for that service alone.
	n.must("policy-check", m{"text": "allow laptop -> laptop: tcp/22"}, nil)
	var a struct{ Allowed bool }
	n.must("explain", m{"from": "laptop", "to": "laptop", "service": "tcp/22"}, &a)
	if a.Allowed {
		t.Error("allowed without a rule")
	}
	if n.call("explain", m{"from": "laptop", "to": "laptop", "service": "tcp/x"}, nil) == "" {
		t.Error("accepted a service that does not exist")
	}
}

func TestDashboardExpiry(t *testing.T) {
	n := newTestNet(t)
	n.enroll("laptop")
	var v struct{ Link string }
	n.must("invite", m{"uses": 1, "hours": 1, "groups": []string{}, "devices": "30d"}, &v)
	l, err := link.Parse(v.Link)
	n.ok(err)
	_, err = node.Join(n.Context(), node.Dir(n.TempDir()), l, "guest", -1, nil, nil)
	n.ok(err)
	var p policyPreview
	n.must("policy-check", m{"text": "allow * -> *: any"}, &p)
	n.must("policy-apply", m{"text": "allow * -> *: any", "id": p.ID}, nil)

	var s stateView
	n.must("state", m{}, &s)
	guest := s.Devices[1]
	if left := time.Until(guest.Expires); guest.Expired || left < 29*24*time.Hour || left > 31*24*time.Hour || !s.Devices[0].Expires.IsZero() || len(s.Access) != 2 {
		t.Fatalf("%+v", s.Devices)
	}
	for _, when := range []string{"yesterday", "2020-01-01", "-5h"} {
		if n.call("expiry", m{"id": guest.ID, "when": when}, nil) == "" {
			t.Errorf("accepted %q", when)
		}
	}
	if e := n.call("invite", m{"uses": 1, "hours": 48, "groups": []string{}, "devices": "24h"}, nil); !strings.Contains(e, "after the link") {
		t.Errorf("devices that expire before their invite: %q", e)
	}
	n.must("expiry", m{"id": guest.ID, "when": "never"}, nil)
	var after stateView // a fresh one, because a field that is left out keeps its old value
	n.must("state", m{}, &after)
	if !after.Devices[1].Expires.IsZero() {
		t.Fatalf("still expires: %+v", after.Devices[1])
	}
}

// A second admin has a key of their own. With the two-person rule, neither of
// them can replace the rules alone, through the dashboard or otherwise.
func TestSecondAdminAndTwoPersonRule(t *testing.T) {
	// Without a recovery kit, whose key would count as a second owner.
	n := newTestNet(t, "--no-recovery-kit")
	n.enroll("laptop")
	n.enroll("nas")
	first, second := os.Getenv("KNOCK_ADMIN_DIR"), t.TempDir()
	as := func(dir string) { t.Setenv("KNOCK_ADMIN_DIR", dir) }

	as(second)
	n.ok(dispatch(t.Context(), "admin", []string{"new", n.link.String()}))
	if err := dispatch(t.Context(), "admin", []string{"new", n.link.String()}); err == nil {
		t.Fatal("replaced an admin key")
	}
	var made adminState
	n.ok(node.Dir(second).Load(adminFile, &made))
	key := trust.PublicKey(ed25519.NewKeyFromSeed(made.Seed)).String()
	// The page shows the key to pass on, and can do nothing else with it.
	var late struct {
		Planning bool
		Unknown  string
	}
	n.must("state", m{}, &late)
	if !late.Planning || late.Unknown != key {
		t.Fatalf("a key nobody added: %+v", late)
	}
	if e := n.call("invite", m{"uses": 1, "hours": 1, "groups": []string{}}, nil); !strings.Contains(e, "knk admin add "+key) {
		t.Fatalf("a key nobody added made an invite: %q", e)
	}

	as(first)
	n.must("admin-set", m{"key": key, "name": "sam", "role": "manager", "groups": []string{}}, nil)
	if e := n.call("two-person", m{"kinds": []string{"admins"}}, nil); !strings.Contains(e, "fewer than two") {
		t.Errorf("a rule nobody could satisfy: %q", e)
	}
	n.must("two-person", m{"kinds": []string{"rules"}}, nil)

	// Applying rules now only proposes them.
	text := "allow laptop -> nas: tcp/22\n"
	var p policyPreview
	n.must("policy-check", m{"text": text}, &p)
	n.must("policy-apply", m{"text": text, "id": p.ID}, nil)
	var s struct {
		Rules     int
		Me        webAdmin
		Admins    []webAdmin
		Proposals []webProposal
		Access    []webAccess
	}
	n.must("state", m{}, &s)
	if s.Rules != 0 || len(s.Access) != 0 || len(s.Proposals) != 1 || !s.Proposals[0].Mine || s.Proposals[0].CanSign || s.Me.Name != "founder" || len(s.Admins) != 2 {
		t.Fatalf("%+v", s)
	}
	id := s.Proposals[0].ID
	var v proposalPreview
	n.must("proposal-check", m{"id": id}, &v)
	if e := n.call("proposal-sign", m{"id": id, "confirmed": v.ID}, nil); !strings.Contains(e, "second admin") {
		t.Errorf("signed twice by one admin: %q", e)
	}

	as(second)
	n.must("state", m{}, &s)
	if s.Me.Name != "sam" || s.Me.Role != "manager" || !s.Proposals[0].CanSign || s.Proposals[0].Mine || s.Proposals[0].By != "founder" {
		t.Fatalf("%+v", s)
	}
	if e := n.call("admin-set", m{"key": key, "name": "sam", "role": "owner", "groups": []string{}}, nil); !strings.Contains(e, "takes an owner") {
		t.Errorf("a manager made itself owner: %q", e)
	}
	n.must("proposal-check", m{"id": id}, &v)
	if len(v.Changes) != 1 || v.Changes[0].Gains != "tcp/22" || v.By != "founder" || v.Rules != text {
		t.Fatalf("%+v", v)
	}
	if e := n.call("proposal-sign", m{"id": id, "confirmed": "something else"}, nil); !strings.Contains(e, "look again") {
		t.Errorf("signed what was not shown: %q", e)
	}
	n.must("proposal-sign", m{"id": id, "confirmed": v.ID}, nil)
	n.must("state", m{}, &s)
	if s.Rules != 1 || len(s.Access) != 1 || len(s.Proposals) != 0 {
		t.Fatalf("after the second signature: %+v", s)
	}

	// A removed admin's key stops working, and its proposals go with it.
	n.must("policy-check", m{"text": ""}, &p)
	n.must("policy-apply", m{"text": "", "id": p.ID}, nil)
	as(first)
	n.must("two-person", m{"kinds": []string{}}, nil)
	n.must("admin-remove", m{"key": key}, nil)
	n.must("state", m{}, &s)
	if len(s.Admins) != 1 || len(s.Proposals) != 0 || s.Rules != 1 {
		t.Fatalf("%+v", s)
	}
	as(second)
	if e := n.call("state", m{}, nil); !strings.Contains(e, "removed") {
		t.Errorf("a removed admin: %q", e)
	}
}

func TestDashboardExitAndDNS(t *testing.T) {
	n := newTestNet(t)
	n.enroll("laptop")
	n.enroll("gw")
	n.must("route-add", m{"name": "office", "prefix": "192.168.1.0/24", "via": "gw"}, nil)
	n.must("route-add", m{"name": "internet", "prefix": "internet", "via": "gw"}, nil)
	if e := n.call("dns-set", m{"domain": "corp.example", "servers": "not-an-address"}, nil); !strings.Contains(e, "not an address") {
		t.Errorf("%q", e)
	}
	if e := n.call("dns-set", m{"domain": "../x", "servers": "10.0.0.53"}, nil); !strings.Contains(e, "domain") {
		t.Errorf("%q", e)
	}
	var advice struct{ Advice string }
	n.must("dns-set", m{"domain": "Corp.Example.", "servers": "192.168.1.53, 192.168.1.54"}, &advice)
	if !strings.Contains(advice.Advice, "allow * -> office: udp/53, tcp/53") {
		t.Errorf("advice: %q", advice.Advice)
	}
	n.must("dns-set", m{"domain": ".", "servers": "9.9.9.9"}, nil)
	var s struct {
		Routes []webRoute
		DNS    []webDNS
	}
	n.must("state", m{}, &s)
	if len(s.Routes) != 2 || !s.Routes[0].Exit || s.Routes[0].Prefix != "the internet" || s.Routes[1].Exit {
		t.Fatalf("%+v", s.Routes)
	}
	if len(s.DNS) != 2 || s.DNS[0].Domain != "." || s.DNS[1].Domain != "corp.example" || len(s.DNS[1].Servers) != 2 {
		t.Fatalf("%+v", s.DNS)
	}
	// A rule for the exit gives no access to the office behind the same device.
	text := "allow laptop -> internet: any\n"
	var p policyPreview
	n.must("policy-check", m{"text": text}, &p)
	if len(p.Changes) != 1 || p.Changes[0].To != "internet" {
		t.Fatalf("the rule for the exit changes %+v", p.Changes)
	}
	n.must("dns-remove", m{"domain": "corp.example"}, nil)
	n.must("state", m{}, &s)
	if len(s.DNS) != 1 {
		t.Fatalf("%+v", s.DNS)
	}
	var list []webEvent
	n.must("activity", m{}, &list)
	if list[0].Kind != "remove_dns" || list[0].By != "founder" {
		t.Errorf("%+v", list[0])
	}
}

// A check in the rules stops every change that would break it, whoever makes
// it and however: new rules, a group, a network.
func TestChecksStopChanges(t *testing.T) {
	n := newTestNet(t)
	n.enroll("laptop", "admins")
	n.enroll("nas", "servers")
	n.enroll("tv", "guests")
	apply := func(text string) string {
		n.Helper()
		var p policyPreview
		if e := n.call("policy-check", m{"text": text}, &p); e != "" {
			return e
		}
		return n.call("policy-apply", m{"text": text, "id": p.ID}, nil)
	}
	rules := "allow @admins -> @servers: tcp/22\ncheck laptop -> nas: tcp/22\ncheck not @guests -> @servers\n"
	if e := apply(rules); e != "" {
		t.Fatal(e)
	}
	var s struct {
		Policy  string
		Checks  []webCheck
		Devices []webDevice
	}
	n.must("state", m{}, &s)
	if s.Policy != rules || len(s.Checks) != 2 || !s.Checks[0].OK || !s.Checks[1].OK {
		t.Fatalf("%+v", s)
	}
	// The preview shows the check that would break, and applying is refused.
	bad := rules + "allow * -> nas: tcp/443\n"
	var p policyPreview
	n.must("policy-check", m{"text": bad}, &p)
	if len(p.Checks) != 2 || p.Checks[1].OK || p.Checks[1].Why != "tv can open tcp/443 on nas" {
		t.Errorf("%+v", p.Checks)
	}
	if e := n.call("policy-apply", m{"text": bad, "id": p.ID}, nil); !strings.Contains(e, "tv can open tcp/443 on nas") {
		t.Errorf("applied rules that break a check: %q", e)
	}
	// Other changes are stopped too.
	id := map[string]string{}
	for _, d := range s.Devices {
		id[d.Name] = d.ID
	}
	if e := n.call("groups", m{"id": id["tv"], "groups": []string{"guests", "admins"}}, nil); !strings.Contains(e, "tv can open tcp/22 on nas") {
		t.Errorf("a group change broke a check: %q", e)
	}
	if e := n.call("groups", m{"id": id["laptop"], "groups": []string{}}, nil); !strings.Contains(e, "laptop cannot open tcp/22 on nas") {
		t.Errorf("a group change broke a check: %q", e)
	}
	n.must("groups", m{"id": id["tv"], "groups": []string{"guests", "media"}}, nil)
	// A device that joins with an invite is signed in by nobody, so the
	// invite itself is held to the checks.
	if e := n.call("invite", m{"uses": 1, "hours": 1, "groups": []string{"guests", "admins"}}, nil); !strings.Contains(e, "can open tcp/22 on nas") {
		t.Errorf("an invite broke a check: %q", e)
	}
	n.must("invite", m{"uses": 1, "hours": 1, "groups": []string{"guests"}}, nil)
	if e := apply(rules + "allow @guests -> nas: icmp\n"); !strings.Contains(e, "tv can open icmp on nas, and 1 more like it") {
		t.Errorf("rules that a device and an invite's device would break: %q", e)
	}
	// Removing the device a check is about is not a broken check.
	n.must("revoke", m{"id": id["laptop"]}, nil)
	n.must("state", m{}, &s)
	if len(s.Checks) != 1 || !s.Checks[0].OK {
		t.Errorf("%+v", s.Checks)
	}
}

// The recovery kit holds a second owner key. With it another computer takes
// over and removes the key of the one that was lost.
func TestRecoveryKit(t *testing.T) {
	n := newTestNet(t)
	lost, err := adminDir()
	n.ok(err)
	type state struct{ Kit webKit }
	var s state
	n.must("state", m{}, &s)
	if s.Kit.Admin != "founder-2" || s.Kit.File == "" {
		t.Fatalf("no kit after create: %+v", s.Kit)
	}
	fi, err := os.Stat(s.Kit.File)
	n.ok(err)
	if !private(fi.Mode()) {
		t.Errorf("the kit can be read by others: %v", fi.Mode())
	}
	b, err := os.ReadFile(s.Kit.File)
	n.ok(err)
	i := strings.LastIndex(string(b), "knock://")
	if i < 0 {
		t.Fatal("no key in the kit")
	}
	kit := strings.TrimSpace(string(b[i:]))
	// A second kit never replaces the first.
	if e := n.call("kit-make", m{}, nil); !strings.Contains(e, "already a recovery kit") {
		t.Errorf("replaced a kit: %q", e)
	}
	if err := dispatch(t.Context(), "recover", []string{kit}); err == nil {
		t.Error("recovered over an admin key")
	}

	// Another computer, with nothing but the kit.
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	if err := dispatch(t.Context(), "recover", []string{n.link.String()}); err == nil {
		t.Error("recovered with a link that is not a kit")
	}
	// The first server the kit knows is gone. Another one will do.
	k, err := link.Parse(kit)
	n.ok(err)
	k.Servers = append([]trust.Server{{Addr: "127.0.0.1:1", Key: trust.PublicKey(trust.NewSigningKey())}}, k.Servers...)
	n.ok(dispatch(t.Context(), "recover", []string{k.String()}))
	n.ok(dispatch(t.Context(), "admin", []string{"remove", "founder", "--yes"}))
	s = state{}
	n.must("state", m{}, &s)
	if s.Kit != (webKit{}) {
		t.Errorf("%+v", s.Kit)
	}
	// It keeps a kit of its own from now on, with a key that is an owner.
	var made struct{ File string }
	n.must("kit-make", m{}, &made)
	n.must("state", m{}, &s)
	if s.Kit.Admin != "recovery" || s.Kit.File != made.File {
		t.Errorf("%+v", s.Kit)
	}
	st, err := open(t.Context())
	n.ok(err)
	if a, _ := findAdmin(st.log, "recovery"); a.Role != trust.Owner {
		t.Errorf("%+v", a)
	}

	// The lost computer's key no longer works.
	t.Setenv("KNOCK_ADMIN_DIR", string(lost))
	if _, err := open(t.Context()); err == nil || !strings.Contains(err.Error(), "may have removed it") {
		t.Errorf("the lost key still works: %v", err)
	}
}

// A shared device has a guest, which can open what it was given there and
// nothing else, whatever the rules are, and which leaves by itself.
func TestShareDevice(t *testing.T) {
	n := newTestNet(t)
	n.enroll("laptop")
	n.enroll("nas")
	type state struct {
		Devices []webDevice
		Invites []webInvite
		Access  []webAccess
	}
	var s state
	n.must("state", m{}, &s)
	nas := s.Devices[1].ID
	apply := func(text string) {
		n.Helper()
		var p policyPreview
		n.must("policy-check", m{"text": text}, &p)
		n.must("policy-apply", m{"text": text, "id": p.ID}, nil)
	}
	apply("allow * -> *: tcp/1-444, udp, icmp\ncheck not * -> nas: tcp/445\n")
	for want, in := range map[string]m{
		"stay for ever":  {"id": nas, "services": []string{"tcp/22"}, "until": "never"},
		"no such device": {"id": "x", "services": []string{"tcp/22"}, "until": "7d"},
		"within a year":  {"id": nas, "services": []string{"tcp/22"}, "until": "800d"},
		"break a check":  {"id": nas, "services": []string{"tcp"}, "until": "7d"},
	} {
		if e := n.call("share", in, nil); !strings.Contains(e, want) {
			t.Errorf("%v: %q, want %q", in, e, want)
		}
	}
	var v struct{ Link string }
	n.must("share", m{"id": nas, "services": []string{"tcp/22", "icmp"}, "until": "7d"}, &v)
	s = state{}
	n.must("state", m{}, &s)
	if len(s.Invites) != 1 || s.Invites[0].Guest != "tcp/22, icmp on nas" {
		t.Fatalf("%+v", s.Invites)
	}
	l, err := link.Parse(v.Link)
	n.ok(err)
	_, err = node.Join(n.Context(), node.Dir(n.TempDir()), l, "visitor", -1, nil, nil)
	n.ok(err)
	s = state{}
	n.must("state", m{}, &s)
	g := s.Devices[len(s.Devices)-1]
	if g.Name != "visitor" || g.Guest != "tcp/22, icmp on nas" || g.Expires.IsZero() || len(s.Invites) != 0 {
		t.Fatalf("%+v %+v", g, s.Invites)
	}
	// The widest rule gives it nothing more and opens nothing on it.
	for _, a := range s.Access {
		if a.From == "visitor" && a != (webAccess{"visitor", "nas", "tcp/22, icmp"}) || a.To == "visitor" {
			t.Errorf("%+v", a)
		}
	}
	if e := n.call("policy-check", m{"text": "allow visitor -> laptop: any"}, nil); !strings.Contains(e, "is a guest") {
		t.Errorf("a rule for a guest: %q", e)
	}
	if e := n.call("groups", m{"id": g.ID, "groups": []string{"admins"}}, nil); !strings.Contains(e, "cannot be in a group") {
		t.Errorf("a guest in a group: %q", e)
	}
	if e := n.call("expiry", m{"id": g.ID, "when": "never"}, nil); !strings.Contains(e, "must expire") {
		t.Errorf("a guest for ever: %q", e)
	}
	n.must("revoke", m{"id": g.ID}, nil)
}

// A locked admin key file does not hold the key, and the right passphrase
// still signs.
func TestAdminKeyPassphrase(t *testing.T) {
	n := newTestNet(t)
	dir, err := adminDir()
	n.ok(err)
	var plain adminState
	n.ok(dir.Load(adminFile, &plain))
	answers := []string{}
	asked := 0
	old := askPassphrase
	askPassphrase = func(string) (string, error) {
		asked++
		if len(answers) == 0 {
			return "", errors.New("asked once too often")
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	t.Cleanup(func() { askPassphrase = old })

	answers = []string{"short", "short"}
	if err := dispatch(t.Context(), "admin", []string{"lock"}); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("a short passphrase: %v", err)
	}
	answers = []string{"correct horse battery", "correct horse batterx"}
	if err := dispatch(t.Context(), "admin", []string{"lock"}); err == nil || !strings.Contains(err.Error(), "not the same") {
		t.Fatalf("a mistyped passphrase: %v", err)
	}
	answers = []string{"correct horse battery", "correct horse battery"}
	n.ok(dispatch(t.Context(), "admin", []string{"lock"}))
	raw, err := os.ReadFile(filepath.Join(string(dir), adminFile))
	n.ok(err)
	var locked adminState
	n.ok(json.Unmarshal(raw, &locked))
	seed, _ := json.Marshal(plain.Seed)
	if locked.Seed != nil || locked.Sealed == nil || strings.Contains(string(raw), strings.Trim(string(seed), `"`)) {
		t.Fatalf("the key is still in the file: %s", raw)
	}
	if err := dispatch(t.Context(), "admin", []string{"lock"}); err == nil {
		t.Error("locked twice")
	}
	// A command that read the file before it was locked must not write the
	// key back when it records something else.
	early := &session{adminState: plain, dir: dir}
	n.ok(early.remember(plain.Recovery))
	n.ok(dir.Load(adminFile, &locked))
	if locked.Seed != nil || locked.Sealed == nil {
		t.Fatal("recording the kit took the passphrase away")
	}

	// The program that locked the key still holds it. One that starts later
	// has to ask.
	forget := func() {
		opened.Lock()
		opened.seeds = nil
		opened.Unlock()
	}
	answers, asked = nil, 0
	n.must("invite", m{"uses": 1, "hours": 1, "groups": []string{}}, nil)
	if asked != 0 {
		t.Fatalf("asked %d times right after locking", asked)
	}
	forget()
	// Wrong three times is refused. Right once is enough for the process.
	answers = []string{"a", "b", "c"}
	if e := n.call("state", m{}, nil); !strings.Contains(e, "not the passphrase") {
		t.Fatalf("opened with a wrong passphrase: %q", e)
	}
	answers, asked = []string{"wrong", "correct horse battery"}, 0
	var s struct{ Kit webKit }
	n.must("state", m{}, &s)
	n.must("invite", m{"uses": 1, "hours": 1, "groups": []string{}}, nil)
	if asked != 2 || !s.Kit.Locked {
		t.Errorf("asked %d times, locked %v", asked, s.Kit.Locked)
	}
	// A sealed key does not open as the key of another network.
	if _, err := locked.Sealed.open("correct horse battery", trust.Hash{1}); err == nil {
		t.Error("a key moved to another network")
	}
	n.ok(dispatch(t.Context(), "admin", []string{"unlock"}))
	var back adminState
	n.ok(dir.Load(adminFile, &back))
	if !bytes.Equal(back.Seed, plain.Seed) || back.Sealed != nil || back.Recovery != plain.Recovery {
		t.Errorf("unlocking changed the key")
	}
}

// says announces what a device runs.
func (n *testNet) says(dir node.Dir, r trust.Report) {
	n.Helper()
	id, err := dir.LoadIdentity()
	n.ok(err)
	a, err := trust.SignAnnouncement(id.Key(), trust.Announcement{Network: id.Network, Time: time.Now().UnixMilli(), ProbeKey: trust.Key{1}, Endpoints: []netip.AddrPort{}, Report: r})
	n.ok(err)
	c, err := api.NewClient(id.Key(), trust.Server{Addr: id.Server, Key: id.ServerKey})
	n.ok(err)
	defer c.Close()
	n.ok(c.Announce(n.Context(), a))
}

// The page shows what each device says it runs, and a requirement in the
// rules shows before it is signed which devices it would shut out.
func TestDeviceDetailsAndRequirements(t *testing.T) {
	n := newTestNet(t)
	laptop, nas := n.enroll("laptop", "staff"), n.enroll("nas", "servers")
	n.enroll("tv", "staff")
	n.says(laptop, trust.Report{System: "macos", Release: "15.3.1", Knock: "0.4.0"})
	n.says(nas, trust.Report{System: "linux", Release: "6.8.0-45-generic", Knock: "0.2.0"})
	type state struct {
		Policy  string
		Devices []webDevice
		Access  []webAccess
	}
	read := func() (s state, by map[string]webDevice) {
		n.Helper()
		n.must("state", m{}, &s)
		by = map[string]webDevice{}
		for _, d := range s.Devices {
			by[d.Name] = d
		}
		return
	}
	_, by := read()
	if d := by["laptop"]; d.System != "macos" || d.Release != "15.3.1" || d.Knock != "0.4.0" || len(d.Unmet) != 0 {
		t.Fatalf("laptop: %+v", d)
	}
	if d := by["tv"]; d.System != "" || d.Knock != "" {
		t.Fatalf("tv said nothing, and shows as %+v", d)
	}
	check := func(text string) (p policyPreview) {
		n.Helper()
		n.must("policy-check", m{"text": text}, &p)
		return
	}
	rules := "allow @staff -> @servers: tcp/22\nallow nas -> laptop: icmp\n"
	p := check(rules)
	n.must("policy-apply", m{"text": rules, "id": p.ID}, nil)
	if s, _ := read(); len(s.Access) != 3 {
		t.Fatalf("access: %+v", s.Access)
	}

	// The preview names who would be shut out, and counts it as their loss.
	needs := rules + "require @staff: knock 0.3+, system macos linux   # kept up to date\nrequire nas: knock 0.3+\n"
	p = check(needs)
	if len(p.Unfit) != 2 || p.Unfit[0].Name != "nas" || p.Unfit[1].Name != "tv" || len(p.Unfit[1].Unmet) != 2 {
		t.Fatalf("unfit: %+v", p.Unfit)
	}
	if len(p.Changes) != 2 {
		t.Fatalf("changes: %+v", p.Changes)
	}
	// A device updated between the preview and the signature makes the preview stale.
	n.says(nas, trust.Report{System: "linux", Release: "6.8.0-45-generic", Knock: "0.3.0"})
	n.must("state", m{}, nil)
	if e := n.call("policy-apply", m{"text": needs, "id": p.ID}, nil); !strings.Contains(e, "look again") && !strings.Contains(e, "changed") {
		t.Fatalf("applied a preview made before a device changed: %q", e)
	}
	p = check(needs)
	if len(p.Unfit) != 1 || len(p.Changes) != 1 {
		t.Fatalf("after the update: %+v %+v", p.Unfit, p.Changes)
	}
	n.must("policy-apply", m{"text": needs, "id": p.ID}, nil)

	s, by := read()
	if s.Policy != needs {
		t.Fatalf("the rules came back as:\n%s", s.Policy)
	}
	if len(by["tv"].Unmet) != 2 || len(by["laptop"].Unmet) != 0 || len(by["nas"].Unmet) != 0 {
		t.Fatalf("unmet: tv %q, laptop %q, nas %q", by["tv"].Unmet, by["laptop"].Unmet, by["nas"].Unmet)
	}
	// laptop -> nas and nas -> laptop stay; tv -> nas is gone.
	if len(s.Access) != 2 {
		t.Fatalf("access: %+v", s.Access)
	}
	var why struct {
		Allow   string
		Allowed bool
		Unmet   []string
		Rules   []struct{ Text string }
	}
	n.must("explain", m{"from": "tv", "to": "nas", "service": "tcp/22"}, &why)
	if why.Allowed || why.Allow != "nothing" || len(why.Unmet) != 2 || len(why.Rules) != 1 {
		t.Fatalf("why: %+v", why)
	}
	n.must("explain", m{"from": "laptop", "to": "nas", "service": "tcp/22"}, &why)
	if !why.Allowed || len(why.Unmet) != 0 {
		t.Fatalf("why: %+v", why)
	}
	// Moving a device into a group with a requirement it does not meet shows as a loss too.
	var g groupsPreview
	move := m{"id": by["nas"].ID, "groups": []string{"servers", "staff"}}
	n.says(nas, trust.Report{System: "windows", Release: "11", Knock: "0.3.0"})
	n.must("state", m{}, nil)
	n.must("groups-check", move, &g)
	if len(g.Changes) == 0 {
		t.Fatal("joining a group whose requirement the device does not meet changes nothing")
	}
}

// Several devices can lead to one network. The page adds a second, changes
// the order, and applies only what was shown and confirmed.
func TestSeveralDevicesLeadToANetworkFromThePage(t *testing.T) {
	n := newTestNet(t)
	laptop := n.enroll("laptop", "staff")
	n.enroll("nas", "servers")
	n.enroll("bak", "servers")
	type state struct {
		Routes []webRoute
		Access []webAccess
	}
	read := func() (s state) {
		n.Helper()
		n.must("state", m{}, &s)
		return
	}
	text := "allow @staff -> office: tcp/443\nallow @servers -> office: tcp/22\n"
	var p policyPreview
	n.must("route-add", m{"name": "office", "prefix": "192.168.1.0/24", "via": "nas"}, nil)
	n.must("policy-check", m{"text": text}, &p)
	n.must("policy-apply", m{"text": text, "id": p.ID}, nil)
	// bak is not on the network yet, so the rule for @servers lets it in.
	if s := read(); len(s.Routes) != 1 || s.Routes[0].Via != "nas" || len(s.Routes[0].Also) != 0 || len(s.Access) != 2 {
		t.Fatalf("one router: %+v", s)
	}

	// A second device: shown first, and not yet done. What the rules open
	// stays as it is: only who carries the traffic changes.
	var ask struct{ Confirm *routePreview }
	two := m{"name": "office", "devices": []string{"nas", "bak"}}
	n.must("route-through", two, &ask)
	if ask.Confirm == nil || strings.Join(ask.Confirm.Through, ",") != "nas,bak" || len(ask.Confirm.Changes) != 0 {
		t.Fatalf("the preview: %+v", ask.Confirm)
	}
	if len(ask.Confirm.Notes) != 1 || !strings.Contains(ask.Confirm.Notes[0], "Update the servers first") {
		t.Fatalf("no word about older servers the first time: %q", ask.Confirm.Notes)
	}
	if s := read(); len(s.Routes[0].Also) != 0 {
		t.Fatal("changed before it was confirmed")
	}
	// A confirmation for one order does not apply another.
	other := m{"name": "office", "devices": []string{"bak", "nas"}, "confirmed": ask.Confirm.ID}
	id := ask.Confirm.ID
	ask.Confirm = nil
	n.must("route-through", other, &ask)
	if s := read(); ask.Confirm == nil || len(s.Routes[0].Also) != 0 {
		t.Fatal("a confirmation for one order applied another")
	}
	two["confirmed"] = id
	n.must("route-through", two, nil)
	s := read()
	if s.Routes[0].Via != "nas" || strings.Join(s.Routes[0].Also, ",") != "bak" || len(s.Access) != 1 || s.Access[0].From != "laptop" {
		t.Fatalf("two routers: %+v", s)
	}

	// A device that says it runs an older knock is named before the change.
	n.says(laptop, trust.Report{System: "macos", Knock: "0.2.0"})
	ask.Confirm = nil
	n.must("route-through", m{"name": "office", "devices": []string{"bak", "nas"}}, &ask)
	if ask.Confirm == nil || len(ask.Confirm.Notes) != 1 || !strings.HasPrefix(ask.Confirm.Notes[0], "laptop runs an older knock") {
		t.Fatalf("the older device is not named: %+v", ask.Confirm)
	}
	n.must("route-through", m{"name": "office", "devices": []string{"bak", "nas"}, "confirmed": ask.Confirm.ID}, nil)
	if s := read(); s.Routes[0].Via != "bak" || strings.Join(s.Routes[0].Also, ",") != "nas" {
		t.Fatalf("the order did not change: %+v", s.Routes)
	}

	for _, bad := range []struct {
		in   m
		want string
	}{
		{m{"name": "office", "devices": []string{}}, "at least one device"},
		{m{"name": "office", "devices": []string{"nas", "nas"}}, "leads to a network once"},
		{m{"name": "office", "devices": []string{"bak", "nas"}}, "these devices already"},
		{m{"name": "nowhere", "devices": []string{"nas"}}, "no network named nowhere"},
		{m{"name": "office", "devices": []string{"nas", "ghost"}}, "ghost"},
	} {
		if e := n.call("route-through", bad.in, nil); !strings.Contains(e, bad.want) {
			t.Errorf("%v: %q, want %q", bad.in, e, bad.want)
		}
	}
	// An exit keeps one device, and a new network can start with two.
	n.must("route-add", m{"name": "out", "prefix": "internet", "via": "nas"}, nil)
	if e := n.call("route-through", m{"name": "out", "devices": []string{"nas", "bak"}}, nil); !strings.Contains(e, "an exit has one device") {
		t.Errorf("an exit with two devices: %q", e)
	}
	ask.Confirm = nil
	lab := m{"name": "lab", "prefix": "10.7.0.0/24", "via": "nas", "also": "bak"}
	n.must("route-add", lab, &ask)
	if ask.Confirm == nil || len(ask.Confirm.Notes) != 1 {
		t.Fatalf("a new network with two devices says nothing of the older device: %+v", ask.Confirm)
	}
	lab["confirmed"] = ask.Confirm.ID
	n.must("route-add", lab, nil)
	if e := n.call("route-add", m{"name": "lab", "prefix": "10.7.0.0/24", "via": "bak"}, nil); !strings.Contains(e, "already a network named lab") {
		t.Errorf("adding over a network that exists: %q", e)
	}
	for _, r := range read().Routes {
		if r.Name == "lab" && (r.Via != "nas" || strings.Join(r.Also, ",") != "bak") {
			t.Fatalf("lab: %+v", r)
		}
	}

	// A printer inside the office is led to by the same devices, and
	// changes with it. Other devices for a network that exists are news to
	// an older knock as well, even when it is one device for one.
	if e := n.call("route-add", m{"name": "printer", "prefix": "192.168.1.20", "via": "nas"}, nil); !strings.Contains(e, "other devices or in another order") {
		t.Errorf("a printer in the office through other devices: %q", e)
	}
	printer := m{"name": "printer", "prefix": "192.168.1.20", "via": "bak", "also": "nas"}
	ask.Confirm = nil
	n.must("route-add", printer, &ask)
	printer["confirmed"] = ask.Confirm.ID
	n.must("route-add", printer, nil)
	one := m{"name": "office", "devices": []string{"nas"}}
	ask.Confirm = nil
	n.must("route-through", one, &ask)
	if ask.Confirm == nil || len(ask.Confirm.Notes) != 2 || !strings.HasPrefix(ask.Confirm.Notes[0], "printer shares addresses with it") || !strings.HasPrefix(ask.Confirm.Notes[1], "laptop runs an older knock") {
		t.Fatalf("one device for two: %+v", ask.Confirm)
	}
	one["confirmed"] = ask.Confirm.ID
	n.must("route-through", one, nil)
	for _, r := range read().Routes {
		if (r.Name == "office" || r.Name == "printer") && (r.Via != "nas" || len(r.Also) != 0) {
			t.Fatalf("%s did not change with the office: %+v", r.Name, r)
		}
	}
	ask.Confirm = nil
	n.must("route-through", m{"name": "printer", "devices": []string{"bak"}}, &ask)
	if ask.Confirm == nil || len(ask.Confirm.Notes) != 2 || !strings.HasPrefix(ask.Confirm.Notes[0], "office shares addresses with it") {
		t.Fatalf("one device for another says nothing of the older device: %+v", ask.Confirm)
	}
}
