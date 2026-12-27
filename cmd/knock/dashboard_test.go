package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"knock-knock/internal/api"
	"knock-knock/internal/link"
	"knock-knock/internal/node"
	"knock-knock/internal/oidc"
	"knock-knock/internal/oidc/oidctest"
	"knock-knock/internal/server"
	"knock-knock/internal/transport"
	"knock-knock/internal/trust"
)

// testNet is a real server with an admin on this computer.
type testNet struct {
	*testing.T
	link link.Link
	dash *dash
}

func newTestNet(t *testing.T) *testNet {
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	s, err := server.Open(server.Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond})
	n := &testNet{T: t, dash: &dash{host: "127.0.0.1:1", token: "TOKEN"}}
	n.ok(err)
	t.Cleanup(func() { s.Close() })
	key := trust.NewSigningKey()
	cfg, err := transport.ServerConfig(key)
	n.ok(err)
	h := httptest.NewUnstartedServer(s.Handler())
	h.TLS = cfg
	h.StartTLS()
	t.Cleanup(h.Close)
	code, _ := s.ClaimCode()
	addr := h.Listener.Addr().String()
	n.ok(dispatch(t.Context(), "create", []string{link.Link{Kind: link.Claim, Servers: []trust.Server{{Addr: addr, Key: trust.PublicKey(key)}}, Secret: code}.String()}))
	n.relink()
	return n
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
		token, err := oidc.SignIn(ctx, s, nonce, 0, func(u string) { go http.Get(u) })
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
		t.Errorf("%+v", s.Devices)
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

// Two knock commands at once: neither may save an older log over a newer one,
// or a server could then hide the difference.
func TestSavedLogNeverShrinks(t *testing.T) {
	n := newTestNet(t)
	a, err := open(t.Context())
	n.ok(err)
	b, err := open(t.Context())
	n.ok(err)
	_, _, err = b.invite(t.Context(), 1, time.Hour, nil)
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
		"submit": func() error { _, _, err := s.invite(t.Context(), 1, time.Hour, nil); return err },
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
	if _, _, err := a.invite(t.Context(), 1, time.Hour, nil); err == nil {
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
				_, _, err = s.invite(t.Context(), 1, time.Hour, nil)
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
	if i, _ := os.Stat(file); i.Mode().Perm() != 0o600 || strings.Contains(string(b), "<script>") || !strings.Contains(string(b), "a=1&amp;b=") {
		t.Errorf("%v %s", i.Mode(), b)
	}
}

func TestDashboardShowsServers(t *testing.T) {
	n := newTestNet(t)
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
		fmt.Fprintf(w, `{"servers":[{"addr":"\u001b[2Jevil:1","key":%q,"active":true},{"addr":"\u001b[2Jevil:2","key":%q}]}`, trust.PublicKey(key), trust.Key{1})
	}))
	h.TLS, _ = transport.ServerConfig(key)
	h.StartTLS()
	defer h.Close()
	l, err := trust.Create(admin, "home", netip.MustParsePrefix("100.80.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	srv := trust.Server{Addr: h.Listener.Addr().String(), Key: trust.PublicKey(key)}
	e, _ := l.SignServers(admin, []trust.Server{srv})
	l.Append(e)
	c, _ := api.NewClient(admin, srv)
	list, err := (&session{client: c, log: l}).serverStates(t.Context())
	if err != nil || len(list) != 1 || list[0].Server != srv {
		t.Fatalf("got %+v, %v", list, err)
	}
	if a := advice(4, 3, 2); strings.Contains(a, "can fail without") {
		t.Errorf("four servers, one voter down: %s", a)
	}
}
