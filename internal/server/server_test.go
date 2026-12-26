package server

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"knock-knock/internal/api"
	"knock-knock/internal/transport"
	"knock-knock/internal/trust"
)

type fixture struct {
	*testing.T
	path  string
	srv   *Server
	addr  string
	admin ed25519.PrivateKey
	log   *trust.Log
	stop  func()
}

func start(t *testing.T) *fixture {
	f := &fixture{T: t, path: filepath.Join(t.TempDir(), "s.db"), admin: trust.NewSigningKey()}
	f.run()
	t.Cleanup(func() { f.stop() })
	return f
}

func (f *fixture) run() {
	f.Helper()
	var err error
	if f.srv, err = Open(f.path); err != nil {
		f.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	f.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.srv.Serve(ctx, ln) }()
	f.stop = func() { cancel(); <-done; f.srv.Close() }
}

func (f *fixture) as(k ed25519.PrivateKey) *api.Client {
	c, err := api.NewClient(f.addr, f.srv.Key(), k)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(c.Close)
	return c
}

func (f *fixture) claim() {
	f.Helper()
	var err error
	if f.log, err = trust.Create(f.admin, "home", netip.MustParsePrefix("100.80.0.0/16")); err != nil {
		f.Fatal(err)
	}
	code, _ := f.srv.ClaimCode()
	f.ok(f.as(f.admin).Claim(f.Context(), code, f.log.Since(0)[0]))
}

func (f *fixture) ok(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) status(err error, want int) {
	f.Helper()
	if !api.IsStatus(err, want) {
		f.Fatalf("got %v, want HTTP %d", err, want)
	}
}

func (f *fixture) submit(e trust.Signed, err error) {
	f.Helper()
	f.ok(err)
	f.ok(f.as(f.admin).Submit(f.Context(), e))
	f.ok(f.log.Append(e))
}

func (f *fixture) device(name string, wg byte) ed25519.PrivateKey {
	f.Helper()
	k := trust.NewSigningKey()
	req, err := trust.SignJoin(k, trust.JoinRequest{Network: f.log.ID(), Name: name, WireGuard: trust.Key{wg}})
	f.ok(err)
	f.submit(f.log.SignDevice(f.admin, req))
	return k
}

func TestClaim(t *testing.T) {
	f := start(t)
	l, _ := trust.Create(f.admin, "x", netip.MustParsePrefix("10.0.0.0/24"))
	f.status(f.as(f.admin).Claim(t.Context(), trust.Key{1}, l.Since(0)[0]), 403)
	code, _ := f.srv.ClaimCode()
	f.status(f.as(trust.NewSigningKey()).Claim(t.Context(), code, l.Since(0)[0]), 403)
	f.claim()
	f.status(f.as(f.admin).Claim(t.Context(), code, l.Since(0)[0]), 409)
}

func TestAccess(t *testing.T) {
	f := start(t)
	_, err := f.as(f.admin).Log(t.Context(), 0)
	f.status(err, 404)
	f.claim()
	dev, stranger := f.device("a", 1), trust.NewSigningKey()

	_, err = f.as(stranger).Log(t.Context(), 0)
	f.status(err, 403)
	_, err = f.as(stranger).Sync(t.Context(), 0, "", 0)
	f.status(err, 403)
	for _, k := range []ed25519.PrivateKey{stranger, dev} {
		_, err = f.as(k).Pending(t.Context())
		f.status(err, 403)
		e, err := f.log.SignRevokeDevice(k, trust.PublicKey(dev))
		f.ok(err)
		f.status(f.as(k).Submit(t.Context(), e), 403)
	}
	// An entry captured from the admin cannot be submitted by someone else.
	e, err := f.log.SignRevokeDevice(f.admin, trust.PublicKey(dev))
	f.ok(err)
	f.status(f.as(dev).Submit(t.Context(), e), 400)
	_, err = f.as(dev).Log(t.Context(), 99)
	f.status(err, 409)
}

func TestWrongServerKey(t *testing.T) {
	f := start(t)
	c, err := api.NewClient(f.addr, trust.PublicKey(trust.NewSigningKey()), f.admin)
	f.ok(err)
	if _, err := c.Log(t.Context(), 0); err == nil || api.IsStatus(err, 404) {
		t.Fatalf("talked to a server with the wrong key: %v", err)
	}
}

func TestExpiredInviteIsRefused(t *testing.T) {
	f := start(t)
	f.claim()
	k := trust.NewSigningKey()
	f.submit(f.log.SignInvite(f.admin, trust.Invite{Key: trust.PublicKey(k), Uses: 1, Expires: time.Now().Unix() + 2}))
	_, err := f.as(k).Log(t.Context(), 0)
	f.ok(err)
	time.Sleep(2100 * time.Millisecond)
	_, err = f.as(k).Log(t.Context(), 0)
	f.status(err, 403)
}

func TestRevocationEndsOpenPoll(t *testing.T) {
	f := start(t)
	f.claim()
	dev := f.device("a", 1)
	c := f.as(dev)
	r, err := c.Sync(t.Context(), f.log.Len(), "", 0)
	f.ok(err)
	done := make(chan error, 1)
	go func() {
		_, err := c.Sync(context.Background(), f.log.Len(), r.Epoch, r.Cursor)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	f.submit(f.log.SignRevokeDevice(f.admin, trust.PublicKey(dev)))
	select {
	case err := <-done:
		f.status(err, 403)
	case <-time.After(5 * time.Second):
		t.Fatal("poll stayed open")
	}
}

func TestAnnouncementsReachOthersAndCannotBeForged(t *testing.T) {
	f := start(t)
	f.claim()
	a, b := f.device("a", 1), f.device("b", 2)
	s, err := trust.SignAnnouncement(a, trust.Announcement{Network: f.log.ID(), Time: time.Now().UnixMilli()})
	f.ok(err)
	f.status(f.as(b).Announce(t.Context(), s), 400)
	f.ok(f.as(a).Announce(t.Context(), s))
	f.status(f.as(a).Announce(t.Context(), s), 400) // replay
	r, err := f.as(b).Sync(t.Context(), f.log.Len(), "", 0)
	f.ok(err)
	if len(r.Announcements) != 1 {
		t.Fatalf("got %d announcements", len(r.Announcements))
	}
}

func TestRestart(t *testing.T) {
	f := start(t)
	f.claim()
	dev, key := f.device("a", 1), f.srv.Key()
	f.stop()
	f.run()
	if f.srv.Key() != key {
		t.Fatal("server key changed")
	}
	if _, unclaimed := f.srv.ClaimCode(); unclaimed {
		t.Fatal("server can be claimed again after a restart")
	}
	e, err := f.as(dev).Log(t.Context(), 0)
	f.ok(err)
	if len(e) != f.log.Len() {
		t.Fatalf("got %d entries, want %d", len(e), f.log.Len())
	}
}

func TestClaimRejectsWrongClock(t *testing.T) {
	f := start(t)
	code, _ := f.srv.ClaimCode()
	l, err := trust.CreateAt(f.admin, "x", netip.MustParsePrefix("10.0.0.0/24"), time.Now().Add(24*time.Hour))
	f.ok(err)
	f.status(f.as(f.admin).Claim(t.Context(), code, l.Since(0)[0]), 400)
	f.claim() // still possible once the clock is right
}

func TestClientIgnoresRedirects(t *testing.T) {
	hit := make(chan struct{}, 9)
	lan := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit <- struct{}{} }))
	defer lan.Close()
	key := trust.NewSigningKey()
	cfg, err := transport.ServerConfig(key)
	if err != nil {
		t.Fatal(err)
	}
	evil := httptest.NewUnstartedServer(http.RedirectHandler(lan.URL, http.StatusTemporaryRedirect))
	evil.TLS = cfg
	evil.StartTLS()
	defer evil.Close()
	c, err := api.NewClient(evil.Listener.Addr().String(), trust.PublicKey(key), trust.NewSigningKey())
	if err != nil {
		t.Fatal(err)
	}
	_, gerr := c.Log(t.Context(), 0)
	perr := c.Submit(t.Context(), trust.Signed{})
	if !api.IsStatus(gerr, 307) || !api.IsStatus(perr, 307) || len(hit) != 0 {
		t.Fatalf("%v, %v, %d requests forwarded", gerr, perr, len(hit))
	}
}
