package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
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
	if f.srv, err = Open(Config{Path: f.path, Heartbeat: 50 * time.Millisecond}); err != nil {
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
	c, err := api.NewClient(k, trust.Server{Addr: f.addr, Key: f.srv.Key()})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(c.Close)
	return c
}

// fetch downloads the whole log without verifying it.
func (f *fixture) fetch(k ed25519.PrivateKey, n int) (all []trust.Signed, err error) {
	err = f.as(k).Log(f.Context(), n, func(p []trust.Signed) error { all = append(all, p...); return nil })
	return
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

// A server that is slow to start still answers the claim with what happened:
// the network is stored by then, and saying otherwise would leave the admin
// with a key and no network.
func TestClaimWaitsForASlowStart(t *testing.T) {
	t.Parallel()
	f := &fixture{T: t, admin: trust.NewSigningKey()}
	var err error
	// Alone, a server takes at least this long to choose itself.
	slow := func(c *raft.Config) {
		c.HeartbeatTimeout, c.ElectionTimeout = leaderWait+time.Second, leaderWait+time.Second
	}
	if f.srv, err = Open(Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond, tune: slow}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done; f.srv.Close() })

	began := time.Now()
	f.claim()
	if took := time.Since(began); took < leaderWait {
		t.Fatalf("the server was active after %v: this test did not make it slow", took.Round(time.Millisecond))
	}
	if all, err := f.fetch(f.admin, 0); err != nil || len(all) != 1 {
		t.Fatalf("after the claim the log has %d entries: %v", len(all), err)
	}
}

func TestAccess(t *testing.T) {
	f := start(t)
	_, err := f.fetch(f.admin, 0)
	f.status(err, 404)
	f.claim()
	dev, stranger := f.device("a", 1), trust.NewSigningKey()

	_, err = f.fetch(stranger, 0)
	f.status(err, 403)
	_, err = f.as(stranger).Sync(t.Context(), 0, "", 0)
	f.status(err, 403)
	for _, k := range []ed25519.PrivateKey{stranger, dev} {
		_, err = f.as(k).Pending(t.Context())
		f.status(err, 403)
		_, err = f.as(k).Announcements(t.Context())
		f.status(err, 403)
		e, err := f.log.SignRevokeDevice(k, trust.PublicKey(dev))
		f.ok(err)
		f.status(f.as(k).Submit(t.Context(), e), 403)
	}
	// An entry captured from the admin cannot be submitted by someone else.
	e, err := f.log.SignRevokeDevice(f.admin, trust.PublicKey(dev))
	f.ok(err)
	f.status(f.as(dev).Submit(t.Context(), e), 400)
	_, err = f.fetch(dev, 99)
	f.status(err, 409)
}

func TestSignInSettingsAndSize(t *testing.T) {
	f := start(t)
	f.claim()
	stranger := trust.NewSigningKey()
	c := f.as(stranger)
	set := func(issuer string) trust.Hash {
		e, err := f.log.SignSignIn(f.admin, trust.SignIn{Issuer: issuer, ClientID: "x"})
		f.submit(e, err)
		return trust.EntryHash(e)
	}
	old := set("https://old.example.com")
	id := set("https://id.example.com")
	if s, err := c.SignIn(t.Context(), id); err != nil || s.Issuer != "https://id.example.com" {
		t.Errorf("%+v %v", s, err)
	}
	for _, x := range []trust.Hash{old, {}, f.log.ID()} {
		_, err := c.SignIn(t.Context(), x)
		f.status(err, 404)
	}

	req, err := trust.SignJoin(stranger, trust.JoinRequest{Network: f.log.ID(), Name: "a", WireGuard: trust.Key{1}})
	f.ok(err)
	f.status(c.RequestJoin(t.Context(), req, strings.Repeat("a", maxToken+1)), 400)
	f.ok(c.RequestJoin(t.Context(), req, strings.Repeat("a", maxToken)))
}

func TestWrongServerKey(t *testing.T) {
	f := start(t)
	c, err := api.NewClient(f.admin, trust.Server{Addr: f.addr, Key: trust.PublicKey(trust.NewSigningKey())})
	f.ok(err)
	if err := c.Log(t.Context(), 0, nil); err == nil || api.IsStatus(err, 404) {
		t.Fatalf("talked to a server with the wrong key: %v", err)
	}
}

// An admin's computer keeps an entry that it could not send, and may send it a
// day later. It says so, because an old time is a wrong clock otherwise.
func TestOldEntryIsTakenFromAnAdmin(t *testing.T) {
	f := start(t)
	var err error
	f.log, err = trust.CreateAt(f.admin, "home", netip.MustParsePrefix("100.80.0.0/16"), time.Now().Add(-48*time.Hour))
	f.ok(err)
	genesis := f.log.Since(0)[0]
	v, err := json.Marshal(genesis)
	f.ok(err)
	f.ok(f.srv.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bucketMeta)
		return errors.Join(tx.Bucket(bucketLog).Put(index(0), v), meta.Put(keyGenesis, v), meta.Delete(keyClaim))
	}))
	f.stop()
	f.run()

	// dated gives e another time and signs it again.
	dated := func(by ed25519.PrivateKey, e trust.Signed, at time.Time) trust.Signed {
		var p map[string]json.RawMessage
		f.ok(json.Unmarshal(e.Payload, &p))
		p["time"] = json.RawMessage(strconv.FormatInt(at.Unix(), 10))
		b, err := json.Marshal(p)
		f.ok(err)
		return trust.Signed{Payload: b, Sig: ed25519.Sign(by, append([]byte("knock-knock/entry/v1\x00"), b...))}
	}
	k := trust.NewSigningKey()
	e, err := f.log.SignInvite(f.admin, trust.Invite{Key: trust.PublicKey(k), Uses: 2, Expires: time.Now().Add(time.Hour).Unix()})
	f.ok(err)
	c := f.as(f.admin)
	f.status(c.SubmitAgain(t.Context(), dated(f.admin, e, time.Now().Add(time.Hour))), 400)
	e = dated(f.admin, e, time.Now().Add(-24*time.Hour))
	f.status(c.Submit(t.Context(), e), 400)
	f.ok(c.SubmitAgain(t.Context(), e))
	f.ok(f.log.Append(e))

	// The holder of an invite cannot choose when it was used.
	req, err := trust.SignJoin(trust.NewSigningKey(), trust.JoinRequest{Network: f.log.ID(), Name: "a", WireGuard: trust.Key{1}})
	f.ok(err)
	e, err = f.log.SignDevice(k, req)
	f.ok(err)
	f.status(f.as(k).SubmitAgain(t.Context(), dated(k, e, time.Now().Add(-23*time.Hour))), 400)
	f.ok(f.as(k).SubmitAgain(t.Context(), e))
}

func TestExpiredInviteIsRefused(t *testing.T) {
	f := start(t)
	f.claim()
	k := trust.NewSigningKey()
	f.submit(f.log.SignInvite(f.admin, trust.Invite{Key: trust.PublicKey(k), Uses: 1, Expires: time.Now().Unix() + 2}))
	_, err := f.fetch(k, 0)
	f.ok(err)
	time.Sleep(2100 * time.Millisecond)
	_, err = f.fetch(k, 0)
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
	e, err := f.fetch(dev, 0)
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
	c, err := api.NewClient(trust.NewSigningKey(), trust.Server{Addr: evil.Listener.Addr().String(), Key: trust.PublicKey(key)})
	if err != nil {
		t.Fatal(err)
	}
	gerr := c.Log(t.Context(), 0, nil)
	perr := c.Submit(t.Context(), trust.Signed{})
	if !api.IsStatus(gerr, 307) || !api.IsStatus(perr, 307) || len(hit) != 0 {
		t.Fatalf("%v, %v, %d requests forwarded", gerr, perr, len(hit))
	}
}

func TestDevicesCannotBloatTheNetwork(t *testing.T) {
	f := start(t)
	f.claim()
	dev := f.device("a", 1)
	c := f.as(dev)
	pad := func(s trust.Signed, n int) trust.Signed {
		s.Payload = append(s.Payload, make([]byte, n)...)
		for i := len(s.Payload) - n; i < len(s.Payload); i++ {
			s.Payload[i] = ' '
		}
		s.Sig = ed25519.Sign(dev, append([]byte("knock-knock/announce/v1\x00"), s.Payload...))
		return s
	}
	s, err := trust.SignAnnouncement(dev, trust.Announcement{Network: f.log.ID(), Time: time.Now().UnixMilli()})
	f.ok(err)
	f.status(c.Announce(t.Context(), pad(s, 10<<10)), 400)
	f.status(c.Announce(t.Context(), pad(s, 380<<10)), 400)
	f.ok(c.Announce(t.Context(), pad(s, 10)))
}

func TestLongLogArrivesInPages(t *testing.T) {
	f := start(t)
	f.claim()
	dev := f.device("a", 1)
	p := trust.Policy{}
	for range 1000 {
		p.Rules = append(p.Rules, trust.Rule{From: []trust.Subject{trust.Everyone}, To: []trust.Subject{trust.Everyone},
			Allow: []trust.Access{{Proto: trust.Any}}, Note: strings.Repeat("n", 190)})
	}
	for range 20 { // about 5 MB
		f.submit(f.log.SignPolicy(f.admin, p))
	}
	got, err := f.fetch(dev, 0)
	f.ok(err)
	if len(got) != f.log.Len() {
		t.Fatalf("got %d of %d entries", len(got), f.log.Len())
	}
	r, err := f.as(dev).Sync(t.Context(), 0, "", 0)
	f.ok(err)
	if len(r.Entries) == 0 || len(r.Entries) == f.log.Len() {
		t.Fatalf("one response has %d entries", len(r.Entries))
	}
}

func TestServerMessagesAreMadeSafe(t *testing.T) {
	key := trust.NewSigningKey()
	cfg, err := transport.ServerConfig(key)
	if err != nil {
		t.Fatal(err)
	}
	evil := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte(`{"error":"hi\u001b[2J\u009b\r\n there"}`))
	}))
	evil.TLS = cfg
	evil.StartTLS()
	defer evil.Close()
	c, err := api.NewClient(trust.NewSigningKey(), trust.Server{Addr: evil.Listener.Addr().String(), Key: trust.PublicKey(key)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Log(t.Context(), 0, nil); err == nil || err.Error() != "hi[2J there" {
		t.Fatalf("%q", err)
	}
}
