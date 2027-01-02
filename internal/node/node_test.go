package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/server"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// network is a real server behind a front end that tests can make hostile.
type network struct {
	*testing.T
	srv    *server.Server
	front  *http.Server
	key    ed25519.PrivateKey
	addr   string
	admin  ed25519.PrivateKey
	client *api.Client
	log    *trust.Log
	// tamper may rewrite any successful sync or log response.
	tamper atomic.Pointer[func(path string, r *api.SyncResponse)]
	// deaf is how many more answers to submitted entries are lost.
	deaf atomic.Int32
}

func newNetwork(t *testing.T) *network {
	n := &network{T: t, key: trust.NewSigningKey(), admin: trust.NewSigningKey()}
	var err error
	n.srv, err = server.Open(server.Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond})
	n.ok(err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	n.ok(err)
	n.addr = ln.Addr().String()
	cfg, err := transport.ServerConfig(n.key)
	n.ok(err)
	real := n.srv.Handler()
	n.front = &http.Server{TLSConfig: cfg, TLSNextProto: n.srv.NextProtos(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		real.ServeHTTP(rec, r)
		body := rec.Body.Bytes()
		if r.URL.Path == "/v1/entries" && n.deaf.Add(-1) >= 0 {
			panic(http.ErrAbortHandler)
		}
		if f := n.tamper.Load(); f != nil && rec.Code == 200 && r.Method == "GET" {
			var s api.SyncResponse
			json.Unmarshal(body, &s)
			(*f)(r.URL.Path, &s)
			body, _ = json.Marshal(s)
		}
		w.WriteHeader(rec.Code)
		w.Write(body)
	})}
	go n.front.ServeTLS(ln, "", "")
	t.Cleanup(func() { n.front.Close(); n.srv.Close() })

	n.log, err = trust.Create(n.admin, "home", netip.MustParsePrefix("100.80.0.0/16"))
	n.ok(err)
	n.client, err = api.NewClient(n.admin, n.server())
	n.ok(err)
	code, _ := n.srv.ClaimCode()
	n.ok(n.client.Claim(t.Context(), code, n.log.Since(0)[0]))
	n.policy("allow * -> *: any")
	return n
}

func (n *network) server() trust.Server {
	return trust.Server{Addr: n.addr, Key: trust.PublicKey(n.key)}
}

func (n *network) ok(err error) {
	n.Helper()
	if err != nil {
		n.Fatal(err)
	}
}

func (n *network) submit(sign func(*trust.Log) (trust.Signed, error)) {
	n.Helper()
	n.ok(Submit(n.Context(), n.client, n.log.ID(), n.log, sign))
}

func (n *network) policy(text string) {
	n.Helper()
	p, _, err := policy.Parse(text, n.log.Devices(), n.log.Routes())
	n.ok(err)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignPolicy(n.admin, p) })
}

func (n *network) link(kind string) link.Link {
	n.Helper()
	l := link.Link{Kind: kind, Servers: []trust.Server{n.server()}, Network: n.log.ID()}
	if kind == link.Invite {
		k := trust.NewSigningKey()
		l.Secret = trust.Key(k.Seed())
		n.submit(func(g *trust.Log) (trust.Signed, error) {
			return g.SignInvite(n.admin, trust.Invite{Key: trust.PublicKey(k), Uses: 1, Expires: time.Now().Unix() + 3600})
		})
	}
	return l
}

func (n *network) join(name string) Dir {
	n.Helper()
	dir := Dir(n.TempDir())
	_, err := Join(n.Context(), dir, n.link(link.Invite), name, -1, nil, nil)
	n.ok(err)
	return dir
}

type running struct {
	*Agent
	tun  *tuntest.ChannelTUN
	got  chan []byte
	done chan error
	stop func()
}

func (n *network) up(dir Dir) *running { n.Helper(); return n.start(dir, false) }

func (n *network) start(dir Dir, noUDP bool) *running { n.Helper(); return n.via(dir, noUDP, nil) }

// via announces only the address returned by front, given the real one.
func (n *network) via(dir Dir, noUDP bool, front func(netip.AddrPort) netip.AddrPort) *running {
	n.Helper()
	return n.with(dir, func(o *Options) {
		o.noUDP = noUDP
		if front != nil {
			o.Endpoints[0] = front(o.Endpoints[0])
		}
	})
}

func (n *network) with(dir Dir, change func(*Options)) *running {
	n.Helper()
	// Reserve a free port so the announced endpoint is known in advance.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	n.ok(err)
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	r := &running{tun: tuntest.NewChannelTUN(), got: make(chan []byte, 64), done: make(chan error, 1)}
	// Unlike a real interface, the fake one blocks WireGuard until packets are read.
	drain, stopDrain := context.WithCancel(context.Background())
	n.Cleanup(stopDrain)
	go func() {
		for {
			select {
			case p := <-r.tun.Inbound:
				select {
				case r.got <- p:
				default:
				}
			case <-drain.Done():
				return
			}
		}
	}()
	// Only at loopback: what other networks this computer is on, and which of
	// their addresses answers first, must not matter.
	opt := Options{Dir: dir, Tun: r.tun.TUN(), Port: port, allowLoopback: true, onlyEndpoints: true,
		Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))}}
	change(&opt)
	r.Agent, err = NewAgent(opt)
	n.ok(err)
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() { r.done <- r.Run(ctx); close(finished) }()
	var stopped atomic.Bool
	r.stop = func() {
		if stopped.CompareAndSwap(false, true) {
			cancel()
			<-finished
			r.Close()
		}
	}
	n.Cleanup(r.stop)
	return r
}

// ping sends packets from a to b and reports whether one arrives in time.
func ping(a, b *running, within time.Duration) bool {
	return deliver(a, b, tuntest.Ping(b.self.IP, a.self.IP), within)
}

// deliver sends msg into a until it comes out of b or time runs out.
func deliver(a, b *running, msg []byte, within time.Duration) bool {
	for len(b.got) > 0 {
		<-b.got // left over from an earlier ping
	}
	deadline := time.After(within)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case a.tun.Outbound <- msg:
		case <-deadline:
			return false
		}
		select {
		case got := <-b.got:
			if string(got) == string(msg) {
				return true
			}
		case <-tick.C:
		case <-deadline:
			return false
		}
	}
}

// eventually waits for longer than a device ever leaves between two tries to
// find a path, which is half a minute while there is traffic.
func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting: %s", what)
}

func TestTunnelLifecycle(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dirA, dirB := n.join("a"), n.join("b")
	a, b := n.up(dirA), n.up(dirB)
	if !ping(a, b, 20*time.Second) || !ping(b, a, 5*time.Second) {
		t.Fatal("no tunnel")
	}
	// A device added while others are running is picked up live.
	c := n.up(n.join("c"))
	if !ping(c, a, 20*time.Second) {
		t.Fatal("no tunnel to the new device")
	}
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, c.id.ID()) })
	eventually(t, "a to drop c", func() bool { s, _ := a.Status(); return len(s.Peers) == 1 })
	if ping(c, a, 2*time.Second) {
		t.Fatal("revoked device still gets through")
	}

	// With the server gone, traffic continues and a restarted device reconnects.
	n.front.Close()
	if !ping(a, b, 5*time.Second) {
		t.Fatal("tunnel depends on the server")
	}
	b.stop()
	// b returns on a new port and dials a using a's saved endpoint.
	b = n.up(dirB)
	if !ping(b, a, 20*time.Second) {
		t.Fatal("could not reconnect without the server")
	}
}

func TestApproval(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	shown := make(chan string, 1)
	dir := Dir(t.TempDir())
	type result struct {
		d   trust.Device
		err error
	}
	done := make(chan result, 1)
	go func() {
		d, err := Join(context.Background(), dir, n.link(link.Join), "laptop", -1, nil, func(f string) { shown <- f })
		done <- result{d, err}
	}()
	fp := <-shown
	reqs, err := n.client.Pending(t.Context())
	n.ok(err)
	if len(reqs) != 1 || trust.JoinFingerprint(reqs[0].Entry) != fp {
		t.Fatal("the admin sees a different fingerprint")
	}
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignDevice(n.admin, reqs[0].Entry) })
	if r := <-done; r.err != nil || r.d.Name != "laptop" {
		t.Fatalf("%+v", r)
	}
	if _, err := Join(t.Context(), dir, n.link(link.Join), "laptop", -1, nil, nil); err == nil {
		t.Fatal("enrolled twice")
	}
}

// A device without a browser can never finish signing in. Its code still works.
func TestApprovalWhileSigningIn(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	want := trust.SignIn{Issuer: "https://id.example.com", ClientID: "x"}
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSignIn(n.admin, want) })
	_, e := n.log.SignIn()
	l := n.link(link.Join)
	l.SignIn = trust.EntryHash(e)
	asked, ended, done := make(chan trust.SignIn, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := Join(context.Background(), Dir(t.TempDir()), l, "server", -1, func(ctx context.Context, s trust.SignIn, _ string) (string, error) {
			asked <- s
			<-ctx.Done()
			close(ended)
			return "", ctx.Err()
		}, func(string) {})
		done <- err
	}()
	if got := <-asked; got != want {
		t.Errorf("%+v", got)
	}
	reqs, err := n.client.Pending(t.Context())
	n.ok(err)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignDevice(n.admin, reqs[0].Entry) })
	n.ok(<-done)
	select {
	case <-ended:
	default:
		t.Error("still signing in after approval")
	}
}

func TestInterruptedInviteResumes(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dir, l := Dir(t.TempDir()), n.link(link.Invite)
	// Crash after the server accepts the device but before the log is saved.
	cut := func(path string, r *api.SyncResponse) {
		if path == "/v1/log" && len(r.Entries) > 3 {
			r.Entries = r.Entries[:3]
		} else if path == "/v1/log" && len(r.Entries) < 3 {
			r.Entries = nil // the page with the rest
		}
	}
	n.tamper.Store(&cut)
	if _, err := Join(t.Context(), dir, l, "a", -1, nil, nil); err == nil {
		t.Fatal("expected the first attempt to fail")
	}
	n.tamper.Store(nil)
	if _, err := Join(t.Context(), dir, l, "a", -1, nil, nil); err != nil {
		t.Fatalf("used invite could not be resumed: %v", err)
	}
}

func TestHostileServerCannotAddDevice(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a := n.up(n.join("a"))
	eventually(t, "a to connect", func() bool { s, _ := a.Status(); return s.Connected })

	// The server signs in its own device using a key it made up.
	evil := trust.NewSigningKey()
	req, err := trust.SignJoin(evil, trust.JoinRequest{Network: n.log.ID(), Name: "evil", WireGuard: trust.Key{66}})
	n.ok(err)
	n.refresh()
	real, err := n.log.SignInvite(n.admin, trust.Invite{Key: trust.Key{7}, Uses: 1, Expires: time.Now().Unix() + 60})
	n.ok(err)
	n.ok(n.log.Append(real))
	// Correct position and previous hash, so only the signature gives it away.
	forged, err := n.log.SignDevice(n.key, req)
	n.ok(err)
	inject := func(_ string, r *api.SyncResponse) {
		if len(r.Entries) > 0 {
			r.Entries = append(r.Entries, forged)
		}
	}
	n.tamper.Store(&inject)
	n.ok(n.client.Submit(t.Context(), real))
	eventually(t, "a to notice", func() bool {
		s, _ := a.Status()
		return strings.Contains(s.ServerError, "neither an admin nor an invite")
	})
	if s, _ := a.Status(); len(s.Peers) != 0 {
		t.Fatalf("accepted a forged device: %+v", s.Peers)
	}
	// A new device refuses the forged log too.
	n.tamper.Store(nil)
	l := n.link(link.Invite)
	n.tamper.Store(&inject)
	if _, err := Join(t.Context(), Dir(t.TempDir()), l, "b", -1, nil, nil); err == nil {
		t.Fatal("enrolled using a forged log")
	}
}

func (n *network) refresh() {
	n.Helper()
	_, err := Update(n.Context(), n.client, n.log.ID(), n.log)
	n.ok(err)
}

func TestWithheldRevocationIsNoticed(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a, b := n.up(n.join("a")), n.up(n.join("b"))
	c := n.join("c")
	id, err := c.LoadIdentity()
	n.ok(err)
	eventually(t, "all devices known", func() bool {
		s, _ := a.Status()
		u, _ := b.Status()
		return len(s.Peers) == 2 && len(u.Peers) == 2
	})
	n.refresh()
	hide := func(path string, r *api.SyncResponse) {
		if path == "/v1/sync" {
			r.Entries = nil
		}
	}
	b.stop()
	n.tamper.Store(&hide)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, id.ID()) })
	// b has the full log and says so in its signed announcement.
	s, err := trust.SignAnnouncement(b.id.Key(), trust.Announcement{Network: n.log.ID(), Time: time.Now().UnixMilli() + 1000, Entries: uint64(n.log.Len()), Head: n.log.Head()})
	n.ok(err)
	bc, err := api.NewClient(b.id.Key(), n.server())
	n.ok(err)
	n.ok(bc.Announce(t.Context(), s))
	eventually(t, "a to see that b is ahead", func() bool {
		st, _ := a.Status()
		for _, p := range st.Peers {
			if p.Name == "b" && p.Ahead {
				return true
			}
		}
		return false
	})
}

func TestRevokedDeviceStops(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dir := n.join("a")
	id, err := dir.LoadIdentity()
	n.ok(err)
	a := n.up(dir)
	eventually(t, "connected", func() bool { s, _ := a.Status(); return s.Connected })
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, id.ID()) })
	eventually(t, "a to be told", func() bool { s, _ := a.Status(); return strings.Contains(s.ServerError, "not authorized") })
	// If the revocation itself arrives, the device shuts down.
	a.stop()
	n.ok(dir.SaveLog(n.log))
	if _, err := NewAgent(Options{Dir: dir, Tun: tuntest.NewChannelTUN().TUN()}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v", err)
	}
}

func TestEndpointFiltering(t *testing.T) {
	l, err := trust.Create(trust.NewSigningKey(), "x", netip.MustParsePrefix("100.80.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	ok := (&Agent{}).dialable(l.Prefix())
	for s, want := range map[string]bool{
		"192.168.1.5:41820": true, "[2001:db8::1]:41820": true,
		"127.0.0.1:1": false, "0.0.0.0:1": false, "224.0.0.1:1": false, "10.0.0.1:0": false,
		"100.80.0.9:41820": false, "[::ffff:127.0.0.1]:1": false,
	} {
		if got := ok(netip.MustParseAddrPort(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func TestStatusAccess(t *testing.T) {
	for _, c := range []struct {
		uid, operator int
		want          bool
	}{{0, -1, true}, {501, 501, true}, {502, 501, false}, {-1, -1, false}, {501, 0, false}} {
		if mayRead(c.uid, c.operator) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestForkIsNoticed(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a, b := n.up(n.join("a")), n.up(n.join("b"))
	id, err := n.join("c").LoadIdentity()
	n.ok(err)
	eventually(t, "all devices known", func() bool {
		s, _ := a.Status()
		return len(s.Peers) == 2 && s.Peers[0].Connected && !s.Peers[0].Forked
	})
	b.stop()
	n.refresh()
	// The server kept an entry it told the admin had failed, and gives it to a
	// in place of the revocation. Both histories are the same length.
	kept, err := n.log.SignInvite(n.admin, trust.Invite{Key: trust.Key{7}, Uses: 1, Expires: time.Now().Unix() + 60})
	n.ok(err)
	swap := func(path string, r *api.SyncResponse) {
		if path == "/v1/sync" && len(r.Entries) > 0 {
			r.Entries = []trust.Signed{kept}
		}
	}
	n.tamper.Store(&swap)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, id.ID()) })
	s, err := trust.SignAnnouncement(b.id.Key(), trust.Announcement{Network: n.log.ID(), Time: time.Now().UnixMilli() + 1000, Entries: uint64(n.log.Len()), Head: n.log.Head()})
	n.ok(err)
	bc, err := api.NewClient(b.id.Key(), n.server())
	n.ok(err)
	n.ok(bc.Announce(t.Context(), s))
	eventually(t, "a to notice the fork", func() bool {
		st, _ := a.Status()
		for _, p := range st.Peers {
			if p.Name == "b" && p.Forked && !p.Ahead {
				return true
			}
		}
		return false
	})
}

func TestFailedSaveIsRetried(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root ignores directory permissions, and Windows has none of this kind")
	}
	n := newNetwork(t)
	dir := n.join("a")
	id, err := n.join("b").LoadIdentity()
	n.ok(err)
	a := n.up(dir)
	eventually(t, "a to know b", func() bool { s, _ := a.Status(); return s.Connected && len(s.Peers) == 1 })
	n.ok(os.Chmod(string(dir), 0o500))
	t.Cleanup(func() { os.Chmod(string(dir), 0o700) })
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, id.ID()) })
	eventually(t, "the save to fail", func() bool { s, _ := a.Status(); return strings.Contains(s.ServerError, "cannot save") })
	if s, _ := a.Status(); len(s.Peers) != 0 {
		t.Fatal("revocation waited for the disk")
	}
	n.ok(os.Chmod(string(dir), 0o700))
	n.front.Close() // the retry must not need the server
	eventually(t, "the revocation to be saved", func() bool {
		l, err := dir.LoadLog(n.log.ID())
		return err == nil && l.Len() == n.log.Len()
	})
}

func TestRunEndsWhenInterfaceDies(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a := n.up(n.join("a"))
	a.engine.dev.Close() // what WireGuard does when reading the interface fails
	select {
	case err := <-a.done:
		if err == nil || !strings.Contains(err.Error(), "interface") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still running without an interface")
	}
}

func TestBusyPortFallsBack(t *testing.T) {
	// Held the way another program holds it. Windows lets a socket for
	// both kinds of address share its port with one for each kind.
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	busy := pc.LocalAddr().(*net.UDPAddr).Port
	for range 20 { // the order of the interface event varies
		e, err := newEngine(tuntest.NewChannelTUN().TUN(), conn.NewStdNetBind(), NewIdentity().WireGuard, busy)
		if err != nil {
			t.Fatal(err)
		}
		port, _, err := e.stats()
		e.close()
		if err != nil || port == 0 || port == busy {
			t.Fatalf("port %d, %v", port, err)
		}
	}
}

func TestDirLock(t *testing.T) {
	d := Dir(t.TempDir())
	unlock, err := d.Lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Lock(); err == nil {
		t.Fatal("locked twice")
	}
	unlock()
	if unlock, err = d.Lock(); err != nil {
		t.Fatal(err)
	}
	unlock() // Windows does not remove a folder with an open file in it
}

func (r *running) pathTo(name string) string {
	s, _ := r.Status()
	for _, p := range s.Peers {
		if p.Name == name {
			return p.Path
		}
	}
	return "unknown"
}

func TestRelayThenDirectThenRelay(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a, b := n.start(n.join("a"), true), n.start(n.join("b"), true)
	if !ping(a, b, 15*time.Second) || !ping(b, a, 5*time.Second) {
		t.Fatal("no connection through the relay")
	}
	if p := a.pathTo("b"); p != "relay" {
		t.Fatalf("path is %q", p)
	}
	started, _ := a.Status()

	a.bind.DisableUDP(false)
	b.bind.DisableUDP(false)
	a.bind.Reprobe()
	eventually(t, "a direct path", func() bool { return a.pathTo("b") == "direct" && b.pathTo("a") == "direct" })
	if !ping(a, b, 2*time.Second) {
		t.Fatal("direct path does not carry traffic")
	}

	// Losing UDP in the middle of traffic falls back without a new handshake.
	b.bind.DisableUDP(true)
	if !ping(a, b, 8*time.Second) {
		t.Fatal("did not fall back to the relay")
	}
	eventually(t, "the dead path to be dropped", func() bool { ping(a, b, time.Second); return a.pathTo("b") == "relay" })
	ended, _ := a.Status()
	if !started.Peers[0].Handshake.Equal(ended.Peers[0].Handshake) {
		t.Fatal("changing path restarted the session")
	}
}

func TestRevocationClosesRelay(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	dirB := n.join("b")
	a, b := n.start(n.join("a"), true), n.start(dirB, true)
	if !ping(b, a, 15*time.Second) {
		t.Fatal("no connection through the relay")
	}
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, b.id.ID()) })
	eventually(t, "the relay to drop b", func() bool { return !b.bind.RelayConnected() })
	time.Sleep(3 * time.Second) // long enough for b to have retried
	if b.bind.RelayConnected() {
		t.Fatal("the relay let a revoked device back in")
	}
}

// middlebox forwards UDP to target and back. While drop is set, it passes
// probes but discards everything else, like a hostile hop or a strict firewall.
func middlebox(t *testing.T, drop *atomic.Bool) func(netip.AddrPort) netip.AddrPort {
	return func(target netip.AddrPort) netip.AddrPort {
		front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { front.Close() })
		pass := func(b []byte) bool { return !drop.Load() || strings.HasPrefix(string(b), "KNK1") }
		go func() {
			back := map[netip.AddrPort]*net.UDPConn{}
			buf := make([]byte, 2048)
			for {
				k, from, err := front.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				c := back[from]
				if c == nil {
					if c, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target)); err != nil {
						return
					}
					t.Cleanup(func() { c.Close() })
					back[from] = c
					go func() {
						buf := make([]byte, 2048)
						for {
							k, err := c.Read(buf)
							if errors.Is(err, net.ErrClosed) {
								return
							}
							if err == nil && pass(buf[:k]) {
								front.WriteToUDPAddrPort(buf[:k], from)
							}
						}
					}()
				}
				if pass(buf[:k]) {
					c.Write(buf[:k])
				}
			}
		}()
		return front.LocalAddr().(*net.UDPAddr).AddrPort()
	}
}

func TestPathThatDropsTraffic(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	var drop atomic.Bool
	drop.Store(true)
	a, b := n.via(n.join("a"), false, middlebox(t, &drop)), n.via(n.join("b"), false, middlebox(t, &drop))
	// From the start: the path answers probes, but nothing may be lost to it.
	for i := range 6 {
		if !ping(a, b, 10*time.Second) || !ping(b, a, 2*time.Second) {
			t.Fatalf("round %d: traffic is lost", i)
		}
		if a.pathTo("b") == "direct" {
			t.Fatal("trusts a path that carries nothing")
		}
		time.Sleep(300 * time.Millisecond)
	}
	eventually(t, "a to give up on the path", func() bool { ping(a, b, time.Second); return !a.bind.Status(b.id.ID()).Testing })
}

func TestPathThatTurnsBad(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	var drop atomic.Bool
	a, b := n.via(n.join("a"), false, middlebox(t, &drop)), n.via(n.join("b"), false, middlebox(t, &drop))
	eventually(t, "a direct path", func() bool {
		ping(a, b, time.Second)
		return a.pathTo("b") == "direct" && b.pathTo("a") == "direct"
	})
	drop.Store(true)
	start := time.Now()
	if !ping(a, b, 8*time.Second) {
		t.Fatal("no recovery")
	}
	t.Logf("recovered in %v", time.Since(start).Round(100*time.Millisecond))
	for range 10 {
		if !ping(a, b, 4*time.Second) {
			t.Fatal("lost again after recovering")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func linked(r *running) (n int) {
	s, _ := r.Status()
	for _, p := range s.Peers {
		if p.Linked {
			n++
		}
	}
	return
}

func TestPolicyIsEnforced(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	n.policy("")
	a, b, c := n.up(n.join("a")), n.up(n.join("b")), n.up(n.join("c"))
	eventually(t, "devices to know each other", func() bool { s, _ := a.Status(); return s.Connected && len(s.Peers) == 2 })
	if linked(a) != 0 || ping(a, b, 2*time.Second) {
		t.Fatal("reachable without a rule")
	}
	n.refresh()
	n.policy("allow a -> b: icmp")
	if !ping(a, b, 15*time.Second) {
		t.Fatal("rule does not open access")
	}
	if ping(b, a, 2*time.Second) {
		t.Fatal("rule works backwards")
	}
	if linked(c) != 0 || linked(a) != 1 {
		t.Fatal("unrelated device is connected")
	}
	s, _ := b.Status()
	if len(s.Blocked) == 0 || s.Blocked[0].Peer != "a" || s.Blocked[0].Service != "icmp" || s.Blocked[0].Inbound {
		t.Fatalf("blocked: %+v", s.Blocked)
	}

	// A device that ignores its own rules is stopped by the receiver.
	b.filter.Set(filter.Rules{Peers: map[netip.Addr]filter.Peer{a.self.IP: {ID: a.self.Identity, In: allow(t), Out: allow(t)}}})
	if ping(b, a, 2*time.Second) {
		t.Fatal("receiver trusts the sender's filter")
	}
	s, _ = a.Status()
	if len(s.Blocked) == 0 || !s.Blocked[0].Inbound {
		t.Fatalf("blocked: %+v", s.Blocked)
	}

	n.policy("allow c -> b: icmp")
	eventually(t, "a to be cut off", func() bool { return linked(a) == 0 })
	if ping(a, b, 2*time.Second) {
		t.Fatal("access survived its rule")
	}
	if !ping(c, b, 15*time.Second) {
		t.Fatal("new rule has no effect")
	}

	// Groups change access without touching the policy.
	n.policy("allow @ops -> b: icmp")
	eventually(t, "c to be cut off", func() bool { return linked(c) == 0 })
	n.submit(func(l *trust.Log) (trust.Signed, error) {
		return l.SignSetGroups(n.admin, a.self.Identity, []string{"ops"})
	})
	if !ping(a, b, 15*time.Second) {
		t.Fatal("joining the group gave no access")
	}
}

func allow(t *testing.T) policy.Set {
	p, _, err := policy.Parse("allow * -> *: any", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return policy.Between(&p, trust.Device{}, trust.Device{})
}

func TestRestartRemembersWithdrawnAccess(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	n.policy("")
	dirA, dirB := n.join("a"), n.join("b")
	n.refresh()
	n.policy("allow a -> b: tcp/22\nallow b -> a: tcp/443")
	n.policy("allow b -> a: tcp/443")
	id, err := dirA.LoadIdentity()
	n.ok(err)
	n.ok(dirB.SaveLog(n.log))
	b, err := NewAgent(Options{Dir: dirB, Tun: tuntest.NewChannelTUN().TUN()})
	n.ok(err)
	defer b.Close()
	if was := b.past[id.ID()]; !was.in.TCP(22) || !was.out.TCP(443) || was.in.TCP(23) {
		t.Fatalf("remembers in %v, out %v", was.in, was.out)
	}
}

func TestHostileServerCannotFillMemory(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	l := n.link(link.Invite)
	endless := func(path string, r *api.SyncResponse) {
		if path == "/v1/log" && len(r.Entries) == 0 {
			r.Entries = n.log.Since(0)
		}
	}
	n.tamper.Store(&endless)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := Join(ctx, Dir(t.TempDir()), l, "a", -1, nil, nil); err == nil || ctx.Err() != nil {
		t.Fatalf("kept downloading: %v", err)
	}
}

// An answer can get lost when a server fails. The entry must neither be lost
// nor added twice.
func TestLostAnswers(t *testing.T) {
	n := newNetwork(t)
	n.deaf.Store(3)
	before := n.log.Len()
	made := 0
	n.submit(func(l *trust.Log) (trust.Signed, error) {
		made++
		return l.SignInvite(n.admin, trust.Invite{Key: trust.PublicKey(trust.NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 3600})
	})
	fresh, err := Update(t.Context(), n.client, n.log.ID(), nil)
	n.ok(err)
	if made != 1 || n.log.Len() != before+1 || fresh.Head() != n.log.Head() {
		t.Fatalf("signed %d entries; the log grew from %d to %d, and %d on the server", made, before, n.log.Len(), fresh.Len())
	}
	n.deaf.Store(0)
}

func TestDeviceFollowsTheListOfServers(t *testing.T) {
	n := newNetwork(t)
	dir := n.join("a")
	a := n.up(dir)
	// The first one listed does not answer.
	gone := trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{7}}
	n.submit(func(l *trust.Log) (trust.Signed, error) {
		return l.SignServers(n.admin, []trust.Server{gone, n.server()})
	})
	follows := func(a *Agent) bool {
		s, err := a.Status()
		return err == nil && slices.Equal(*a.servers.Load(), []trust.Server{gone, n.server()}) && s.Connected && s.Server == n.addr && a.bind.RelayConnected()
	}
	eventually(t, "the device to use the new list", func() bool { return follows(a.Agent) })
	// It remembers the list, and the server that works is found again.

	a.stop()
	b := n.up(dir)
	eventually(t, "the restarted device to connect", func() bool { return follows(b.Agent) })
	// A link names them all, and works although the first is gone.
	l := n.link(link.Invite)
	l.Servers = []trust.Server{gone, n.server()}
	_, err := Join(t.Context(), Dir(t.TempDir()), l, "c", -1, nil, nil)
	n.ok(err)
}

// Expiry needs no server: each device goes by its own clock. Renewal is an
// admin's signature, and the expired device still hears of it.
func TestExpiredDeviceIsCutOffUntilRenewed(t *testing.T) {
	clockCheck = 100 * time.Millisecond
	n := newNetwork(t)
	dirA, dirB := n.join("a"), n.join("b")
	a, b := n.up(dirA), n.up(dirB)
	if !ping(a, b, 20*time.Second) {
		t.Fatal("no tunnel")
	}
	end := time.Now().Add(3 * time.Second)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSetExpiry(n.admin, b.id.ID(), end) })
	eventually(t, "both to hear of the expiry", func() bool {
		x, _ := a.Status()
		y, _ := b.Status()
		return x.Entries == n.log.Len() && !y.Expires.IsZero()
	})
	if !ping(a, b, 5*time.Second) {
		t.Fatal("cut off before it expired")
	}
	n.front.Close() // from here on, no server can help or hinder
	time.Sleep(time.Until(end) + time.Second)
	linked := func(r *running) bool { s, _ := r.Status(); return len(s.Peers) > 0 && s.Peers[0].Linked }
	eventually(t, "both to cut the tunnel", func() bool { return !linked(a) && !linked(b) })
	if ping(a, b, 2*time.Second) || ping(b, a, 2*time.Second) {
		t.Fatal("an expired device still gets through")
	}
}

func TestRenewedDeviceReturns(t *testing.T) {
	clockCheck = 100 * time.Millisecond
	n := newNetwork(t)
	a, b := n.up(n.join("a")), n.up(n.join("b"))
	if !ping(a, b, 20*time.Second) {
		t.Fatal("no tunnel")
	}
	end := time.Now().Add(2 * time.Second)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSetExpiry(n.admin, b.id.ID(), end) })
	time.Sleep(time.Until(end) + time.Second)
	eventually(t, "b to be cut off", func() bool { s, _ := a.Status(); return !s.Peers[0].Linked })
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSetExpiry(n.admin, b.id.ID(), time.Time{}) })
	if !ping(a, b, 20*time.Second) {
		t.Fatal("a renewed device stays cut off")
	}
}

// A device that does not say it runs what the rules require is refused by the
// others until it does, and the requirement is about what it opens, not about
// what may be opened on it.
func TestRequirementIsEnforcedByTheOthers(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	n.policy("")
	dirA, dirB := n.join("a"), n.join("b")
	n.refresh()
	n.policy("allow a -> b: icmp\nallow b -> a: icmp\nrequire a: knock 2.0+, linux 6.5+")
	says := func(dir Dir, r trust.Report) *running { return n.with(dir, func(o *Options) { o.report = &r }) }
	a := says(dirA, trust.Report{System: "linux", Release: "6.8.0-45-generic", Knock: "1.9.3"})
	b := says(dirB, trust.Report{System: "macos", Release: "15.1", Knock: "1.0"})
	eventually(t, "devices to know each other", func() bool { s, _ := a.Status(); return s.Connected && len(s.Peers) == 1 })
	if !ping(b, a, 15*time.Second) {
		t.Fatal("a requirement for a device closed its own doors")
	}
	if ping(a, b, 2*time.Second) {
		t.Fatal("an outdated device got in")
	}
	s, _ := b.Status()
	if len(s.Peers) != 1 || len(s.Peers[0].Unmet) != 1 || s.Peers[0].In != "nothing" || len(s.Unmet) != 0 {
		t.Fatalf("b says of a: %+v, of itself: %v", s.Peers, s.Unmet)
	}
	if s, _ := a.Status(); len(s.Unmet) != 1 || s.Peers[0].Out != "nothing" {
		t.Fatalf("a says of itself: %v, %+v", s.Unmet, s.Peers)
	}

	// The device believing that it passes is not enough: b goes by what a said.
	a.mu.Lock()
	a.report.Knock, a.dirty = "2.0.0", true
	n.ok(a.enforce())
	a.mu.Unlock()
	if ping(a, b, 2*time.Second) {
		t.Fatal("the receiver took the sender's word without hearing it")
	}

	// Once it is updated and says so, the door opens.
	a.stop()
	a = says(dirA, trust.Report{System: "linux", Release: "6.8.0-45-generic", Knock: "2.0.1"})
	if !ping(a, b, 20*time.Second) {
		t.Fatal("an updated device stays refused")
	}
	if s, _ := b.Status(); len(s.Peers[0].Unmet) != 0 {
		t.Fatalf("b still says of a: %v", s.Peers[0].Unmet)
	}

	// A device that announces nothing about itself does not pass.
	a.stop()
	a = says(dirA, trust.Report{})
	eventually(t, "b to hear that a says nothing", func() bool { s, _ := b.Status(); return len(s.Peers) == 1 && len(s.Peers[0].Unmet) == 2 })
	if ping(a, b, 2*time.Second) {
		t.Fatal("a device that says nothing about itself got in")
	}
}
