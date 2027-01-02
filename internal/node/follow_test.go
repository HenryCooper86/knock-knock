package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/server"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// fresh runs a server with no network at addr.
func (n *network) fresh(addr string) (*server.Server, trust.Server) {
	n.Helper()
	srv, err := server.Open(server.Config{Path: filepath.Join(n.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond})
	n.ok(err)
	var ln net.Listener
	eventually(n.T, "the address to be free", func() bool { ln, err = net.Listen("tcp", addr); return err == nil })
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx, ln); close(done) }()
	n.Cleanup(func() { stop(); <-done; srv.Close() })
	return srv, trust.Server{Addr: ln.Addr().String(), Key: srv.Key()}
}

// restore brings the network back from l on an empty server at addr, as an
// admin's computer does it. From then on the network is on that server.
func (n *network) restore(addr string, l *trust.Log) trust.Server {
	n.Helper()
	srv, now := n.fresh(addr)
	e, err := l.SignServers(n.admin, []trust.Server{now})
	n.ok(err)
	n.ok(l.Append(e))
	c, err := api.NewClient(n.admin, now)
	n.ok(err)
	code, _ := srv.ClaimCode()
	n.ok(c.Restore(n.Context(), code, l))
	n.client, n.log = c, l
	return now
}

func (n *network) copy() *trust.Log {
	n.Helper()
	l, err := trust.Load(n.log.ID(), n.log.Since(0))
	n.ok(err)
	return l
}

func uses(a *running, s trust.Server) bool {
	st, err := a.Status()
	return err == nil && st.Connected && slices.Equal(*a.servers.Load(), []trust.Server{s}) && a.bind.RelayConnected()
}

func TestDevicesFollowARestoredServer(t *testing.T) {
	n := newNetwork(t)
	adir, bdir := n.join("a"), n.join("b")
	a, b := n.up(adir), n.up(bdir)
	eventually(t, "a direct connection", func() bool { return a.pathTo("b") == "direct" && b.pathTo("a") == "direct" })
	invite, public := n.link(link.Invite), n.link(link.Join) // from before
	n.refresh()
	n.front.Close()
	if !ping(a, b, 10*time.Second) {
		t.Fatal("the devices need the server to talk")
	}
	now := n.restore(n.addr, n.log)
	eventually(t, "both devices to follow", func() bool { return uses(a, now) && uses(b, now) })
	if !ping(a, b, 10*time.Second) {
		t.Fatal("not connected any more")
	}

	// Links from before are of no use, and say what is. New ones work.
	for _, l := range []link.Link{invite, public} {
		dir := Dir(t.TempDir())
		if _, err := Join(t.Context(), dir, l, "x", -1, nil, nil); err == nil || !strings.Contains(err.Error(), "ask an admin for a new link") {
			t.Fatal(err)
		}
	}
	invite.Servers = []trust.Server{now}
	_, err := Join(t.Context(), Dir(t.TempDir()), invite, "c", -1, nil, nil)
	n.ok(err)

	// What could not be done without a server: remove a device.
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, b.id.ID()) })
	eventually(t, "it to be told", func() bool {
		s, err := b.Status()
		return err == nil && strings.Contains(s.ServerError, "not authorized")
	})
	eventually(t, "the others to refuse it", func() bool { return !slices.ContainsFunc(peersOf(a), func(p PeerStatus) bool { return p.Name == "b" }) })
	a.stop()
	again := n.up(adir)
	eventually(t, "the restarted device to connect", func() bool { return uses(again, now) })
}

func peersOf(r *running) []PeerStatus {
	s, err := r.Status()
	if err != nil {
		return nil
	}
	return s.Peers
}

func TestDevicesFollowALinkToANewAddress(t *testing.T) {
	n := newNetwork(t)
	adir, bdir := n.join("a"), n.join("b")
	a := n.up(adir)
	old := n.link(link.Join)
	eventually(t, "the device to connect", func() bool { s, err := a.Status(); return err == nil && s.Connected })
	if moved, err := Follow(t.Context(), adir, old); moved || err != nil {
		t.Fatal("a link with nothing new:", moved, err)
	}
	n.refresh()
	n.front.Close()
	now := n.restore("127.0.0.1:0", n.log)
	l := link.Link{Kind: link.Join, Servers: []trust.Server{now}, Network: n.log.ID()}
	for _, dir := range []Dir{adir, bdir} { // one runs, and one does not
		if moved, err := Follow(t.Context(), dir, l); !moved || err != nil {
			t.Fatal(moved, err)
		}
	}
	b := n.up(bdir)
	eventually(t, "both devices to follow", func() bool { return uses(a, now) && uses(b, now) })
	for _, dir := range []Dir{adir, bdir} {
		if err := dir.Load(fileMoved, new(trust.Server)); !missing(err) {
			t.Fatal("the address is still asked:", err)
		}
		if moved, err := Follow(t.Context(), dir, l); moved || err != nil {
			t.Fatal("the same link again:", moved, err)
		}
	}
	// It is no link of this network.
	l.Network = trust.Hash{1}
	if moved, err := Follow(t.Context(), adir, l); moved || err != nil {
		t.Fatal("a link to another network:", moved, err)
	}
}

// status waits until a says this about the server.
func (n *network) says(a *running, want string) {
	n.Helper()
	eventually(n.T, "the device to say: "+want, func() bool {
		s, err := a.Status()
		return err == nil && !s.Connected && strings.Contains(s.ServerError, want)
	})
}

// The one real danger: an admin brings the network back from a copy that lacks
// a change which a device has. The device must stay as it is and say why.
func TestDeviceThatKnowsMoreIsTold(t *testing.T) {
	for name, c := range map[string]struct {
		listed      bool // the network had a list of servers before
		missed, new int  // entries that only the device has, and that only the new server has before its list
		want        string
	}{
		"more entries there":        {false, 1, 2, "another history"},
		"as many entries":           {false, 1, 0, "older than what is known here"},
		"fewer entries":             {false, 2, 0, "older than what is known here"},
		"fewer, and a list existed": {true, 2, 0, "older than what is known here"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := newNetwork(t)
			dir := n.join("a")
			a := n.up(dir)
			n.refresh()
			if c.listed {
				n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignServers(n.admin, []trust.Server{n.server()}) })
			}
			older := n.copy()
			for range c.missed {
				n.policy("allow a -> *: tcp/22")
			}
			length := func() int { a.mu.Lock(); defer a.mu.Unlock(); return a.log.Len() }
			eventually(t, "the newest rules", func() bool { return length() == n.log.Len() })
			had := n.log.Head()
			n.front.Close()
			for i := range c.new {
				e, err := older.SignInvite(n.admin, trust.Invite{Key: trust.Key{byte(i + 1)}, Uses: 1, Expires: time.Now().Unix() + 3600})
				n.ok(err)
				n.ok(older.Append(e))
			}
			now := n.restore(n.addr, older)
			n.says(a, c.want)
			l := link.Link{Kind: link.Join, Servers: []trust.Server{now}, Network: n.log.ID()}
			if moved, err := Follow(t.Context(), dir, l); moved || !errors.Is(err, ErrEnrolled) || !strings.Contains(err.Error(), c.want) {
				t.Fatal(moved, err)
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.log.Head() != had {
				t.Fatal("the device changed its history")
			}
		})
	}
}

func TestDeviceRemovedWhileTheServerWasGoneIsTold(t *testing.T) {
	n := newNetwork(t)
	dir := n.join("a")
	id, err := dir.LoadIdentity()
	n.ok(err)
	a := n.up(dir)
	n.refresh()
	n.front.Close()
	l := n.copy()
	e, err := l.SignRevokeDevice(n.admin, id.ID())
	n.ok(err)
	n.ok(l.Append(e))
	n.restore(n.addr, l)
	n.says(a, "may have been removed")
}

// Anybody can answer at an address. That must not hide why the servers which the
// device knows cannot be used.
func TestImpostorsDoNotHideTheReason(t *testing.T) {
	n := newNetwork(t)
	a := n.up(n.join("a"))
	n.refresh()
	n.front.Close()
	n.impostor(n.addr)
	n.says(a, transport.ErrOtherKey.Error())
	time.Sleep(time.Second)
	n.says(a, transport.ErrOtherKey.Error())
}

// A device that hears of the named server in the usual way stops asking there.
func TestNamedServerIsForgotten(t *testing.T) {
	n := newNetwork(t)
	dir := n.join("a")
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignServers(n.admin, []trust.Server{n.server()}) })
	a := n.up(dir)
	eventually(t, "the device to connect", func() bool { return uses(a, n.server()) })
	n.ok(dir.Save(fileMoved, n.server()))
	n.front.Close()
	eventually(t, "the device to forget it", func() bool { return missing(dir.Load(fileMoved, new(trust.Server))) })
}

func TestLinksThatChangeNothing(t *testing.T) {
	n := newNetwork(t)
	dir := n.join("a")
	with := func(s trust.Server) link.Link {
		return link.Link{Kind: link.Join, Servers: []trust.Server{s}, Network: n.log.ID()}
	}
	// The same server under another name, also while it does not answer.
	for _, addr := range []string{n.addr, "127.0.0.1:1"} {
		if moved, err := Follow(t.Context(), dir, with(trust.Server{Addr: addr, Key: n.server().Key})); moved || err != nil {
			t.Fatal(moved, err)
		}
	}
	// One that is not there: the device is fine all the same, and callers can tell.
	if moved, err := Follow(t.Context(), dir, with(trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{9}})); moved || !errors.Is(err, ErrEnrolled) {
		t.Fatal(moved, err)
	}
	if err := dir.Load(fileMoved, new(trust.Server)); !missing(err) {
		t.Fatal("the device asks there:", err)
	}
}

// impostor is a server with any key that answers with what a test gives it.
type impostor struct {
	trust.Server
	key   ed25519.PrivateKey
	intro api.IntroductionResponse
	log   []trust.Signed // sent once
	asked []trust.Key    // who came for the history
}

func (n *network) impostor(addr string) *impostor {
	n.Helper()
	i := &impostor{key: trust.NewSigningKey()}
	var ln net.Listener
	var err error
	eventually(n.T, "the address to be free", func() bool { ln, err = net.Listen("tcp", addr); return err == nil })
	i.Server = trust.Server{Addr: ln.Addr().String(), Key: trust.PublicKey(i.key)}
	cfg, err := transport.ServerConfig(i.key)
	n.ok(err)
	h := &http.Server{TLSConfig: cfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, _ := transport.PeerKey(r.TLS)
		if r.URL.Path == "/v1/introduction" {
			if slices.ContainsFunc(n.log.Devices(), func(d trust.Device) bool { return d.Identity == who }) {
				n.Error("the device showed who it is before it knew who asks")
			}
			if strings.Contains(r.URL.String(), n.log.ID().String()) {
				n.Error("the device said which network it is in")
			}
			json.NewEncoder(w).Encode(i.intro)
			return
		}
		i.asked = append(i.asked, who)
		json.NewEncoder(w).Encode(api.LogResponse{Entries: i.log})
		i.log = nil
	})}
	done := make(chan struct{})
	go func() { h.ServeTLS(ln, "", ""); close(done) }()
	n.Cleanup(func() { h.Close(); <-done })
	return i
}

func TestImpostorsAreNotFollowed(t *testing.T) {
	n := newNetwork(t)
	dir := n.join("a")
	id, err := dir.LoadIdentity()
	n.ok(err)
	n.refresh()
	known := n.copy()
	genesis := known.Since(0)[0]
	signed := func(l *trust.Log, by ed25519.PrivateKey, list ...trust.Server) trust.Signed {
		e, err := l.SignServers(by, list)
		n.ok(err)
		return e
	}
	early, err := trust.Load(known.ID(), known.Since(0)[:1])
	n.ok(err)
	stranger := trust.NewSigningKey()
	other, err := trust.Create(stranger, "other", known.Prefix())
	n.ok(err)
	longer := n.copy()
	n.ok(longer.Append(signed(longer, n.admin, trust.Server{Addr: "127.0.0.1:1", Key: trust.Key{9}})))

	for name, c := range map[string]struct {
		genesis trust.Signed
		list    func(i *impostor) trust.Signed
		log     []trust.Signed
		want    string
		asked   bool // it gets so far that the device asks for the history
	}{
		"another network":      {genesis: other.Since(0)[0], list: func(i *impostor) trust.Signed { return signed(other, stranger, i.Server) }, want: "another network"},
		"signed by a stranger": {genesis: genesis, list: func(i *impostor) trust.Signed { return signed(other, stranger, i.Server) }, want: "not a list of servers from an admin"},
		"not a list":           {genesis: genesis, list: func(*impostor) trust.Signed { return genesis }, want: "not a list of servers from an admin"},
		"nothing":              {list: func(*impostor) trust.Signed { return trust.Signed{} }},
		"not on the list":      {genesis: genesis, list: func(*impostor) trust.Signed { return signed(known, n.admin, n.server()) }, want: "not on the list"},
		"an old list":          {genesis: genesis, list: func(i *impostor) trust.Signed { return signed(early, n.admin, i.Server) }, want: "older than what is known"},
		"at another one's address": {genesis: genesis, list: func(i *impostor) trust.Signed {
			return signed(known, n.admin, trust.Server{Addr: i.Addr, Key: n.server().Key}, trust.Server{Addr: "127.0.0.1:1", Key: i.Key})
		}, want: "does not show that it belongs to this network: an owner signed for this server under another address"},
		"right list, no history":      {genesis: genesis, list: func(i *impostor) trust.Signed { return signed(known, n.admin, i.Server) }, want: "not in the network's history", asked: true},
		"right list, wrong history":   {genesis: genesis, list: func(i *impostor) trust.Signed { return signed(known, n.admin, i.Server) }, log: longer.Since(known.Len()), want: "not in the network's history", asked: true},
		"right list, other's history": {genesis: genesis, list: func(i *impostor) trust.Signed { return signed(known, n.admin, i.Server) }, log: other.Since(0), want: "another history", asked: true},
	} {
		t.Run(name, func(t *testing.T) {
			i := n.impostor("127.0.0.1:0")
			i.intro, i.log = api.IntroductionResponse{Genesis: c.genesis, Servers: c.list(i)}, c.log
			_, err := Successor(t.Context(), id.Key(), known, trust.Server{Addr: i.Addr})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Error(err)
			}
			if (len(i.asked) > 0) != c.asked {
				t.Error("the device showed who it is to", i.asked)
			}
			if known.Head() != n.log.Head() {
				t.Fatal("the device's own history changed")
			}
		})
	}
}

// Who has the key of a server or of an owner that was removed, and answers at a
// server's address, gets nobody who joins with a link to that server. They
// could show a history that ends before the removal.
func TestLinkIsTiedToItsServer(t *testing.T) {
	n := newNetwork(t)
	invite := n.link(link.Invite)
	n.refresh()
	l := n.copy()
	n.front.Close()
	i := n.impostor(n.addr)
	e, err := l.SignServers(n.admin, []trust.Server{n.server(), {Addr: "127.0.0.1:1", Key: i.Key}})
	n.ok(err)
	n.ok(l.Append(e))
	i.intro, i.log = api.IntroductionResponse{Genesis: l.Since(0)[0], Servers: e}, l.Since(0)
	dir := Dir(t.TempDir())
	if _, err := Join(t.Context(), dir, invite, "x", -1, nil, nil); !errors.Is(err, transport.ErrOtherKey) {
		t.Fatal(err)
	}
	if _, err := dir.LoadLog(l.ID()); !missing(err) || len(i.asked) > 0 {
		t.Fatal("the device went on with it:", err)
	}
}
