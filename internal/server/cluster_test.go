package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/relay"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

type testNode struct {
	trust.Server
	path string
	srv  *Server
	stop func()
	done chan error
}

// cluster is several real servers on this computer. The first one's network has
// the fixture's admin.
type cluster struct {
	*fixture
	nodes []*testNode
	all   []*testNode // also removed ones
	tune  func(*raft.Config)
}

const beat = 200 * time.Millisecond

// room is for the clusters that run at the same time. The servers of one have
// to answer each other within half a beat. With a cluster for every core of a
// large computer they would keep each other from it. A test takes one place at
// most, or tests could wait for each other.
var room = make(chan struct{}, 4)

func (c *cluster) node() *testNode {
	c.Helper()
	n := &testNode{path: filepath.Join(c.TempDir(), "s.db")}
	c.start(n, false)
	c.nodes, c.all = append(c.nodes, n), append(c.all, n)
	c.Cleanup(func() { n.stop() })
	return n
}

func (c *cluster) start(n *testNode, takeOver bool) {
	c.Helper()
	var err error
	n.srv, err = Open(Config{Path: n.path, Heartbeat: beat, TakeOver: takeOver, tune: c.tune})
	c.ok(err)
	addr := n.Addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	c.ok(err)
	n.Server = trust.Server{Addr: ln.Addr().String(), Key: n.srv.Key()}
	ctx, cancel := context.WithCancel(context.Background())
	n.done = make(chan error, 1)
	srv, done := n.srv, n.done
	go func() { done <- srv.Serve(ctx, ln) }()
	n.stop = func() { cancel(); <-done; srv.Close(); n.stop = func() {} }
}

// crash stops a server without letting it hand over.
func (c *cluster) crash(n *testNode) {
	n.srv.mu.Lock()
	r := n.srv.raft
	n.srv.mu.Unlock()
	r.Shutdown().Error()
	n.stop()
}

// newCluster makes a network with this many servers.
func newCluster(t *testing.T, size int, tune func(*raft.Config)) *cluster {
	t.Parallel()
	room <- struct{}{}
	t.Cleanup(func() { <-room }) // after the servers have stopped
	c := &cluster{fixture: &fixture{T: t, admin: trust.NewSigningKey()}, tune: tune}
	first := c.node()
	c.srv, c.addr = first.srv, first.Addr
	c.claim()
	for range size - 1 {
		c.enlist(c.node())
	}
	if size > 1 {
		c.settle()
	}
	return c
}

// client talks to the given servers, or to all of them.
func (c *cluster) client(k ed25519.PrivateKey, to ...*testNode) *api.Client {
	c.Helper()
	if len(to) == 0 {
		to = c.nodes
	}
	var list []trust.Server
	for _, n := range to {
		list = append(list, n.Server)
	}
	a, err := api.NewClient(k, list...)
	c.ok(err)
	c.Cleanup(a.Close)
	return a
}

// put has the admin sign an entry and submits it until the answer is clear.
func (c *cluster) put(sign func(*trust.Log) (trust.Signed, error)) {
	c.Helper()
	e, err := sign(c.log)
	c.ok(err)
	a := c.client(c.admin)
	c.eventually("an entry to be accepted", func() bool {
		err := a.Submit(c.Context(), e)
		if err != nil && !api.Unclear(err) {
			c.Fatal(err)
		}
		return err == nil
	})
	c.ok(c.log.Append(e))
}

func (c *cluster) servers(ns ...*testNode) {
	c.Helper()
	var list []trust.Server
	for _, n := range ns {
		list = append(list, n.Server)
	}
	c.put(func(l *trust.Log) (trust.Signed, error) { return l.SignServers(c.admin, list) })
}

// enlist adds one server as 'knk server add' does.
func (c *cluster) enlist(n *testNode) {
	c.Helper()
	list := c.log.Servers()
	if len(list) == 0 {
		list = []trust.Server{c.nodes[0].Server}
	}
	e, err := c.log.SignServers(c.admin, append(list, n.Server))
	c.ok(err)
	code, _ := n.srv.ClaimCode()
	c.ok(c.client(c.admin, n).Enlist(c.Context(), code, c.log.Since(0)[0], e))
	c.put(func(*trust.Log) (trust.Signed, error) { return e, nil })
}

func (c *cluster) invite() {
	c.Helper()
	c.put(func(l *trust.Log) (trust.Signed, error) {
		return l.SignInvite(c.admin, trust.Invite{Key: trust.PublicKey(trust.NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 3600})
	})
}

func (c *cluster) join(name string, wg byte) ed25519.PrivateKey {
	c.Helper()
	k := trust.NewSigningKey()
	req, err := trust.SignJoin(k, trust.JoinRequest{Network: c.log.ID(), Name: name, WireGuard: trust.Key{wg}})
	c.ok(err)
	c.put(func(l *trust.Log) (trust.Signed, error) { return l.SignDevice(c.admin, req) })
	return k
}

func (c *cluster) eventually(what string, f func() bool) {
	c.Helper()
	for end := time.Now().Add(40 * time.Second); !f(); time.Sleep(25 * time.Millisecond) {
		if time.Now().After(end) {
			c.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (n *testNode) active() bool {
	n.srv.mu.Lock()
	defer n.srv.mu.Unlock()
	return n.srv.active
}

func (c *cluster) active() *testNode {
	c.Helper()
	var a *testNode
	c.eventually("one active server", func() bool {
		i := slices.IndexFunc(c.nodes, (*testNode).active)
		if i >= 0 {
			a = c.nodes[i]
		}
		return i >= 0
	})
	return a
}

// lead makes n the active server.
func (c *cluster) lead(n *testNode) {
	c.Helper()
	c.eventually("the chosen server to be active", func() bool {
		if a := c.active(); a != n {
			a.raft().LeadershipTransfer().Error()
		}
		return n.active()
	})
}

func (c *cluster) others(n *testNode) []*testNode {
	return slices.DeleteFunc(slices.Clone(c.nodes), func(x *testNode) bool { return x == n })
}

// settle waits until the listed servers have the whole log and enough votes.
func (c *cluster) settle() {
	c.Helper()
	c.eventually("the servers to settle", func() bool {
		list, err := c.client(c.admin).Servers(c.Context())
		if err != nil || len(list) != len(c.log.Servers()) {
			return false
		}
		voters := 0
		for _, x := range list {
			if !x.Current {
				return false
			}
			if x.Voter {
				voters++
			}
		}
		return voters == len(list)-1+len(list)%2
	})
}

func (n *testNode) head() (h trust.Hash) {
	n.srv.mu.Lock()
	defer n.srv.mu.Unlock()
	if n.srv.log != nil {
		h = n.srv.log.Head()
	}
	return
}

func (c *cluster) same(ns ...*testNode) {
	c.Helper()
	c.eventually("the same log everywhere", func() bool {
		return !slices.ContainsFunc(ns, func(n *testNode) bool { return n.head() != c.log.Head() })
	})
}

func TestClusterSurvivesLosingTheActiveServer(t *testing.T) {
	c := newCluster(t, 3, nil)
	c.same(c.nodes...)
	for range 2 {
		dead := c.active()
		c.crash(dead)
		start := time.Now()
		c.invite()
		t.Logf("accepted a change %v after the active server crashed", time.Since(start).Round(time.Millisecond))
		c.same(c.others(dead)...)
		// It comes back with an older log and catches up.
		c.start(dead, false)
		c.same(c.nodes...)
		c.settle()
	}
	// Stopping one normally hands over first.
	c.active().stop()
	start := time.Now()
	c.invite()
	if d := time.Since(start); d > 5*beat {
		t.Errorf("handing over took %v", d)
	}
}

// Raft does not answer once it has stopped. The server stops all the same.
func TestStoppingWithoutAnAnswer(t *testing.T) {
	c := newCluster(t, 3, nil)
	n := c.active()
	n.srv.mu.Lock()
	r := n.srv.raft
	n.srv.mu.Unlock()
	r.Shutdown().Error()
	// Whether the question is turned down or never read is up to chance.
	for range 20 {
		n.srv.mu.Lock()
		n.srv.active = true // it does not know yet
		n.srv.mu.Unlock()
		done := make(chan struct{})
		go func() { n.srv.handOver(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("it waits for good")
		}
	}
	n.stop()
}

func TestClusterNeedsAMajority(t *testing.T) {
	c := newCluster(t, 3, nil)
	last := c.nodes[2]
	c.crash(c.nodes[0])
	c.crash(c.nodes[1])
	c.eventually("the last one to give up", func() bool { return !last.active() })
	e, err := c.log.SignRevokeInvite(c.admin, trust.Key{1})
	c.ok(err)
	if err := c.client(c.admin, last).Submit(t.Context(), e); !api.IsStatus(err, http.StatusServiceUnavailable) || !api.Unclear(err) {
		t.Fatalf("got %v", err)
	}
	// When the others are lost for good, the owner can say so.
	last.stop()
	c.start(last, true)
	c.nodes = c.nodes[2:]
	c.invite()
	c.servers(last)
	last.stop()
	c.start(last, false)
	c.invite()
	c.enlist(c.node())
	c.enlist(c.node())
	c.settle()
	c.same(c.nodes...)
}

// An update restarts a server only if the others can go on meanwhile.
func TestSpare(t *testing.T) {
	c := newCluster(t, 3, nil)
	spare := func(n *testNode, want bool, says string) {
		t.Helper()
		c.eventually(fmt.Sprintf("it to say %v, %q", want, says), func() bool {
			s, ok := n.srv.Spare()
			return ok == want && strings.Contains(s, says)
		})
	}
	c.same(c.nodes...)
	for _, n := range c.nodes {
		spare(n, true, "The other servers go on")
	}
	list, err := c.client(c.admin).Servers(t.Context())
	c.ok(err)
	for _, x := range list {
		if x.Knock != version.Knock {
			t.Errorf("%s runs %q", x.Addr, x.Knock)
		}
	}
	lost := c.nodes[2]
	c.crash(lost)
	for _, n := range c.nodes[:2] {
		spare(n, false, "needs 2 other servers that answer and have a complete copy, and there are 1")
	}
	c.start(lost, false)
	for _, n := range c.nodes {
		spare(n, true, "The other servers go on")
	}
}

// The others can still need the vote of a server that is off the list.
func TestSpareARemovedServer(t *testing.T) {
	c := newCluster(t, 3, nil)
	a, b, gone := c.nodes[0], c.nodes[1], c.nodes[2]
	c.lead(a)
	c.same(c.nodes...)
	c.crash(b)
	// What replaces it cannot be reached yet.
	e, err := c.log.SignServers(c.admin, []trust.Server{a.Server, b.Server, {Addr: "127.0.0.1:1", Key: trust.Key{7}}})
	c.ok(err)
	c.ok(c.client(c.admin, a).Submit(t.Context(), e))
	c.ok(c.log.Append(e))
	says := func(what string, want bool) func() bool {
		return func() bool {
			s, ok := gone.srv.Spare()
			return ok == want && strings.Contains(s, what)
		}
	}
	c.eventually("it to know that it was removed", func() bool {
		gone.srv.mu.Lock()
		defer gone.srv.mu.Unlock()
		return !gone.srv.listed()
	})
	for range 10 {
		if !says("needs 2 other servers", false)() {
			t.Fatal("a server whose vote is needed can restart")
		}
		time.Sleep(beat)
	}
	c.start(b, false)
	c.eventually("the others to let it go", says("", true))
}

func TestSpareOneOfTwo(t *testing.T) {
	two := newCluster(t, 2, nil)
	two.same(two.nodes...)
	active := two.active()
	if s, ok := active.srv.Spare(); !ok || !strings.Contains(s, "No other server") {
		t.Errorf("the active one of two: %q %v", s, ok)
	}
	if s, ok := two.others(active)[0].srv.Spare(); !ok || !strings.Contains(s, "does not need") {
		t.Errorf("the other one of two: %q %v", s, ok)
	}
}

func TestSpareTheOnlyOne(t *testing.T) {
	one := newCluster(t, 1, nil)
	if s, ok := one.nodes[0].srv.Spare(); !ok || !strings.Contains(s, "No other server") {
		t.Errorf("the only one: %q %v", s, ok)
	}
	if s, ok := one.node().srv.Spare(); !ok || !strings.Contains(s, "no network yet") {
		t.Errorf("a new one: %q %v", s, ok)
	}
}

// Two servers cannot tell a dead one from a broken connection, so the second
// must not be able to stop the first.
func TestSecondServerOnlyKeepsACopy(t *testing.T) {
	c := newCluster(t, 2, nil)
	a, b := c.nodes[0], c.nodes[1]
	c.same(a, b)
	c.crash(b)
	c.invite()
	c.start(b, false)
	c.same(a, b)
	c.crash(a)
	c.nodes = []*testNode{b}
	time.Sleep(5 * beat)
	if b.active() {
		t.Fatal("the copy took over by itself")
	}
	b.stop()
	c.start(b, true)
	c.invite()
}

func TestAnyServerCanBeUsed(t *testing.T) {
	c := newCluster(t, 3, nil)
	ka, kb := c.join("a", 1), c.join("b", 2)
	c.same(c.nodes...)
	standby := c.others(c.active())
	a, b := c.client(ka, standby[0]), c.client(kb, standby[1])

	// Long polls, announcements and join requests meet at the active server.
	first, err := b.Sync(t.Context(), c.log.Len(), "", 0)
	c.ok(err)
	got := make(chan api.SyncResponse, 1)
	go func() {
		r, _ := b.Sync(t.Context(), c.log.Len(), first.Epoch, first.Cursor)
		got <- r
	}()
	ann, err := trust.SignAnnouncement(ka, trust.Announcement{Network: c.log.ID(), Time: time.Now().UnixMilli(), Entries: 1, Head: c.log.ID()})
	c.ok(err)
	c.ok(a.Announce(t.Context(), ann))
	if r := <-got; len(r.Announcements) != 1 || !bytes.Equal(r.Announcements[0].Payload, ann.Payload) {
		t.Fatalf("got %+v", r)
	}
	k := trust.NewSigningKey()
	req, err := trust.SignJoin(k, trust.JoinRequest{Network: c.log.ID(), Name: "new", WireGuard: trust.Key{9}})
	c.ok(err)
	c.ok(c.client(k, standby[0]).RequestJoin(t.Context(), req, ""))
	if p, err := c.client(c.admin, standby[1]).Pending(t.Context()); err != nil || len(p) != 1 {
		t.Fatal(p, err)
	}
	// The usual refusals still apply.
	_, err = c.client(ka, standby[0]).Pending(t.Context())
	c.status(err, 403)
	_, err = c.client(k, standby[0]).Sync(t.Context(), 0, "", 0)
	c.status(err, 403)

	// Relayed packets too.
	in := make(chan relay.Frame, 9)
	connect := func(key ed25519.PrivateKey, n *testNode) *relay.Client {
		r := relay.NewClient(func() []trust.Server { return []trust.Server{n.Server} }, key, func(f relay.Frame) { in <- f }, func() {})
		go r.Run(t.Context())
		return r
	}
	ra, rb := connect(ka, standby[0]), connect(kb, standby[1])
	exchange := func(from *relay.Client, to, sender ed25519.PrivateKey, text string) {
		t.Helper()
		c.eventually(text, func() bool {
			from.Send(trust.PublicKey(to), []byte(text))
			select {
			case f := <-in:
				return f.Key == trust.PublicKey(sender) && string(f.Packet) == text
			case <-time.After(50 * time.Millisecond):
				return false
			}
		})
	}
	exchange(ra, kb, ka, "a to b")
	exchange(rb, ka, kb, "b to a")
	// Removal cuts a connection that another server passed on.
	c.put(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(c.admin, trust.PublicKey(ka)) })
	c.eventually("the removed device to be cut off", func() bool { return !ra.Connected() })
}

func TestOnlyServersPassOnRequests(t *testing.T) {
	c := newCluster(t, 3, nil)
	k := c.join("a", 1)
	c.same(c.nodes...)
	for _, n := range c.nodes {
		cfg, err := transport.ClientConfig(k, n.Key)
		c.ok(err)
		r, _ := http.NewRequest("GET", "https://"+n.Addr+"/v1/pending", nil)
		r.Header.Set(forHeader, trust.PublicKey(c.admin).String())
		resp, err := transport.HTTP(cfg).RoundTrip(r)
		c.ok(err)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("a device spoke for the admin: %s", resp.Status)
		}
		// Nor can it use the connections meant for servers.
		for _, p := range []string{transport.RelayForProtocol, transport.RaftProtocol} {
			conn, err := transport.Dial(t.Context(), k, n.Server, p)
			c.ok(err)
			key := trust.PublicKey(k)
			conn.Write(append([]byte{0, 0, 0, 2, '{', '}'}, key[:]...))
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
				t.Errorf("%s stayed open for a device: %v", p, err)
			}
			conn.Close()
		}
	}
}

func TestEnlistChecks(t *testing.T) {
	c := newCluster(t, 1, nil)
	n := c.node()
	code, _ := n.srv.ClaimCode()
	genesis := c.log.Since(0)[0]
	sign := func(k ed25519.PrivateKey, list ...trust.Server) trust.Signed {
		e, err := c.log.SignServers(k, list)
		c.ok(err)
		return e
	}
	both := []trust.Server{c.nodes[0].Server, n.Server}
	try := func(code trust.Key, e trust.Signed) error {
		return c.client(c.admin, n).Enlist(t.Context(), code, genesis, e)
	}
	c.status(try(trust.Key{1}, sign(c.admin, both...)), 403)
	c.status(try(code, sign(trust.NewSigningKey(), both...)), 400)
	c.status(try(code, sign(c.admin, c.nodes[0].Server, trust.Server{Addr: "x:1", Key: trust.Key{1}})), 400)
	c.status(try(code, sign(c.admin, n.Server)), 400)
	c.status(try(code, genesis), 400)
	c.status(c.client(c.admin, c.nodes[0]).Enlist(t.Context(), code, genesis, sign(c.admin, both...)), 409)
	c.ok(try(code, sign(c.admin, both...)))
	c.ok(try(code, sign(c.admin, both...))) // the first answer was lost
	// It no longer accepts a network of its own, and has nothing to show yet.
	other, err := trust.Create(c.admin, "x", c.log.Prefix())
	c.ok(err)
	c.status(c.client(c.admin, n).Claim(t.Context(), code, other.Since(0)[0]), 409)
	if _, left := n.srv.ClaimCode(); left {
		t.Error("still offers a claim link")
	}
	// It survives a restart before the others reach it.
	n.stop()
	c.start(n, false)
	c.servers(c.nodes...)
	c.settle()
	c.same(c.nodes...)
}

// It must not matter which server is active. The new one knows only the list
// that the replaced one is no longer on, so it takes nothing from it.
func TestReplacedServers(t *testing.T) {
	t.Run("a standby", func(t *testing.T) { testReplacedServers(t, false) })
	t.Run("the active one", func(t *testing.T) { testReplacedServers(t, true) })
}

func testReplacedServers(t *testing.T, active bool) {
	c := newCluster(t, 3, nil)
	a, b, away := c.nodes[0], c.nodes[1], c.nodes[2]
	if active {
		c.lead(b)
	} else {
		c.lead(a)
	}
	c.crash(away)
	// While one is away, another is replaced by one it has never heard of.
	d := c.node()
	e, err := c.log.SignServers(c.admin, []trust.Server{a.Server, away.Server, d.Server})
	c.ok(err)
	code, _ := d.srv.ClaimCode()
	c.ok(c.client(c.admin, d).Enlist(t.Context(), code, c.log.Since(0)[0], e))
	c.put(func(*trust.Log) (trust.Signed, error) { return e, nil })
	in := func(n, who *testNode) bool {
		return slices.ContainsFunc(members(n.raft()), func(m raft.Server) bool { return string(m.ID) == who.Key.String() })
	}
	c.eventually("the old one to leave", func() bool { return !in(a, b) && in(a, d) })

	// The removed one says so, and has no more influence.
	c.eventually("the old one to know", func() bool {
		return api.IsStatus(c.client(c.admin, b).Log(t.Context(), 0, func([]trust.Signed) error { return nil }), http.StatusGone)
	})
	conn, err := transport.Dial(t.Context(), b.srv.priv, a.Server, transport.RaftProtocol)
	c.ok(err)
	conn.Write([]byte{0, 0, 0, 2, '{', '}'})
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("a removed server can still take part: %v", err)
	}

	// The one that was away must accept the newcomer, even as the active one.
	c.nodes = []*testNode{a, away, d}
	c.lead(d)
	c.start(away, false)
	c.same(c.nodes...)
	c.settle()
}

func TestRemovingTheActiveServer(t *testing.T) {
	c := newCluster(t, 3, nil)
	for len(c.nodes) > 1 {
		old := c.active()
		c.nodes = c.others(old)
		// Submitted through the one that is removed, which has to hand over.
		var list []trust.Server
		for _, n := range c.nodes {
			list = append(list, n.Server)
		}
		e, err := c.log.SignServers(c.admin, list)
		c.ok(err)
		c.ok(c.client(c.admin, old).Submit(t.Context(), e))
		c.ok(c.log.Append(e))
		c.settle()
		old.stop()
		c.invite()
		c.same(c.nodes...)
	}
}

func TestNewServerGetsASnapshot(t *testing.T) {
	c := newCluster(t, 1, func(r *raft.Config) {
		r.SnapshotThreshold, r.TrailingLogs, r.SnapshotInterval = 4, 1, 20*time.Millisecond
	})
	for range 8 {
		c.invite()
	}
	first := c.nodes[0]
	c.eventually("the log to be compacted", func() bool {
		i, err := raftStore{first.srv.db}.FirstIndex()
		c.ok(err)
		return i > 4
	})
	first.stop()
	c.start(first, false)
	c.same(first)
	c.enlist(c.node())
	c.enlist(c.node())
	c.settle()
	c.same(c.nodes...)
	for _, n := range c.nodes {
		n.stop()
	}
	for _, n := range c.nodes {
		c.start(n, false)
	}
	c.invite()
	c.same(c.nodes...)
}

// A database from before there could be several servers.
func TestOldDatabase(t *testing.T) {
	c := newCluster(t, 1, nil)
	log, err := trust.Create(c.admin, "old", c.log.Prefix())
	c.ok(err)
	for range 3 {
		e, err := log.SignInvite(c.admin, trust.Invite{Key: trust.PublicKey(trust.NewSigningKey()), Uses: 1, Expires: time.Now().Unix() + 3600})
		c.ok(err)
		c.ok(log.Append(e))
	}
	n := &testNode{path: filepath.Join(t.TempDir(), "s.db")}
	s, err := Open(Config{Path: n.path})
	c.ok(err)
	c.ok(s.db.Update(func(tx *bolt.Tx) error {
		for i, e := range log.Since(0) {
			v, _ := json.Marshal(e)
			if err := tx.Bucket(bucketLog).Put(index(uint64(i)), v); err != nil {
				return err
			}
		}
		return tx.Bucket(bucketMeta).Delete(keyClaim)
	}))
	s.Close()
	c.log, c.nodes = log, []*testNode{n}
	for range 2 {
		c.start(n, false)
		c.invite()
		c.same(n)
		n.stop()
	}
}

// signRaw signs a payload that this version would not produce.
func signRaw(k ed25519.PrivateKey, format string, a ...any) trust.Signed {
	p := fmt.Appendf(nil, format, a...)
	return trust.Signed{Payload: p, Sig: ed25519.Sign(k, append([]byte("knock-knock/entry/v1\x00"), p...))}
}

func TestServersDoNotTrustTheActiveOne(t *testing.T) {
	c := newCluster(t, 3, nil)
	bad := c.active()
	stranger := trust.NewSigningKey()
	future := func(k ed25519.PrivateKey) trust.Signed {
		return signRaw(k, `{"seq":%d,"prev":%q,"time":%d,"signer":%q,"teleport":{}}`, c.log.Len(), c.log.Head(), time.Now().Unix(), trust.PublicKey(k))
	}
	forged, err := c.log.SignInvite(stranger, trust.Invite{Key: trust.Key{5}, Uses: 1, Expires: time.Now().Unix() + 3600})
	c.ok(err)
	for _, e := range []trust.Signed{forged, future(stranger), {}} {
		if err := bad.srv.commit(e); err == nil {
			t.Fatal("applied an entry no admin signed")
		}
	}
	c.invite()
	c.same(c.nodes...)

	// A real entry that this version cannot read stops the server, because it
	// could not follow the network any more.
	bad.srv.commit(future(c.admin))
	stopped := func(n *testNode) bool {
		select {
		case err := <-n.done:
			if err == nil || !strings.Contains(err.Error(), "newer version") {
				t.Errorf("stopped because of %v", err)
			}
			n.done <- nil
			return true
		case <-time.After(20 * time.Second):
			return false
		}
	}
	if !stopped(bad) {
		t.Fatal("kept running")
	}
	// The same happens again until it is updated.
	bad.stop()
	c.eventually("the others to stop or wait", func() bool { return !slices.ContainsFunc(c.nodes, (*testNode).active) })
}

// Every way from one list to another must end with the right voters, and must
// never pass through a state in which too few voters are online.
func TestPlan(t *testing.T) {
	srv := func(c rune) trust.Server { return trust.Server{Addr: string(c) + ":1", Key: trust.Key{byte(c)}} }
	for _, c := range []struct{ voters, others, list, offline, want string }{
		{"a", "", "a", "", "a"},
		{"a", "", "ab", "", "a"},
		{"a", "", "abc", "", "abc"},
		{"a", "", "abc", "c", "a"},
		{"a", "", "abcd", "", "abc"},
		{"a", "", "abcd", "b", "acd"},
		{"a", "", "abcde", "", "abcde"},
		{"a", "", "b", "", "b"},
		{"a", "", "b", "b", "a"},
		{"a", "b", "b", "", "b"},
		{"abc", "", "ab", "", "a"},
		{"abc", "", "ab", "c", "a"},
		{"abc", "", "abd", "c", "abd"},
		{"abc", "", "bcd", "", "bcd"},
		{"abc", "", "bcd", "a", "bcd"},
		{"abc", "", "bcd", "c", "bcd"},
		{"abc", "", "def", "", "def"},
		{"abc", "", "a", "", "a"},
		{"abc", "", "b", "", "b"},
		{"abc", "", "abc", "c", "abc"},
		{"abcde", "", "abc", "de", "abc"},
		{"ab", "", "abc", "c", "a"}, // stuck halfway while c is gone
	} {
		var now []member
		var list []trust.Server
		state := map[trust.Key]health{}
		for _, x := range "abcdef" {
			on := !strings.ContainsRune(c.offline, x)
			state[srv(x).Key] = health{online: on, current: on}
		}
		for _, x := range c.voters {
			now = append(now, member{srv(x), true})
		}
		for _, x := range c.others {
			now = append(now, member{srv(x), false})
		}
		for _, x := range c.list {
			list = append(list, srv(x))
		}
		self := rune(0)
		var steps []string
		for range 40 {
			on, all := 0, 0
			for _, m := range now {
				if m.voter {
					all++
					if state[m.Key].online {
						on++
						if self == 0 {
							self = rune(m.Key[0])
						}
					}
				}
			}
			if on <= all/2 {
				t.Fatalf("%+v: no majority after %v", c, steps)
			}
			p := plan(srv(self).Key, list, now, state, all%2 == 0)
			if p == nil {
				break
			}
			steps = append(steps, p.do+" "+p.what.Addr)
			i := slices.IndexFunc(now, func(m member) bool { return m.Key == p.what.Key })
			switch p.do {
			case "add":
				// A new server takes nothing from one that is not on the list.
				if !slices.ContainsFunc(list, func(x trust.Server) bool { return x.Key == srv(self).Key }) &&
					slices.ContainsFunc(now, func(m member) bool { return m.voter && slices.Contains(list, m.Server) && state[m.Key].online }) {
					t.Fatalf("%+v: a removed server added one after %v", c, steps)
				}
				now = append(now, member{p.what, false})
			case "promote":
				now[i].voter = true
			case "demote":
				now[i].voter = false
			case "remove":
				if p.what.Key == srv(self).Key {
					t.Fatalf("%+v: the active server removed itself", c)
				}
				now = slices.Delete(now, i, i+1)
			case "hand over to":
				if !now[i].voter || !state[p.what.Key].online {
					t.Fatalf("%+v: handed over to one that cannot be active", c)
				}
				self = rune(p.what.Key[0])
			}
		}
		var got []rune
		for _, m := range now {
			if m.voter {
				got = append(got, rune(m.Key[0]))
			}
		}
		slices.Sort(got)
		if string(got) != c.want {
			t.Errorf("%+v: ended with %q after %v", c, string(got), steps)
		}
	}
}
