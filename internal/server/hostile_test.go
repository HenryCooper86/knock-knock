package server

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// hostile speaks Raft with the key of a server that turned against the others.
type hostile struct {
	c   *cluster
	key ed25519.PrivateKey
	*raft.NetworkTransport
}

func (h *hostile) Accept() (net.Conn, error) { select {} }
func (h *hostile) Close() error              { return nil }
func (h *hostile) Addr() net.Addr            { return raftAddr(trust.PublicKey(h.key).String()) }
func (h *hostile) Dial(a raft.ServerAddress, d time.Duration) (net.Conn, error) {
	i := slices.IndexFunc(h.c.all, func(n *testNode) bool { return n.Key.String() == string(a) })
	conn, err := transport.Dial(h.c.Context(), h.key, h.c.all[i].Server, transport.RaftProtocol)
	if err != nil {
		return nil, err
	}
	_, err = conn.Write(append(binary.BigEndian.AppendUint32(nil, 2), "{}"...))
	return conn, err
}

func (c *cluster) hostile(k ed25519.PrivateKey) *hostile {
	h := &hostile{c: c, key: k}
	h.NetworkTransport = raft.NewNetworkTransport(h, 3, 3*time.Second, io.Discard)
	return h
}

func (h *hostile) header() raft.RPCHeader {
	id := []byte(trust.PublicKey(h.key).String())
	return raft.RPCHeader{ProtocolVersion: 3, ID: id, Addr: id}
}

func (n *testNode) raft() *raft.Raft { n.srv.mu.Lock(); defer n.srv.mu.Unlock(); return n.srv.raft }

// lead acts as the active server towards n, with entries after n's last one.
func (h *hostile) lead(n *testNode, jump uint64, entries ...*raft.Log) error {
	id, addr := raftServer(n.Key)
	st := raftStore{n.srv.db}
	last, err := st.LastIndex()
	if err != nil {
		return err
	}
	var l raft.Log
	st.GetLog(last, &l)
	term := n.raft().CurrentTerm() + jump
	for i, e := range entries {
		e.Index, e.Term = last+1+uint64(i), term
	}
	var resp raft.AppendEntriesResponse
	return h.AppendEntries(id, addr, &raft.AppendEntriesRequest{RPCHeader: h.header(), Term: term, PrevLogEntry: last, PrevLogTerm: l.Term,
		Entries: entries, LeaderCommitIndex: last + uint64(len(entries))}, &resp)
}

func configuration(voters ...trust.Key) *raft.Log {
	var c raft.Configuration
	for _, k := range voters {
		id, addr := raftServer(k)
		c.Servers = append(c.Servers, raft.Server{ID: id, Address: addr})
	}
	return &raft.Log{Type: raft.LogConfiguration, Data: raft.EncodeConfiguration(c)}
}

// works checks that honest servers still accept changes, also after a restart.
func (c *cluster) works(ns ...*testNode) {
	c.Helper()
	c.nodes = ns
	c.invite()
	c.same(ns...)
	for _, n := range ns {
		n.stop()
	}
	for _, n := range ns {
		c.start(n, false)
	}
	c.invite()
	c.same(ns...)
}

func TestHostileServerCannotDisableOthers(t *testing.T) {
	c := newCluster(t, 3, nil)
	bad := c.others(c.active())[0]
	rest := c.others(bad)
	h := c.hostile(bad.srv.priv)
	outsider := trust.PublicKey(trust.NewSigningKey())
	keys := func(n *testNode) []trust.Key { return []trust.Key{n.Key} }
	for _, n := range rest {
		for what, e := range map[string]*raft.Log{
			"unreadable configuration": {Type: raft.LogConfiguration, Data: []byte{0xc1}},
			"one without the others":   configuration(keys(n)...),
			"one without voters":       configuration(),
			"one with an outsider":     configuration(n.Key, outsider),
			"old kind of entry":        {Type: raft.LogAddPeerDeprecated, Data: []byte{0xc1}},
		} {
			if err := h.lead(n, 1, e); err == nil {
				t.Errorf("accepted: %s", what)
			}
		}
		if err := h.lead(n, math.MaxUint64/2); err == nil {
			t.Error("accepted an impossible term")
		}
		id, addr := raftServer(n.Key)
		gap := []*raft.Log{{Index: 1 << 40, Term: 1, Type: raft.LogNoop}}
		var resp raft.AppendEntriesResponse
		if h.AppendEntries(id, addr, &raft.AppendEntriesRequest{RPCHeader: h.header(), Term: n.raft().CurrentTerm() + 1, PrevLogEntry: 1, PrevLogTerm: 1, Entries: gap}, &resp) == nil {
			t.Error("accepted a gap")
		}
		short, _ := json.Marshal(c.log.Since(0)[:1])
		for _, data := range []string{`{"not":"a log"}`, "[]", "null", string(short)} {
			var resp raft.InstallSnapshotResponse
			if h.InstallSnapshot(id, addr, &raft.InstallSnapshotRequest{RPCHeader: h.header(), SnapshotVersion: 1, Term: n.raft().CurrentTerm() + 1, LastLogIndex: 1000, LastLogTerm: 1,
				Configuration: configuration(rest[0].Key, rest[1].Key, bad.Key).Data, ConfigurationIndex: 1, Size: int64(len(data))}, &resp, strings.NewReader(data)) == nil {
				t.Errorf("accepted the snapshot %.20q", data)
			}
		}
	}
	bad.stop()
	c.works(rest...)
}

// Entries that were agreed on stay, also right after a restart, when Raft
// itself does not know yet how far that was.
func TestHostileServerCannotEraseHistory(t *testing.T) {
	c := newCluster(t, 3, nil)
	for range 3 {
		c.invite()
	}
	c.same(c.nodes...)
	bad := c.others(c.active())[0]
	rest := c.others(bad)
	bad.stop()
	erase := func(n *testNode) {
		t.Helper()
		id, addr := raftServer(n.Key)
		var l raft.Log
		c.ok(raftStore{n.srv.db}.GetLog(3, &l))
		term := n.raft().CurrentTerm() + 5
		var resp raft.AppendEntriesResponse
		err := c.hostile(bad.srv.priv).AppendEntries(id, addr, &raft.AppendEntriesRequest{RPCHeader: raft.RPCHeader{ProtocolVersion: 3, ID: []byte(bad.Key.String()), Addr: []byte(bad.Key.String())},
			Term: term, PrevLogEntry: 3, PrevLogTerm: l.Term, Entries: []*raft.Log{{Index: 4, Term: term, Type: raft.LogNoop}}, LeaderCommitIndex: 4}, &resp)
		if err == nil || !strings.Contains(err.Error(), "agreed on") {
			t.Errorf("got %+v, %v", resp, err)
		}
	}
	for _, n := range rest {
		erase(n)
	}
	for _, n := range rest {
		n.stop()
	}
	c.start(rest[0], false)
	erase(rest[0])
	c.start(rest[1], false)
	c.works(rest...)
}

func TestOutsiderCannotGetIn(t *testing.T) {
	c := newCluster(t, 3, nil)
	bad := c.others(c.active())[0]
	n := c.others(bad)[0]
	outsider := trust.NewSigningKey()
	// This keeps every listed server.
	err := c.hostile(bad.srv.priv).lead(n, 1, configuration(c.nodes[0].Key, c.nodes[1].Key, c.nodes[2].Key, trust.PublicKey(outsider)))
	if err == nil || !strings.Contains(err.Error(), "does not list") {
		t.Fatalf("got %v", err)
	}
	cfg, err := transport.ClientConfig(outsider, n.Key)
	c.ok(err)
	r, _ := http.NewRequest("GET", "https://"+n.Addr+"/v1/log?from=0", nil)
	r.Header.Set(forHeader, trust.PublicKey(c.admin).String())
	resp, err := transport.HTTP(cfg).RoundTrip(r)
	c.ok(err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an outsider spoke for the admin: %s", resp.Status)
	}
	bad.stop()
	c.works(c.others(bad)...)
}

// The history that a new server gets begins with a server that is long gone.
func TestNewServerAfterTheFirstIsGone(t *testing.T) {
	c := newCluster(t, 2, nil)
	first := c.nodes[0]
	c.nodes = c.nodes[1:]
	e, err := c.log.SignServers(c.admin, []trust.Server{c.nodes[0].Server})
	c.ok(err)
	c.ok(c.client(c.admin, first).Submit(t.Context(), e))
	c.ok(c.log.Append(e))
	c.settle()
	first.stop()
	c.enlist(c.node())
	c.enlist(c.node())
	c.settle()
	c.works(c.nodes...)
}

// A removed server that does not want to leave keeps acting as the active one,
// over connections it opened before.
func TestRemovedServerLosesItsInfluence(t *testing.T) {
	c := newCluster(t, 3, nil)
	bad := c.others(c.active())[0]
	rest := c.others(bad)
	h := c.hostile(bad.srv.priv)
	bad.stop()
	c.ok(h.lead(rest[0], 0))
	c.nodes = rest
	c.servers(rest...)
	stop := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			case <-time.After(beat / 5):
				for _, n := range rest {
					h.lead(n, 1)
				}
			}
		}
	}()
	defer func() { close(stop); <-ended }()
	start := time.Now()
	c.eventually("the removed server to be out", func() bool {
		return !slices.ContainsFunc(rest, func(n *testNode) bool {
			return slices.ContainsFunc(members(n.raft()), func(m raft.Server) bool { return string(m.ID) == bad.Key.String() })
		})
	})
	c.invite()
	c.same(rest...)
	t.Logf("out after %v", time.Since(start).Round(time.Millisecond))
	if rest[0].srv.isPeer(bad.Key) || h.lead(rest[0], 1) == nil {
		t.Error("still listened to")
	}
}

// A list that an interrupted 'knk server add' left with a new server must
// give way to the one that got into the log.
func TestAbandonedListGivesWay(t *testing.T) {
	c := newCluster(t, 3, nil)
	gone := c.others(c.active())[0]
	keep := c.others(gone)
	aborted := trust.Server{Addr: "127.0.0.1:9", Key: trust.PublicKey(trust.NewSigningKey())}
	e, err := c.log.SignServers(c.admin, []trust.Server{c.nodes[0].Server, c.nodes[1].Server, c.nodes[2].Server, aborted})
	c.ok(err)
	b, _ := json.Marshal(e)
	for _, n := range keep {
		conn, err := transport.Dial(t.Context(), trust.NewSigningKey(), n.Server, transport.RaftProtocol)
		c.ok(err)
		conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
		io.ReadAll(conn)
		conn.Close()
		if !n.srv.isPeer(aborted.Key) {
			t.Fatal("the list was not learned, so this tests nothing")
		}
	}
	c.nodes = keep
	c.servers(keep...)
	c.settle()
	for _, n := range keep {
		if n.srv.isPeer(gone.Key) || n.srv.isPeer(aborted.Key) {
			t.Error("the abandoned list is still in force")
		}
	}
}

func TestInviteCanBeSentAgain(t *testing.T) {
	c := newCluster(t, 1, nil)
	inv := trust.NewSigningKey()
	c.put(func(l *trust.Log) (trust.Signed, error) {
		return l.SignInvite(c.admin, trust.Invite{Key: trust.PublicKey(inv), Uses: 1, Expires: time.Now().Unix() + 3600})
	})
	req, err := trust.SignJoin(trust.NewSigningKey(), trust.JoinRequest{Network: c.log.ID(), Name: "x", WireGuard: trust.Key{3}})
	c.ok(err)
	e, err := c.log.SignDevice(inv, req)
	c.ok(err)
	for range 2 { // as if the first answer was lost
		c.ok(c.client(inv).Submit(t.Context(), e))
	}
}

// With one server down, removing the active one must not lock anybody out.
func TestRemovingTheActiveServerWhileAnotherIsDown(t *testing.T) {
	c := newCluster(t, 3, nil)
	c.lead(c.nodes[0])
	first, second, down := c.nodes[0], c.nodes[1], c.nodes[2]
	c.crash(down)
	time.Sleep(3 * beat)
	e, err := c.log.SignServers(c.admin, []trust.Server{second.Server, down.Server})
	c.ok(err)
	c.ok(c.client(c.admin, first).Submit(t.Context(), e))
	c.ok(c.log.Append(e))
	// The first server hands over, which takes a moment.
	ok, longest := time.Now(), time.Duration(0)
	for end := time.Now().Add(25 * beat); time.Now().Before(end); time.Sleep(beat / 4) {
		if _, err := c.client(c.admin, second).Servers(t.Context()); err == nil {
			ok = time.Now()
		} else if longest = max(longest, time.Since(ok)); longest > 5*beat {
			t.Fatalf("a listed server cannot answer for %s: %v", longest, err)
		}
	}
	t.Logf("no answer for at most %s", longest)
	c.start(down, false)
	c.nodes = c.nodes[1:]
	c.settle()
	first.stop()
	c.works(c.nodes...)
}

func TestOldVersionStaysStopped(t *testing.T) {
	c := newCluster(t, 1, nil)
	n := c.nodes[0]
	n.srv.commit(signRaw(c.admin, `{"seq":%d,"prev":%q,"time":%d,"signer":%q,"teleport":{}}`, c.log.Len(), c.log.Head(), time.Now().Unix(), trust.PublicKey(c.admin)))
	if err := <-n.done; err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Fatal(err)
	}
	n.done <- nil
	n.stop()
	// Otherwise another entry could take the place of the one it cannot read.
	for _, takeOver := range []bool{false, true} {
		if s, err := Open(Config{Path: n.path, Heartbeat: beat, TakeOver: takeOver}); err == nil || !strings.Contains(err.Error(), "newer version") {
			t.Errorf("take over %v: %v", takeOver, err)
			if s != nil {
				s.Close()
			}
		}
	}
}

func TestSyncWhileTheActiveServerChanges(t *testing.T) {
	c := newCluster(t, 1, nil)
	k := c.join("a", 1)
	a, done := c.client(k), make(chan bool)
	go func() {
		defer close(done)
		for range 100 {
			a.Sync(t.Context(), 0, "", 0)
		}
	}()
	for range 50 {
		c.srv.mu.Lock()
		c.srv.reset()
		c.srv.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	<-done
}

// A server must still accept the others after a hostile one raised the term as
// far as it could.
func TestHugeTermLocksNobodyOut(t *testing.T) {
	c := newCluster(t, 3, nil)
	bad := c.others(c.active())[0]
	rest := c.others(bad)
	h := c.hostile(bad.srv.priv)
	bad.stop()
	if h.lead(rest[0], uint64(time.Now().Add(time.Hour).UnixMicro())) == nil {
		t.Error("accepted an impossible term")
	}
	for _, n := range rest {
		c.ok(h.lead(n, uint64(time.Now().UnixMicro())-n.raft().CurrentTerm()))
	}
	c.nodes = rest
	c.invite()
	c.servers(rest...)
	c.settle()
	c.enlist(c.node())
	c.settle()
	c.works(c.nodes...)
}

func (h *hostile) snapshot(v *testNode, index uint64, size int64, data io.Reader) error {
	term := v.raft().CurrentTerm() + 1
	id, addr := raftServer(v.Key)
	var resp raft.InstallSnapshotResponse
	return h.InstallSnapshot(id, addr, &raft.InstallSnapshotRequest{RPCHeader: h.header(), SnapshotVersion: 1, Term: term, LastLogIndex: index, LastLogTerm: term,
		Configuration: raft.EncodeConfiguration(v.raft().GetConfiguration().Configuration()), ConfigurationIndex: 1, Size: size}, &resp, data)
}

// An old snapshot, though genuine, would leave a server without the entries
// after it.
func TestOldSnapshotIsRefused(t *testing.T) {
	c := newCluster(t, 3, func(r *raft.Config) {
		r.SnapshotThreshold, r.TrailingLogs, r.SnapshotInterval = 4, 1, 20*time.Millisecond
	})
	for range 8 {
		c.invite()
	}
	c.same(c.nodes...)
	bad := c.others(c.active())[0]
	rest := c.others(bad)
	h := c.hostile(bad.srv.priv)
	bad.stop()
	for _, v := range rest {
		c.eventually("old entries to be gone", func() bool { i, _ := raftStore{v.srv.db}.FirstIndex(); return i > 3 })
		v.srv.mu.Lock()
		data, _ := json.Marshal(v.srv.log.Since(0))
		v.srv.mu.Unlock()
		for _, i := range []uint64{1, v.raft().AppliedIndex()} {
			if err := h.snapshot(v, i, int64(len(data)), strings.NewReader(string(data))); err == nil {
				t.Errorf("accepted a snapshot of entry %d", i)
			}
		}
	}
	c.works(rest...)
}

// stalled sends some data, and then nothing until it is stopped.
type stalled struct {
	n    int
	stop chan struct{}
}

func (r *stalled) Read(b []byte) (int, error) {
	if r.n > 0 {
		n := copy(b, strings.Repeat(" ", min(len(b), r.n)))
		r.n -= n
		return n, nil
	}
	<-r.stop
	return 0, io.EOF
}

// A server that stops in the middle of a message must not hold up the others,
// or it could not even be removed.
func TestStalledSnapshotHoldsNothingUp(t *testing.T) {
	c := newCluster(t, 3, nil)
	a := c.active()
	bad := c.others(a)[0]
	rest := c.others(bad)
	v := c.others(a)[1]
	h := c.hostile(bad.srv.priv)
	bad.stop()
	stop := make(chan struct{})
	defer close(stop)
	ended := make(chan error, 40)
	for range cap(ended) { // more than are allowed at a time
		go func() { ended <- h.snapshot(v, 1000, 8<<20, &stalled{1 << 18, stop}) }()
	}
	open := func() int {
		v.srv.stream.mu.Lock()
		defer v.srv.stream.mu.Unlock()
		return len(v.srv.stream.conns[bad.Key])
	}
	c.eventually("the connections", func() bool { return open() == maxPeerConns })
	c.nodes = rest
	c.invite()
	c.servers(rest...)
	c.settle()
	c.eventually("the silent connections to be closed", func() bool { return open() == 0 })
	c.invite()
	c.same(rest...)
}

// The same as TestAbandonedListGivesWay, but the list arrives when something
// else already has its position.
func TestAbandonedListComesLate(t *testing.T) {
	c := newCluster(t, 3, nil)
	aborted := trust.Server{Addr: "127.0.0.1:9", Key: trust.PublicKey(trust.NewSigningKey())}
	e, err := c.log.SignServers(c.admin, []trust.Server{c.nodes[0].Server, c.nodes[1].Server, c.nodes[2].Server, aborted})
	c.ok(err)
	c.invite()
	c.same(c.nodes...)
	bad := c.others(c.active())[0]
	n := c.others(bad)[0]
	h := c.hostile(bad.srv.priv)
	b, _ := json.Marshal(e)
	conn, err := transport.Dial(t.Context(), trust.NewSigningKey(), n.Server, transport.RaftProtocol)
	c.ok(err)
	conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
	io.ReadAll(conn)
	conn.Close()
	bad.stop()
	err = h.lead(n, 1, &raft.Log{Type: raft.LogCommand, Data: b},
		configuration(c.nodes[0].Key, c.nodes[1].Key, c.nodes[2].Key, aborted.Key))
	if err == nil || n.srv.isPeer(aborted.Key) {
		t.Errorf("an abandoned list is in force: %v", err)
	}
	c.works(c.others(bad)...)
}

// What a server missed can include its own removal.
func TestRemovedServerReturns(t *testing.T) {
	c := newCluster(t, 3, nil)
	all := slices.Clone(c.nodes)
	back := c.others(c.active())[0]
	back.stop()
	c.nodes = c.others(back)
	c.servers(c.nodes...)
	c.settle()
	c.start(back, false)
	c.nodes = all
	c.servers(all...)
	c.settle()
	c.works(all...)
}

// An entry that this version cannot read may be further ahead than the next.
func TestNewerEntryIsRemembered(t *testing.T) {
	c := newCluster(t, 1, nil)
	n := c.nodes[0]
	n.stop()
	mark := func(body string) {
		s, err := Open(Config{Path: n.path, Heartbeat: beat})
		c.ok(err)
		c.ok(s.putMeta(keyNewer, signRaw(c.admin, `{"seq":%d,"prev":%q,"time":%d,"signer":%q,`+body+`}`, c.log.Len()+3, c.log.Head(), time.Now().Unix(), trust.PublicKey(c.admin))))
		s.Close()
	}
	open := func(takeOver bool) error {
		s, err := Open(Config{Path: n.path, Heartbeat: beat, TakeOver: takeOver})
		if err == nil {
			s.Close()
		}
		return err
	}
	// After an update this server can read it, but still has to catch up.
	mark(`"revoke_device":"` + trust.PublicKey(c.admin).String() + `"`)
	if err := open(true); err == nil || !strings.Contains(err.Error(), "start it normally") {
		t.Errorf("take-over: %v", err)
	}
	c.ok(open(false))
	mark(`"teleport":{}`)
	for _, takeOver := range []bool{false, true} {
		if err := open(takeOver); err == nil || !strings.Contains(err.Error(), "newer version") {
			t.Errorf("take-over %v: %v", takeOver, err)
		}
	}
}

// Raft does not look at the content of an entry it already has, so nothing may
// be concluded from it.
func TestRepeatedEntryIsNotBelieved(t *testing.T) {
	c := newCluster(t, 3, nil)
	c.invite()
	c.same(c.nodes...)
	bad := c.others(c.active())[0]
	rest := c.others(bad)
	h := c.hostile(bad.srv.priv)
	bad.stop()
	outsider := trust.PublicKey(trust.NewSigningKey())
	for _, v := range rest {
		for _, members := range [][]trust.Key{{bad.Key}, {c.all[0].Key, c.all[1].Key, c.all[2].Key, outsider}} {
			st := raftStore{v.srv.db}
			last, err := st.LastIndex()
			c.ok(err)
			var l, prev raft.Log
			c.ok(st.GetLog(last, &l))
			c.ok(st.GetLog(last-1, &prev))
			term := v.raft().CurrentTerm() + 1
			repeated, next := configuration(members...), configuration(members...)
			repeated.Index, repeated.Term, next.Index, next.Term = last, l.Term, last+1, term
			id, addr := raftServer(v.Key)
			var resp raft.AppendEntriesResponse
			if h.AppendEntries(id, addr, &raft.AppendEntriesRequest{RPCHeader: h.header(), Term: term, PrevLogEntry: last - 1, PrevLogTerm: prev.Term,
				Entries: []*raft.Log{repeated, next}, LeaderCommitIndex: last + 1}, &resp) == nil {
				t.Error("believed a forged copy")
			}
		}
	}
	c.works(rest...)
}

// A server with a false position must not claim to have what it never applies.
// The others can go on, if need be with a take-over, and lose nothing.
func TestFalsePositionLosesNothing(t *testing.T) {
	c := newCluster(t, 3, nil)
	c.invite()
	c.same(c.nodes...)
	a := c.active()
	bad := c.others(a)[0]
	v := c.others(a)[1]
	h := c.hostile(bad.srv.priv)
	v.srv.mu.Lock()
	data, err := json.Marshal(v.srv.log.Since(0))
	v.srv.mu.Unlock()
	c.ok(err)
	id, addr := raftServer(v.Key)
	var resp raft.InstallSnapshotResponse
	c.ok(h.InstallSnapshot(id, addr, &raft.InstallSnapshotRequest{RPCHeader: h.header(), SnapshotVersion: 1, Term: v.raft().CurrentTerm(), LastLogIndex: 1_000_000, LastLogTerm: 1,
		Configuration: raft.EncodeConfiguration(v.raft().GetConfiguration().Configuration()), ConfigurationIndex: 1, Size: int64(len(data))}, &resp, strings.NewReader(string(data))))
	c.nodes = []*testNode{a, bad}
	c.invite()
	c.same(a)
	time.Sleep(10 * beat)
	last, err := raftStore{v.srv.db}.LastIndex()
	c.ok(err)
	if now := a.raft().LastIndex(); v.head() != c.log.Head() && last >= now {
		t.Errorf("confirmed entry %d without applying it", last)
	}
	for _, n := range c.all {
		n.stop()
	}
	c.start(a, true)
	c.nodes = []*testNode{a}
	c.invite()
	c.same(a)
}

// The list changes while the active server is busy with an earlier one, and
// the others must accept every step that this leads to.
func TestListChangesDuringSteps(t *testing.T) {
	c := newCluster(t, 3, nil)
	// A server that never answers makes the active one wait before each step.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	c.ok(err)
	defer ln.Close()
	silent := trust.Server{Addr: ln.Addr().String(), Key: trust.PublicKey(trust.NewSigningKey())}
	for range 3 {
		c.put(func(l *trust.Log) (trust.Signed, error) {
			return l.SignServers(c.admin, append(slices.Clone(l.Servers()), silent))
		})
		time.Sleep(4 * beat)
		c.servers(c.nodes...)
		time.Sleep(8 * beat)
	}
	c.settle()
	c.works(c.nodes...)
}

// A list that lost a race for its position stays in Raft's log.
func TestRejectedListIsNotMistaken(t *testing.T) {
	c := newCluster(t, 3, nil)
	a := c.active()
	away := c.others(a)[0]
	rest := c.others(away)
	away.stop()
	c.nodes = rest
	other := trust.Server{Addr: "127.0.0.1:9", Key: trust.PublicKey(trust.NewSigningKey())}
	lost, err := c.log.SignServers(c.admin, []trust.Server{rest[0].Server, other})
	c.ok(err)
	extra := c.node()
	won, err := c.log.SignServers(c.admin, []trust.Server{c.all[0].Server, c.all[1].Server, c.all[2].Server, extra.Server})
	c.ok(err)
	c.ok(c.log.Append(won))
	hold := a.srv // so that both are there before the next step
	hold.changing.Lock()
	for i, e := range []trust.Signed{won, lost} {
		b, err := json.Marshal(e)
		c.ok(err)
		c.eventually("a list to be agreed on", func() bool { // the active server can change
			f := c.active().raft().Apply(b, leaderWait)
			if f.Error() != nil {
				return false
			}
			if err, _ := f.Response().(error); (err == nil) != (i == 0) {
				t.Fatalf("list %d: %v", i, err)
			}
			return true
		})
	}
	hold.changing.Unlock()
	c.eventually("the extra server to be added", func() bool {
		a = c.active()
		return slices.ContainsFunc(members(a.raft()), func(m raft.Server) bool { return string(m.ID) == extra.Key.String() })
	})
	// In smaller pieces the first list could be in force before the second comes.
	st := raftStore{a.srv.db}
	last, err := st.LastIndex()
	c.ok(err)
	term := a.raft().CurrentTerm()
	for _, n := range rest {
		n.stop()
	}
	st.db, err = bolt.Open(a.path, 0o600, nil)
	c.ok(err)
	c.start(away, false)
	var prev raft.Log
	from, err := raftStore{away.srv.db}.LastIndex()
	c.ok(err)
	c.ok(st.GetLog(from, &prev))
	var missed []*raft.Log
	for i := from + 1; i <= last; i++ {
		l := new(raft.Log)
		c.ok(st.GetLog(i, l))
		missed = append(missed, l)
	}
	c.ok(st.db.Close())
	h := c.hostile(a.srv.priv)
	id, addr := raftServer(away.Key)
	var resp raft.AppendEntriesResponse
	c.ok(h.AppendEntries(id, addr, &raft.AppendEntriesRequest{RPCHeader: h.header(), Term: max(term, away.raft().CurrentTerm()),
		PrevLogEntry: from, PrevLogTerm: prev.Term, Entries: missed}, &resp))
	for _, n := range rest {
		c.start(n, false)
	}
	c.nodes = rest
	c.invite()
	c.same(c.all[:3]...)
}

// The data belongs to the service's user. Whoever broke into the server could
// leave links there, for the day that root runs it by hand on the same data.
func TestLinksInTheDataAreNotFollowed(t *testing.T) {
	c := newCluster(t, 1, nil)
	n := c.nodes[0]
	n.stop()
	dir := filepath.Dir(n.path)
	for _, name := range []string{"snapshots/permTest", "snapshots", filepath.Base(n.path)} {
		for _, takeOver := range []bool{false, true} {
			elsewhere := t.TempDir()
			precious := filepath.Join(elsewhere, "precious")
			c.ok(os.WriteFile(precious, []byte("precious"), 0o600))
			c.ok(os.MkdirAll(filepath.Join(dir, "snapshots"), 0o700))
			planted, aside := filepath.Join(dir, name), filepath.Join(elsewhere, "aside")
			if name != "snapshots/permTest" {
				c.ok(os.Rename(planted, aside))
			}
			to := map[string]string{"snapshots/permTest": precious, "snapshots": elsewhere, filepath.Base(n.path): filepath.Join(elsewhere, "made")}[name]
			c.ok(os.Symlink(to, planted))
			s, err := Open(Config{Path: n.path, Heartbeat: beat, TakeOver: takeOver})
			if err == nil || !strings.Contains(err.Error(), "is a link") {
				t.Errorf("%s, take over %v: %v", name, takeOver, err)
			}
			if s != nil {
				s.Close()
			}
			if b, err := os.ReadFile(precious); string(b) != "precious" {
				t.Errorf("%s, take over %v: a file elsewhere is now %q, %v", name, takeOver, b, err)
			}
			if _, err := os.Lstat(filepath.Join(elsewhere, "made")); err == nil {
				t.Errorf("%s, take over %v: made a file elsewhere", name, takeOver)
			}
			os.Remove(planted)
			if name != "snapshots/permTest" {
				c.ok(os.Rename(aside, planted))
			}
		}
	}
	s, err := Open(Config{Path: n.path, Heartbeat: beat})
	c.ok(err)
	s.Close()
}
