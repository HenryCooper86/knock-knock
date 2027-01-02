package server

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Raft expects servers that can fail but do not lie. The guard checks what
// another server sends before Raft acts on it, so that a hostile one cannot
// crash this one, leave it unable to start, or push listed servers out.
type guard struct {
	*raft.NetworkTransport
	s      *Server
	closed chan struct{} // the connections that t uses have ended
	in     chan raft.RPC
	turn   sync.Mutex // held while Raft handles a message
}

const (
	maxSnapshot  = 128 << 20
	maxPeerConns = 16
)

// ceiling bounds terms and positions in Raft's log. Honest servers never get
// near it, and a hostile one that goes there does no harm, because it rises
// faster than they count. It must not depend on what this server has seen: one
// that is new or was away would refuse the others.
func ceiling() uint64 { return uint64(time.Now().UnixMicro()) }

func (s *Server) guarded(t *raft.NetworkTransport, closed chan struct{}) *guard {
	g := &guard{NetworkTransport: t, s: s, closed: closed, in: make(chan raft.RPC)}
	go func() {
		for {
			select {
			case rpc := <-t.Consumer():
				go g.handle(rpc) // one that takes long must not hold up others
			case <-closed:
				return
			}
		}
	}()
	return g
}

// handle passes on a message that is in order. Raft gets the next one only when
// it is done with this one, so that a check does not rely on something that
// changes before Raft acts.
func (g *guard) handle(rpc raft.RPC) {
	var body []byte
	if m, ok := rpc.Command.(*raft.InstallSnapshotRequest); ok {
		if m.Size < 0 || m.Size > maxSnapshot {
			g.refuse(rpc, errors.New("impossible snapshot"))
			return
		}
		var err error
		if body, err = io.ReadAll(rpc.Reader); err != nil {
			g.refuse(rpc, err)
			return
		}
		rpc.Reader = bytes.NewReader(body)
	}
	g.turn.Lock()
	defer g.turn.Unlock()
	if err := g.check(rpc.Command, body); err != nil {
		g.refuse(rpc, err)
		return
	}
	answer := make(chan raft.RPCResponse, 1)
	passed := rpc
	passed.RespChan = answer
	select {
	case g.in <- passed:
	case <-g.closed:
		return
	}
	select {
	case a := <-answer:
		rpc.RespChan <- a
	case <-g.closed:
	}
}

func (g *guard) refuse(rpc raft.RPC, err error) {
	slog.Warn("refused a message from another server", "err", err)
	if rpc.Reader != nil {
		io.Copy(io.Discard, rpc.Reader)
	}
	rpc.Respond(nil, err)
}

func (g *guard) Consumer() <-chan raft.RPC { return g.in }

func (g *guard) SetHeartbeatHandler(f func(raft.RPC)) {
	g.NetworkTransport.SetHeartbeatHandler(func(rpc raft.RPC) {
		if err := g.check(rpc.Command, nil); err != nil {
			g.refuse(rpc, err)
			return
		}
		f(rpc)
	})
}

func checkTerm(t uint64) error {
	if t > ceiling() {
		return errors.New("impossible term")
	}
	return nil
}

func (g *guard) check(command any, body []byte) error {
	switch m := command.(type) {
	case *raft.AppendEntriesRequest:
		return g.checkEntries(m)
	case *raft.RequestVoteRequest:
		return checkTerm(m.Term)
	case *raft.RequestPreVoteRequest:
		return checkTerm(m.Term)
	case *raft.InstallSnapshotRequest:
		return g.checkSnapshot(m, body)
	}
	return nil
}

// done returns the index up to which Raft's log is agreed on.
func (g *guard) done() uint64 {
	g.s.mu.Lock()
	r, done := g.s.raft, g.s.agreed
	g.s.mu.Unlock()
	if r != nil {
		done = max(done, r.CommitIndex(), r.AppliedIndex())
	}
	return done
}

// has reports whether Raft's log or a snapshot has this position.
func (g *guard) has(i, term uint64) (bool, error) {
	var l raft.Log
	if (raftStore{g.s.db}).GetLog(i, &l) == nil && l.Term == term {
		return true, nil
	}
	snaps, err := g.s.snaps.List()
	return slices.ContainsFunc(snaps, func(m *raft.SnapshotMeta) bool { return m.Index == i && m.Term == term }), err
}

func (g *guard) checkEntries(m *raft.AppendEntriesRequest) error {
	if err := checkTerm(m.Term); err != nil {
		return err
	}
	term, members := m.PrevLogTerm, false
	for i, e := range m.Entries {
		if e == nil || e.Index != m.PrevLogEntry+1+uint64(i) || e.Index > ceiling() || e.Term < term || e.Term > m.Term {
			return errors.New("entries are not in order")
		}
		term = e.Term
		switch e.Type {
		case raft.LogNoop, raft.LogBarrier, raft.LogCommand:
		case raft.LogConfiguration:
			members = true
		default:
			return errors.New("unknown kind of entry")
		}
	}
	if len(m.Entries) == 0 {
		return nil
	}
	if m.PrevLogEntry > 0 {
		// Raft answers that it lacks what comes before, and gets that first.
		if ok, err := g.has(m.PrevLogEntry, m.PrevLogTerm); err != nil || !ok {
			return err
		}
	}
	var at *position
	if members {
		var err error
		if at, err = g.s.position(m.PrevLogEntry); err != nil {
			return err
		}
	}
	done, same := g.done(), true
	for _, e := range m.Entries {
		var old raft.Log
		have := (raftStore{g.s.db}).GetLog(e.Index, &old) == nil
		same = same && have && old.Term == e.Term
		if e.Index <= done && !have {
			// Raft would confirm it but never apply it.
			return errors.New("entries are from before this server's last snapshot; if this repeats, a hostile server gave this one a false position, see 'Several servers' in docs/design.md")
		}
		if e.Index <= done && !same {
			return errors.New("entries would replace ones that were agreed on")
		}
		if !members {
			continue
		}
		// Raft keeps the entries it has, up to the first that differs, and does
		// not look at the content of these again.
		if same {
			e = &old
		}
		if err := at.pass(e, same); err != nil {
			return err
		}
	}
	// A server that is on its way into the list may already have to be heard.
	for _, e := range m.Entries {
		var x trust.Signed
		if e.Type == raft.LogCommand && json.Unmarshal(e.Data, &x) == nil {
			g.s.mu.Lock()
			g.s.setRoster(x, true)
			g.s.mu.Unlock()
		}
	}
	return nil
}

// checkSnapshot sees the whole snapshot, because Raft would store a bad one
// before anyone could refuse it.
func (g *guard) checkSnapshot(m *raft.InstallSnapshotRequest, body []byte) error {
	if err := checkTerm(m.Term); err != nil {
		return err
	}
	if m.SnapshotVersion != 1 || m.LastLogTerm > m.Term || m.LastLogIndex == 0 || m.LastLogIndex > ceiling() || m.ConfigurationIndex > m.LastLogIndex || int64(len(body)) != m.Size {
		return errors.New("impossible snapshot")
	}
	// Raft would go back to an older one, and miss the entries after it.
	done := g.done()
	snaps, err := g.s.snaps.List()
	if err != nil {
		return err
	}
	if m.LastLogIndex < done || slices.ContainsFunc(snaps, func(x *raft.SnapshotMeta) bool { return m.LastLogIndex < x.Index || m.LastLogTerm < x.Term }) {
		return errors.New("snapshot is older than what this server has")
	}
	if m.LastLogIndex == done { // sent again
		if ok, err := g.has(done, m.LastLogTerm); err != nil || !ok {
			return errors.Join(err, errors.New("snapshot contradicts what was agreed on"))
		}
	}
	at, err := g.s.position(done)
	if err != nil {
		return err
	}
	var entries []trust.Signed
	if err := json.Unmarshal(body, &entries); err != nil {
		return err
	}
	s := g.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(entries) == 0 {
		if s.log != nil {
			return errors.New("empty snapshot")
		}
		_, err := at.check(m.Configuration)
		return err
	}
	log, err := trust.Load(trust.EntryHash(s.genesis), entries[:1])
	if err != nil {
		return err
	}
	for _, e := range entries[1:] {
		if err := log.Append(e); err != nil {
			if errors.Is(err, trust.ErrNewer) {
				s.outdated(e, err)
			}
			return err
		}
	}
	if s.log != nil && (log.Len() < s.log.Len() || log.Conflicts(uint64(s.log.Len()), s.log.Head())) {
		return errors.New("snapshot does not extend this server's log")
	}
	at.lists, at.was = [][]trust.Server{log.Servers()}, log.WasServer
	at.left = map[raft.ServerID]bool{}
	for _, e := range entries[min(at.from, uint64(len(entries))):] {
		if _, list, err := trust.OpenServers(s.genesis, e); err == nil {
			for _, m := range at.members {
				if !slices.ContainsFunc(list, func(x trust.Server) bool { return x.Key.String() == string(m.ID) }) {
					at.left[m.ID] = true
				}
			}
		}
	}
	if _, err := at.check(m.Configuration); err != nil {
		return err
	}
	if e := log.ServersEntry(); e.Payload != nil {
		return s.setRoster(e, true)
	}
	return nil
}

// position is a place in Raft's log. Whether a change to the members is in
// order depends on the admin's list there, not on the latest one: a server that
// was away gets old changes together with new ones.
type position struct {
	s       *Server
	from    uint64 // length of the network's log that the first list is from
	members []raft.Server
	lists   [][]trust.Server // the one in force, and later ones that may be by now
	// A snapshot leaves out the steps in between, so these explain more.
	was  func(trust.Key) (string, bool) // earlier lists
	left map[raft.ServerID]bool         // removed in the meantime, and maybe listed again
}

// position describes the place after entry i.
func (s *Server) position(i uint64) (*position, error) {
	p := &position{s: s, lists: make([][]trust.Server, 1)}
	s.mu.Lock()
	if s.log != nil {
		p.from, p.lists[0] = uint64(s.log.Len()), s.log.Servers()
	}
	s.mu.Unlock()
	var since uint64
	snaps, err := s.snaps.List()
	if err != nil {
		return nil, err
	}
	for _, m := range snaps {
		if m.ConfigurationIndex >= since && m.ConfigurationIndex <= i {
			p.members, since = m.Configuration.Servers, m.ConfigurationIndex
		}
	}
	return p, s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketRaftLog).Cursor()
		for k, v := c.First(); k != nil && binary.BigEndian.Uint64(k) <= i; k, v = c.Next() {
			var l raft.Log
			if err := json.Unmarshal(v, &l); err != nil {
				return err
			}
			if l.Type == raft.LogConfiguration && l.Index < since {
				continue
			}
			if err := p.pass(&l, true); err != nil {
				return err
			}
		}
		return nil
	})
}

// pass moves on by one entry. One that this server has was checked before.
func (p *position) pass(e *raft.Log, have bool) error {
	switch e.Type {
	case raft.LogConfiguration:
		if have {
			p.members = raft.DecodeConfiguration(e.Data).Servers
			return nil
		}
		next, err := p.check(e.Data)
		if err == nil {
			p.members = next
		}
		return err
	case raft.LogCommand:
		var x trust.Signed
		if json.Unmarshal(e.Data, &x) != nil {
			return nil
		}
		// Of two entries for the same position only one gets into the
		// network's log. Finding out which takes the whole log.
		if seq, _ := trust.Peek(x); seq >= p.from {
			if _, list, err := trust.OpenServers(p.s.genesis, x); err == nil {
				p.lists = append(p.lists, list)
			}
		}
	}
	return nil
}

// check refuses a set of members that Raft cannot read, that has one the admin
// did not list, or that drops one or takes votes from ones the admin lists.
func (p *position) check(data []byte) (next []raft.Server, err error) {
	defer func() {
		if x := recover(); x != nil {
			err = fmt.Errorf("unreadable configuration: %v", x)
		}
	}()
	next = raft.DecodeConfiguration(data).Servers
	for _, list := range slices.Backward(p.lists) {
		if err = p.compare(next, list); err == nil {
			return next, nil
		}
	}
	return nil, err
}

func (p *position) compare(next []raft.Server, list []trust.Server) error {
	listed := func(m raft.Server) bool {
		return slices.ContainsFunc(list, func(x trust.Server) bool { return x.Key.String() == string(m.ID) })
	}
	in := func(ms []raft.Server, id raft.ServerID) bool {
		return slices.ContainsFunc(ms, func(m raft.Server) bool { return m.ID == id })
	}
	voters, votes, had := 0, 0, 0
	for i, m := range next {
		k, err := trust.ParseKey(string(m.ID))
		if err != nil || string(m.Address) != string(m.ID) || in(next[:i], m.ID) || m.Suffrage != raft.Voter && m.Suffrage != raft.Nonvoter {
			return errors.New("invalid configuration")
		}
		if m.Suffrage == raft.Voter {
			voters++
			if listed(m) {
				votes++
			}
		}
		known := listed(m) || in(p.members, m.ID)
		if p.was != nil && !known {
			_, known = p.was(k)
		}
		// A new server's history starts with members from before any list.
		if !known && len(p.members) > 0 {
			return errors.New("configuration has a server that the admin does not list")
		}
	}
	if voters == 0 {
		return errors.New("configuration has no voters")
	}
	for _, m := range p.members {
		if p.left[m.ID] {
			continue
		}
		if listed(m) && !in(next, m.ID) {
			return errors.New("configuration drops a server that the admin lists")
		}
		if listed(m) && m.Suffrage == raft.Voter {
			had++
		}
	}
	if len(list) >= 3 && had >= 3 && votes < 3 {
		return errors.New("configuration takes votes from servers that the admin lists")
	}
	return nil
}

// Answers can carry an impossible term too.

func (g *guard) AppendEntries(id raft.ServerID, a raft.ServerAddress, m *raft.AppendEntriesRequest, r *raft.AppendEntriesResponse) error {
	if err := g.NetworkTransport.AppendEntries(id, a, m, r); err != nil {
		return err
	}
	return checkTerm(r.Term)
}

// AppendEntriesPipeline is off, so that every answer passes through the guard.
func (g *guard) AppendEntriesPipeline(raft.ServerID, raft.ServerAddress) (raft.AppendPipeline, error) {
	return nil, raft.ErrPipelineReplicationNotSupported
}

func (g *guard) RequestVote(id raft.ServerID, a raft.ServerAddress, m *raft.RequestVoteRequest, r *raft.RequestVoteResponse) error {
	if err := g.NetworkTransport.RequestVote(id, a, m, r); err != nil {
		return err
	}
	return checkTerm(r.Term)
}

func (g *guard) RequestPreVote(id raft.ServerID, a raft.ServerAddress, m *raft.RequestPreVoteRequest, r *raft.RequestPreVoteResponse) error {
	if err := g.NetworkTransport.RequestPreVote(id, a, m, r); err != nil {
		return err
	}
	return checkTerm(r.Term)
}

func (g *guard) InstallSnapshot(id raft.ServerID, a raft.ServerAddress, m *raft.InstallSnapshotRequest, r *raft.InstallSnapshotResponse, data io.Reader) error {
	if err := g.NetworkTransport.InstallSnapshot(id, a, m, r, data); err != nil {
		return err
	}
	return checkTerm(r.Term)
}

// peerConn is a connection with another server. It ends as soon as something
// arrives from one that no longer belongs to the network.
type peerConn struct {
	net.Conn
	s    *Server
	who  trust.Key
	done func()
}

func (c peerConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil && !c.s.isPeer(c.who) {
		c.Close()
		return 0, errors.New("this server was removed from the network")
	}
	return n, err
}

func (c peerConn) Close() error {
	if c.done != nil {
		c.done()
	}
	return c.Conn.Close()
}
