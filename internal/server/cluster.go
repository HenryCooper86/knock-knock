package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/relay"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

// Several servers can hold the same log. Raft chooses one of them, which is
// active: it alone answers requests. The others keep a copy and pass on what
// they are asked, so a device can use any of them. A server on its own is a
// cluster of one, so there is only one way for the log to change.
//
// The servers do not have to trust each other for more than availability: each
// verifies every entry itself, and only an admin decides who belongs.

const (
	// leaderWait is how long a request waits while the servers choose.
	leaderWait = 5 * time.Second
	// forHeader names the device a request is passed on for.
	forHeader  = "Knock-For"
	maxPreface = 16 << 10
)

// leader is the active server, seen from another one.
type leader struct {
	trust.Server
	ctx  context.Context // ends when it is no longer active
	stop context.CancelFunc
}

func (s *Server) self() trust.Key { return trust.PublicKey(s.priv) }

// Raft knows a server by its key alone. Addresses come from the admin's lists.
func raftServer(k trust.Key) (raft.ServerID, raft.ServerAddress) {
	return raft.ServerID(k.String()), raft.ServerAddress(k.String())
}

// find returns a server by its key, also one that was removed recently.
func (s *Server) find(k trust.Key) (trust.Server, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.roster, func(x trust.Server) bool { return x.Key == k }); i >= 0 {
		return s.roster[i], true
	}
	addr, ok := "", false
	if s.log != nil {
		addr, ok = s.log.WasServer(k)
	}
	return trust.Server{Addr: addr, Key: k}, ok
}

func members(r *raft.Raft) []raft.Server {
	if r == nil {
		return nil
	}
	return r.GetConfiguration().Configuration().Servers
}

// isPeer reports whether k is another server of this network: on the admin's
// list, or removed from it but still needed for a moment to hand over.
func (s *Server) isPeer(k trust.Key) bool {
	s.mu.Lock()
	r, leaving := s.raft, false
	listed := slices.ContainsFunc(s.roster, func(x trust.Server) bool { return x.Key == k })
	if s.log != nil && !s.shunned {
		_, leaving = s.log.WasServer(k)
	}
	s.mu.Unlock()
	id := raft.ServerID(k.String())
	return k != s.self() && (listed || leaving && slices.ContainsFunc(members(r), func(x raft.Server) bool { return x.ID == id }))
}

// setRoster records a newer list of servers. One that the servers are agreeing
// on replaces another for the same position, which never got into the log. Once
// the log has reached a position, only the log says what is there.
// Callers hold s.mu.
func (s *Server) setRoster(e trust.Signed, agreed bool) error {
	seq, list, err := trust.OpenServers(s.genesis, e)
	if err != nil {
		return err
	}
	if s.log != nil && seq < uint64(s.log.Len()) || seq < s.rosterSeq || seq == s.rosterSeq && (!agreed || bytes.Equal(e.Payload, s.rosterEntry.Payload)) {
		return nil
	}
	return s.useRoster(seq, list, e)
}

func (s *Server) useRoster(seq uint64, list []trust.Server, e trust.Signed) error {
	was := s.listed()
	s.roster, s.rosterSeq, s.rosterEntry = list, seq, e
	if was && !s.listed() {
		slog.Warn("an admin removed this server from the network; when 'knk server list' no longer shows it, you can stop it and delete its data")
	}
	return s.putMeta(keyServers, e)
}

// checkRoster makes the log's own list win once the log has reached the
// position of a list from elsewhere. Callers hold s.mu.
func (s *Server) checkRoster() error {
	e := s.log.ServersEntry()
	if uint64(s.log.Len()) <= s.rosterSeq || bytes.Equal(e.Payload, s.rosterEntry.Payload) {
		return nil
	}
	if e.Payload == nil {
		return s.useRoster(0, nil, e)
	}
	seq, list, err := trust.OpenServers(s.genesis, e)
	if err != nil {
		return err
	}
	return s.useRoster(seq, list, e)
}

// listed reports whether the admin's list, if there is one, has this server.
// Callers hold s.mu.
func (s *Server) listed() bool {
	return len(s.roster) == 0 || slices.ContainsFunc(s.roster, func(x trust.Server) bool { return x.Key == s.self() })
}

func (s *Server) putMeta(k []byte, e trust.Signed) error {
	v, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put(k, v) })
}

// startRaft joins the cluster described by the stored state. A server that has
// a log but no such state starts a new one, with only itself.
func (s *Server) startRaft() error {
	notify := make(chan bool, 64) // Raft waits if this is full
	c := raft.DefaultConfig()
	c.LocalID = raft.ServerID(s.self().String())
	c.HeartbeatTimeout, c.ElectionTimeout, c.LeaderLeaseTimeout = s.cfg.Heartbeat, s.cfg.Heartbeat, s.cfg.Heartbeat/2
	c.CommitTimeout = s.cfg.Heartbeat / 20
	c.ShutdownOnRemove = false
	c.SnapshotThreshold, c.TrailingLogs = 1024, 256
	c.NotifyCh = notify
	// Entries that wait are stored together. A restored network brings all of
	// its history at once, and a write to the disk for each takes minutes.
	c.BatchApplyCh = true
	c.NoLegacyTelemetry = true
	c.Logger = hclog.New(&hclog.LoggerOptions{Name: "raft", Level: hclog.Info, Output: debugLog{}, DisableTime: true})
	if s.cfg.tune != nil {
		s.cfg.tune(c)
	}
	store := raftStore{s.db}
	snaps, err := raft.NewFileSnapshotStoreWithLogger(filepath.Dir(s.cfg.Path), 2, c.Logger)
	if err == nil {
		err = os.Chmod(snapshots(s.cfg.Path), 0o700)
	}
	if err != nil {
		return err
	}
	s.snaps = snaps
	s.stream = &stream{s: s, in: make(chan net.Conn), closed: make(chan struct{}), conns: map[trust.Key][]net.Conn{}}
	trans := s.guarded(raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{Stream: s.stream, MaxPool: 3, Timeout: 10 * time.Second, Logger: c.Logger}), s.stream.closed)
	exists, err := raft.HasExistingState(store, store, snaps)
	if err == nil && !exists && s.log != nil {
		id, addr := raftServer(s.self())
		err = raft.BootstrapCluster(c, store, store, snaps, trans, raft.Configuration{Servers: []raft.Server{{ID: id, Address: addr}}})
	}
	if err != nil {
		trans.Close()
		return err
	}
	r, err := raft.NewRaft(c, fsm{s}, store, store, snaps, trans)
	if err != nil {
		trans.Close()
		return err
	}
	s.mu.Lock()
	s.raft = r
	s.mu.Unlock()
	s.wg.Go(func() { s.watch(r, notify) })
	s.wg.Go(func() { s.tend(r) })
	return nil
}

type debugLog struct{}

func (debugLog) Write(b []byte) (int, error) {
	slog.Debug(strings.TrimSpace(string(b)))
	return len(b), nil
}

// fsm applies what the servers have agreed on.
type fsm struct{ s *Server }

func (f fsm) Apply(l *raft.Log) any {
	var e trust.Signed
	if err := json.Unmarshal(l.Data, &e); err != nil {
		return err
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	f.s.agreed = max(f.s.agreed, l.Index)
	return f.s.add([]trust.Signed{e})
}

// StoreConfiguration is told which members the servers agreed on.
func (f fsm) StoreConfiguration(i uint64, _ raft.Configuration) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	f.s.agreed = max(f.s.agreed, i)
	if err := (raftStore{f.s.db}).SetUint64(keyAgreed, f.s.agreed); err != nil {
		f.s.fail(err)
	}
}

// add extends the log with entries that the servers agreed on. Ones it already
// has are no error: they can be sent again after an unclear answer, and Raft
// replays them after a restart. Callers hold s.mu.
func (s *Server) add(entries []trust.Signed) (err error) {
	changed := false
	for _, e := range entries {
		if s.log == nil {
			if s.log, err = trust.Load(trust.EntryHash(s.genesis), []trust.Signed{e}); err != nil {
				s.log = nil
				break
			}
		} else if s.log.Contains(trust.EntryHash(e)) {
			continue
		} else if err = s.log.Append(e); err != nil {
			if errors.Is(err, trust.ErrNewer) {
				s.outdated(e, err)
			}
			break
		}
		changed = true
	}
	if changed {
		s.logChanged()
	}
	return err
}

// outdated stops this server, because the others have an entry that it cannot
// read: it would serve a history that ends there. Callers hold s.mu.
func (s *Server) outdated(e trust.Signed, err error) {
	if perr := s.putMeta(keyNewer, e); perr != nil {
		slog.Error("saving an entry", "err", perr)
	}
	s.fail(fmt.Errorf("the network's log %w", err))
}

// fail makes Serve end with err.
func (s *Server) fail(err error) {
	select {
	case s.fatal <- err:
	default:
	}
}

func (f fsm) Snapshot() (raft.FSMSnapshot, error) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if f.s.log == nil {
		return snapshot(nil), nil
	}
	return snapshot(f.s.log.Since(0)), nil
}

func (f fsm) Restore(r io.ReadCloser) error {
	defer r.Close()
	var entries []trust.Signed
	if err := json.NewDecoder(r).Decode(&entries); err != nil {
		return err
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if n := len(entries); n > 0 && f.s.log != nil {
		// The own copy can be ahead of a snapshot, but must not differ from it.
		n = min(n, f.s.log.Len())
		if f.s.log.Conflicts(uint64(n), trust.EntryHash(entries[n-1])) {
			f.s.fail(errors.New("this server's log contradicts the one the servers agreed on; remove the server, delete its data and add it again"))
			return nil
		}
	}
	f.s.add(entries)
	return nil
}

type snapshot []trust.Signed

func (n snapshot) Release() {}
func (n snapshot) Persist(sink raft.SnapshotSink) error {
	if err := json.NewEncoder(sink).Encode(n); err != nil {
		sink.Cancel()
		return err
	}
	return sink.Close()
}

// logChanged applies the new state of the log to everything else. Callers hold s.mu.
func (s *Server) logChanged() {
	for id := range s.ann {
		if _, ok := s.log.Device(id); !ok {
			delete(s.ann, id)
		}
	}
	for id := range s.pending {
		if _, ok := s.log.Device(id); ok {
			delete(s.pending, id)
		}
	}
	if err := errors.Join(s.save(), s.checkRoster()); err != nil {
		s.fail(fmt.Errorf("saving the log: %w", err))
	}
	s.dropRelays()
	s.notify()
}

// commit has the servers agree on an entry. An error with status 503 leaves
// open whether they will.
func (s *Server) commit(e trust.Signed) error {
	return s.commitAll([]trust.Signed{e})
}

func (s *Server) commitAll(entries []trust.Signed) error {
	s.mu.Lock()
	r := s.raft
	if slices.ContainsFunc(entries, func(e trust.Signed) bool { _, _, err := trust.OpenServers(s.genesis, e); return err == nil }) {
		s.mu.Unlock()
		s.changing.Lock()
		defer s.changing.Unlock()
	} else {
		s.mu.Unlock()
	}
	var fs []raft.ApplyFuture
	for _, e := range entries {
		v, err := json.Marshal(e)
		if err != nil {
			return err
		}
		fs = append(fs, r.Apply(v, leaderWait))
	}
	for _, f := range fs {
		if err := s.await(f); err != nil {
			return fail(http.StatusServiceUnavailable, "the servers did not agree on this change yet: %v", err)
		}
		if err, _ := f.Response().(error); err != nil {
			return err
		}
	}
	return nil
}

// watch follows which server is active.
func (s *Server) watch(r *raft.Raft, notify <-chan bool) {
	seen := make(chan raft.Observation, 16)
	r.RegisterObserver(raft.NewObserver(seen, false, func(o *raft.Observation) bool {
		_, ok := o.Data.(raft.LeaderObservation)
		return ok
	}))
	tick := time.NewTicker(s.cfg.Heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			s.deactivate()
			return
		case lead := <-notify:
			if lead {
				s.activate(r)
			} else {
				s.deactivate()
			}
		case <-seen:
		case <-tick.C: // in case an observation was dropped
		}
		s.follow(r)
	}
}

func (s *Server) activate(r *raft.Raft) {
	for r.State() == raft.Leader && s.ctx.Err() == nil {
		// Everything agreed under earlier leaders must be applied here first.
		err := s.await(r.Barrier(leaderWait))
		if err == nil {
			err = s.plant()
		}
		if err != nil {
			slog.Debug("becoming active", "err", err)
			time.Sleep(s.cfg.Heartbeat / 10)
			continue
		}
		s.mu.Lock()
		s.active = true
		s.reset()
		s.mu.Unlock()
		slog.Info("this server is now active")
		return
	}
}

// reset forgets what only the active server knows. The new epoch tells devices
// to announce themselves again. Callers hold s.mu.
func (s *Server) reset() {
	clear(s.ann)
	clear(s.pending)
	s.epoch, s.version, s.health = rand.Text(), 0, nil
	s.notify()
}

func (s *Server) deactivate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return
	}
	s.active = false
	s.reset()
	s.relayMu.RLock()
	defer s.relayMu.RUnlock()
	for _, c := range s.relays {
		c.stop()
	}
	slog.Info("this server is no longer active")
}

// plant puts this server's own copy of the log into a new Raft log, from which
// other servers get theirs.
func (s *Server) plant() error {
	if s.planted {
		return nil
	}
	s.mu.Lock()
	all := s.log.Since(0)
	s.mu.Unlock()
	if err := s.commitAll(all); err != nil {
		return err
	}
	s.planted = true
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put(keyPlanted, []byte{1}) })
}

// save writes new entries to this server's own copy of the log. It only grows,
// whatever happens to Raft's files. Callers hold s.mu.
func (s *Server) save() error {
	all := s.log.Since(s.saved)
	if len(all) == 0 {
		return nil
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		for i, e := range all {
			v, err := json.Marshal(e)
			if err == nil {
				err = tx.Bucket(bucketRaftMeta).Put(keyAgreed, index(s.agreed))
			}
			if err == nil {
				err = tx.Bucket(bucketLog).Put(index(uint64(s.saved+i)), v)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.saved += len(all)
	}
	return err
}

// snapshots is where Raft keeps its snapshots, beside the database.
func snapshots(path string) string { return filepath.Join(filepath.Dir(path), "snapshots") }

// takeOver forgets the cluster but not the log, so that startRaft makes a new
// cluster of this server alone.
func (s *Server) takeOver() error {
	if s.log == nil {
		return errors.New("this server never received the network's log, so it cannot take over")
	}
	// Entries that the servers may have agreed on without telling this one.
	store := raftStore{s.db}
	last, err := store.LastIndex()
	if err != nil {
		return err
	}
	first, err := store.FirstIndex()
	if err != nil {
		return err
	}
	for i := first; i <= last && last > 0; i++ {
		var l raft.Log
		var e trust.Signed
		if store.GetLog(i, &l) != nil || l.Type != raft.LogCommand || json.Unmarshal(l.Data, &e) != nil {
			continue
		}
		if err := s.log.Append(e); errors.Is(err, trust.ErrNewer) {
			return err
		}
	}
	if err := errors.Join(s.save(), s.checkRoster(), os.RemoveAll(snapshots(s.cfg.Path))); err != nil {
		return err
	}
	s.planted, s.agreed = false, 0
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketRaftLog, bucketRaftMeta} {
			if err := tx.DeleteBucket(b); err != nil {
				return err
			}
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		return tx.Bucket(bucketMeta).Delete(keyPlanted)
	})
}

// follow notes which other server is active, if any.
func (s *Server) follow(r *raft.Raft) {
	var now trust.Server
	if _, id := r.LeaderWithID(); id != "" {
		if k, err := trust.ParseKey(string(id)); err == nil && s.isPeer(k) {
			now, _ = s.find(k)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var was trust.Server
	if s.leader != nil {
		was = s.leader.Server
	}
	if now == was {
		return
	}
	if s.leader != nil {
		s.leader.stop()
		s.leader = nil
	}
	if !now.Key.IsZero() {
		s.leader = &leader{Server: now}
		s.leader.ctx, s.leader.stop = context.WithCancel(s.ctx)
		slog.Info("another server is active", "addr", now.Addr)
	}
	s.notify()
}

// turn waits until it is clear who answers a request: this server if the result
// is nil. A request that was passed on must not be passed on again.
func (s *Server) turn(ctx context.Context, passedOn bool) (*leader, error) {
	timeout := time.NewTimer(leaderWait)
	defer timeout.Stop()
	for {
		s.mu.Lock()
		l, mine, listed, new, changed := s.leader, s.active || s.raft == nil && s.log == nil, s.listed(), s.log == nil, s.changed
		s.mu.Unlock()
		switch {
		case mine:
			return nil, nil
		case !listed:
			return nil, fail(http.StatusGone, "this server was removed from the network")
		case l != nil && !passedOn:
			return l, nil
		}
		select {
		case <-changed:
		case <-timeout.C:
			if new {
				return nil, fail(http.StatusServiceUnavailable, "this server is waiting for the network's other servers to reach it")
			}
			return nil, fail(http.StatusServiceUnavailable, "no server is active; more than half of them must be running and able to reach each other")
		case <-ctx.Done():
			return nil, fail(http.StatusServiceUnavailable, "server is shutting down")
		}
	}
}

// transportTo returns the connections to another server.
func (s *Server) transportTo(x trust.Server) (http.RoundTripper, error) {
	s.peersMu.Lock()
	defer s.peersMu.Unlock()
	if t := s.peers[x]; t != nil {
		return t, nil
	}
	cfg, err := transport.ClientConfig(s.priv, x.Key)
	if err != nil {
		return nil, err
	}
	s.peers[x] = transport.HTTP(cfg)
	return s.peers[x], nil
}

// pass has the active server answer a request from who.
func (s *Server) pass(l *leader, who trust.Key, w http.ResponseWriter, r *http.Request) error {
	t, err := s.transportTo(l.Server)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(r.Context())
	defer stop()
	defer context.AfterFunc(l.ctx, stop)()
	(&httputil.ReverseProxy{
		Transport: t,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = "https", l.Addr, l.Addr
			p.Out.Header = http.Header{forHeader: {who.String()}}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			slog.Debug("passing on a request", "to", l.Addr, "err", err)
			reply(w, nil, fail(http.StatusServiceUnavailable, "the active server could not be reached from this one"))
		},
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}).ServeHTTP(w, r.WithContext(ctx))
	return nil
}

// passRelay connects a device to the active server's relay, so that devices
// meet there whichever server they reached.
func (s *Server) passRelay(l *leader, who trust.Key, c net.Conn) {
	ctx, stop := context.WithCancel(l.ctx)
	defer stop()
	up, err := transport.Dial(ctx, s.priv, l.Server, transport.RelayForProtocol)
	if err != nil {
		slog.Debug("passing on a relay connection", "to", l.Addr, "err", err)
		return
	}
	defer context.AfterFunc(ctx, func() { up.Close(); c.Close() })()
	defer up.Close()
	// A side that stops reading must not keep the connection forever.
	toDevice, toServer := relay.Steady{Conn: c}, relay.Steady{Conn: up}
	if _, err := up.Write(who[:]); err != nil {
		return
	}
	go func() {
		defer stop()
		io.Copy(toServer, c)
	}()
	io.Copy(toDevice, up)
}

// stream carries Raft's own traffic over the server's TLS port.
type stream struct {
	s      *Server
	in     chan net.Conn
	closed chan struct{}

	mu    sync.Mutex
	conns map[trust.Key][]net.Conn // that others opened
}

type raftAddr string

func (raftAddr) Network() string  { return "knock" }
func (a raftAddr) String() string { return string(a) }

func (t *stream) Addr() net.Addr {
	_, a := raftServer(t.s.self())
	return raftAddr(a)
}

func (t *stream) Close() error { close(t.closed); return nil }

func (t *stream) Accept() (net.Conn, error) {
	select {
	case c := <-t.in:
		return c, nil
	case <-t.closed:
		return nil, net.ErrClosed
	}
}

// Dial first sends the admin's latest list. It is how a server that was away
// while others were replaced learns that this one belongs to the network.
func (t *stream) Dial(a raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	k, err := trust.ParseKey(string(a))
	if err != nil {
		return nil, err
	}
	x, ok := t.s.find(k)
	if !ok || !t.s.isPeer(k) {
		return nil, errors.New("not a server of this network")
	}
	ctx, cancel := context.WithTimeout(t.s.ctx, timeout)
	defer cancel()
	c, err := transport.Dial(ctx, t.s.priv, x, transport.RaftProtocol)
	if err != nil {
		return nil, err
	}
	t.s.mu.Lock()
	e := t.s.rosterEntry
	t.s.mu.Unlock()
	b, err := json.Marshal(e)
	if err == nil {
		c.SetWriteDeadline(time.Now().Add(timeout))
		_, err = c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
		c.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return peerConn{c, t.s, k, nil}, nil
}

func (s *Server) serveRaft(c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cs := c.ConnectionState()
	who, err := transport.PeerKey(&cs)
	s.mu.Lock()
	r := s.raft
	s.mu.Unlock()
	if err != nil || r == nil {
		return
	}
	var n [4]byte
	if _, err := io.ReadFull(c, n[:]); err != nil || binary.BigEndian.Uint32(n[:]) > maxPreface {
		return
	}
	b := make([]byte, binary.BigEndian.Uint32(n[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	var e trust.Signed
	if err := json.Unmarshal(b, &e); err == nil && e.Payload != nil {
		s.mu.Lock()
		if err := s.setRoster(e, false); err != nil {
			slog.Debug("ignoring a list of servers", "err", err)
		}
		s.mu.Unlock()
	}
	if !s.isPeer(who) {
		slog.Debug("refused a server that is not on the admin's list", "key", who)
		return
	}
	c.SetDeadline(time.Time{})
	defer s.stream.hold(who, c)()
	ctx, done := context.WithCancel(s.ctx)
	defer done()
	select {
	case s.stream.in <- peerConn{c, s, who, done}:
	case <-ctx.Done():
	}
	// A server that was removed can also stay silent.
	tick := time.NewTicker(2 * s.cfg.Heartbeat)
	defer tick.Stop()
	for s.isPeer(who) {
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

// hold counts a connection from another server, and closes its oldest one if
// there are more than Raft would ever use.
func (t *stream) hold(who trust.Key, c net.Conn) (release func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.conns[who] = append(t.conns[who], c)
	if len(t.conns[who]) > maxPeerConns {
		t.conns[who][0].Close()
		t.conns[who] = t.conns[who][1:]
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.conns[who] = slices.DeleteFunc(t.conns[who], func(x net.Conn) bool { return x == c })
	}
}

// tend makes the cluster match the admin's list while this server is active.
func (s *Server) tend(r *raft.Raft) {
	for {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active && s.arrange(r) {
			continue
		}
		s.shun(r)
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(2 * s.cfg.Heartbeat):
		}
	}
}

// shun ends the patience with servers that were removed. An honest one leaves
// within moments. One that does not might keep the others from choosing an
// active server, so they stop listening to it, if they can do without it.
func (s *Server) shun(r *raft.Raft) {
	s.mu.Lock()
	var list []trust.Server // listed, with a vote
	voters, leaving := 0, false
	for _, m := range members(r) {
		i := slices.IndexFunc(s.roster, func(x trust.Server) bool { return x.Key.String() == string(m.ID) })
		leaving = leaving || i < 0
		if m.Suffrage != raft.Voter {
			continue
		}
		voters++
		if i >= 0 {
			list = append(list, s.roster[i])
		}
	}
	if !leaving || !s.listed() || len(s.roster) == 0 {
		s.leavingSince, s.shunned = time.Time{}, false
	} else if s.leavingSince.IsZero() {
		s.leavingSince = time.Now()
	}
	wait := s.leavingSince.IsZero() || s.shunned || time.Since(s.leavingSince) < 15*s.cfg.Heartbeat
	s.mu.Unlock()
	if wait {
		return
	}
	online := 0
	for _, h := range s.check(r, list) {
		if h.online {
			online++
		}
	}
	if online > voters/2 {
		s.mu.Lock()
		s.shunned = true
		s.mu.Unlock()
		slog.Warn("a removed server does not leave, so this one no longer listens to it")
	}
}

type health struct {
	online  bool
	current bool   // has a complete copy
	knock   string // the version it says it runs
}

// check asks other servers how far their copy of the log is.
func (s *Server) check(r *raft.Raft, list []trust.Server) map[trust.Key]health {
	want := r.AppliedIndex()
	s.mu.Lock()
	have := 0
	if s.log != nil {
		have = s.log.Len()
	}
	s.mu.Unlock()
	out := map[trust.Key]health{}
	results := make(chan func(), len(list))
	for _, x := range list {
		if x.Key == s.self() {
			out[x.Key] = health{true, true, version.Knock}
			results <- func() {}
			continue
		}
		go func() {
			var st stateResponse
			err := s.ask(x, &st)
			results <- func() {
				out[x.Key] = health{err == nil, err == nil && st.Applied >= want && st.Entries >= have, st.Knock}
			}
		}()
	}
	for range list {
		(<-results)()
	}
	return out
}

type stateResponse struct {
	Applied uint64 `json:"applied"` // in Raft's log
	Entries int    `json:"entries"` // in the network's log
	Knock   string `json:"knock,omitempty"`
}

func (s *Server) ask(x trust.Server, out *stateResponse) error {
	t, err := s.transportTo(x)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+x.Addr+"/v1/state", nil)
	if err != nil {
		return err
	}
	resp, err := t.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(out)
}

// Spare says what happens to the network while this server restarts, and whether
// that is fine. Where no other could go on in its place it is, since waiting
// would not change that.
func (s *Server) Spare() (says string, ok bool) {
	s.mu.Lock()
	r, listed := s.raft, s.listed()
	s.mu.Unlock()
	if r == nil {
		return "This server has no network yet.", true
	}
	var others []trust.Server
	voters := 0
	for _, m := range members(r) {
		if m.Suffrage != raft.Voter {
			continue
		}
		voters++
		if k, err := trust.ParseKey(string(m.ID)); err == nil && k != s.self() {
			x, _ := s.find(k)
			others = append(others, x)
		}
	}
	switch {
	case len(others) == voters:
		return "The network does not need this server to go on.", true
	case len(others) == 0:
		return "No other server can go on while this one restarts.", true
	}
	online, ready := 0, 0
	for _, h := range s.check(r, others) {
		if h.online {
			online++
		}
		if h.current {
			ready++
		}
	}
	if !listed && online == 0 { // they let it go, and no longer answer it, or are gone themselves
		return "This server was removed from the network.", true
	}
	// A removed server can still have a vote that the others need.
	if need := voters/2 + 1; ready < need {
		return fmt.Sprintf("The network cannot go on while this server restarts: that needs %d other servers that answer and have a complete copy, and there are %d.", need, ready), false
	}
	return "The other servers go on while this one restarts.", true
}

// await is for changes to the cluster. Raft does not always answer when it is
// shutting down.
func (s *Server) await(f raft.Future) error {
	done := make(chan error, 1)
	go func() { done <- f.Error() }()
	select {
	case err := <-done:
		return err
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

// change is one step towards the admin's list.
type change struct {
	do   string // add, promote, demote, remove or hand over to
	what trust.Server
}

// arrange takes the next step, and reports whether it did.
func (s *Server) arrange(r *raft.Raft) bool {
	s.mu.Lock()
	var list []trust.Server
	if s.log != nil {
		list = s.log.Servers()
	}
	s.mu.Unlock()
	if len(list) == 0 {
		return false
	}
	var now []member
	all := slices.Clone(list)
	for _, m := range members(r) {
		k, err := trust.ParseKey(string(m.ID))
		if err != nil {
			continue
		}
		x, _ := s.find(k)
		now = append(now, member{x, m.Suffrage == raft.Voter})
		if !slices.ContainsFunc(all, func(y trust.Server) bool { return y.Key == x.Key }) {
			all = append(all, x)
		}
	}
	state := s.check(r, all)
	s.mu.Lock()
	s.health = state
	s.mu.Unlock()
	voters := 0
	for _, m := range now {
		if m.voter {
			voters++
		}
	}
	if voters%2 == 1 {
		s.evenSince = time.Time{}
	} else if s.evenSince.IsZero() {
		s.evenSince = time.Now()
	}
	c := plan(s.self(), list, now, state, !s.evenSince.IsZero() && time.Since(s.evenSince) > 30*s.cfg.Heartbeat)
	if c == nil {
		return false
	}
	// The others compare each step with the admin's list before it, so no newer
	// one may get in between.
	s.changing.Lock()
	defer s.changing.Unlock()
	if s.await(r.Barrier(leaderWait)) != nil {
		return false
	}
	s.mu.Lock()
	latest := s.log.Servers()
	s.mu.Unlock()
	if !slices.Equal(latest, list) {
		return true
	}
	id, addr := raftServer(c.what.Key)
	var f raft.Future
	switch c.do {
	case "add":
		f = r.AddNonvoter(id, addr, 0, leaderWait)
	case "promote":
		f = r.AddVoter(id, addr, 0, leaderWait)
	case "demote":
		f = r.DemoteVoter(id, 0, leaderWait)
	case "remove":
		f = r.RemoveServer(id, 0, leaderWait)
	case "hand over to":
		f = r.LeadershipTransferToServer(id, addr)
	}
	if err := s.await(f); err != nil {
		slog.Warn("changing the cluster", "change", c.do, "server", c.what.Addr, "err", err)
		return false
	}
	slog.Info("cluster changed", "change", c.do, "server", c.what.Addr)
	return true
}

type member struct {
	trust.Server
	voter bool
}

// plan chooses one step from the current members to the admin's list. Only
// voters count towards the majority that must be online, so their number is
// kept odd: a second server would otherwise make a network less reliable, not
// more. A step that would leave no majority online is not taken.
func plan(self trust.Key, list []trust.Server, now []member, state map[trust.Key]health, stuckEven bool) *change {
	in := func(k trust.Key) bool {
		return slices.ContainsFunc(list, func(x trust.Server) bool { return x.Key == k })
	}
	safeWithout := func(gone trust.Key) bool {
		online, all := 0, 0
		for _, m := range now {
			if m.voter && m.Key != gone {
				all++
				if state[m.Key].online {
					online++
				}
			}
		}
		return online > all/2
	}
	// An active server that was removed first hands over to one that stays. A
	// new server takes nothing from it, because it is not on the only list that
	// one knows, so the new one would never get a copy. Handing over is safe
	// whoever is offline: every vote remains.
	if !in(self) {
		for _, m := range now {
			if m.voter && in(m.Key) && state[m.Key].current {
				return &change{"hand over to", m.Server}
			}
		}
	}
	for _, x := range list {
		if !slices.ContainsFunc(now, func(m member) bool { return m.Key == x.Key }) {
			return &change{"add", x}
		}
	}
	// Those that are offline go first, and this server last.
	byNeed := slices.Clone(now)
	rank := func(m member) int {
		switch {
		case m.Key == self:
			return 2
		case state[m.Key].online:
			return 1
		}
		return 0
	}
	slices.SortStableFunc(byNeed, func(a, b member) int { return rank(a) - rank(b) })
	var voters, ready []member
	for _, m := range byNeed {
		switch {
		case !in(m.Key) && !m.voter:
			return &change{"remove", m.Server}
		case !in(m.Key):
			if m.Key != self && safeWithout(m.Key) {
				return &change{"remove", m.Server}
			}
		case m.voter:
			voters = append(voters, m)
		case state[m.Key].current:
			ready = append(ready, m)
		}
	}
	want := len(list) - 1 + len(list)%2
	switch n := len(voters); {
	case n < want && len(ready) >= 1+n%2:
		return &change{"promote", ready[0].Server}
	case n > want || n > 1 && n%2 == 0 && stuckEven:
		if m := voters[0]; m.Key != self && safeWithout(m.Key) {
			return &change{"demote", m.Server}
		}
	}
	return nil
}

// handOver makes another server active before this one stops, so that devices
// hardly notice.
func (s *Server) handOver() {
	s.mu.Lock()
	r, active := s.raft, s.active
	s.mu.Unlock()
	if active && slices.ContainsFunc(members(r), func(m raft.Server) bool { return m.Suffrage == raft.Voter && string(m.ID) != s.self().String() }) {
		answer := make(chan error, 1)
		go func() { answer <- s.await(r.LeadershipTransfer()) }()
		// Raft takes one election timeout at most. If it has stopped it may never
		// answer, and this server has to stop all the same.
		select {
		case err := <-answer:
			if err != nil {
				slog.Debug("handing over", "err", err)
			}
		case <-time.After(5 * s.cfg.Heartbeat):
			slog.Debug("handing over", "err", "no answer")
		}
	}
}

func (s *Server) handleState(who trust.Key, _ http.ResponseWriter, _ *http.Request) (any, error) {
	if !s.isPeer(who) {
		return nil, fail(http.StatusForbidden, "not authorized")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raft == nil {
		return nil, fail(http.StatusServiceUnavailable, "not started")
	}
	out := stateResponse{Applied: s.raft.AppliedIndex(), Knock: version.Knock}
	if s.log != nil {
		out.Entries = s.log.Len()
	}
	return out, nil
}

func (s *Server) handleServers(who trust.Key, _ http.ResponseWriter, _ *http.Request) (any, error) {
	s.mu.Lock()
	if err := s.require(who, admin); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	r, list, state := s.raft, s.log.Servers(), s.health
	s.mu.Unlock()
	if state == nil { // it became active a moment ago
		state = s.check(r, list)
	}
	out := api.ServersResponse{}
	add := func(x trust.Server, leaving bool) {
		h, me := state[x.Key], x.Key == s.self()
		knock := h.knock
		if me {
			knock = version.Knock
		}
		out.Servers = append(out.Servers, api.ServerState{Server: x, Active: me, Online: h.online || me, Current: h.current || me, Leaving: leaving, Knock: knock})
	}
	for _, x := range list {
		add(x, false)
	}
	if len(list) == 0 { // it is the only one, and only the admin knows its address
		add(trust.Server{Key: s.self()}, false)
		return out, nil
	}
	for _, m := range members(r) {
		k, err := trust.ParseKey(string(m.ID))
		if err != nil {
			continue
		}
		x, _ := s.find(k)
		i := slices.IndexFunc(out.Servers, func(y api.ServerState) bool { return y.Key == x.Key })
		if i < 0 {
			i = len(out.Servers)
			add(x, true)
		}
		out.Servers[i].Voter = m.Suffrage == raft.Voter
	}
	return out, nil
}
