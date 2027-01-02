// Package server is the control server, alone or as one of several. It enforces
// the same rules as clients, but clients do not rely on that.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const (
	maxBody    = 64 << 10
	maxAdmin   = 512 << 10 // an admin may submit a large policy
	maxPage    = 4 << 20   // log entries per response
	maxRestore = 2 << 20   // log entries per request, from who gives this server its history
	maxPending = 100
	maxToken   = 16 << 10
	pendingTTL = time.Hour
)

var (
	bucketMeta = []byte("meta")
	bucketLog  = []byte("log") // this server's own copy, which only grows
	keySeed    = []byte("server_seed")
	keyClaim   = []byte("claim_code")
	keyGenesis = []byte("genesis")
	keyServers = []byte("servers") // the admin's latest list
	keyNewer   = []byte("newer")   // an entry this version could not read
	keyAgreed  = []byte("agreed")
	keyPlanted = []byte("planted") // Raft's log has everything in bucketLog
)

type announcement struct {
	signed  trust.Signed
	time    int64
	version uint64
}

type pending struct {
	api.JoinBody
	at time.Time
}

// Config says how to run a server.
type Config struct {
	Path string // the database; snapshots of the log are kept next to it
	// Heartbeat is how long the servers wait for a sign of life from the active
	// one before they choose another. The default is a second.
	Heartbeat time.Duration
	// TakeOver makes this server continue without the others. It is for when
	// more than half of them are lost for good. Doing it at every start would
	// split a network that has been repaired since.
	TakeOver bool

	tune func(*raft.Config) // tests
}

// Server holds the log and passes messages between devices.
type Server struct {
	cfg   Config
	db    *bolt.DB
	priv  ed25519.PrivateKey
	claim trust.Key
	ctx   context.Context // ends when the server closes
	stop  context.CancelFunc
	wg    sync.WaitGroup
	fatal chan error

	claimMu sync.Mutex // held while this server gets its network
	coming  *trust.Log // what arrived so far of the history that it gets
	comer   trust.Key  // who sends that, and had the claim code; under mu
	planted bool

	changing sync.Mutex // held while the admin's list or the cluster changes

	stream    *stream
	evenSince time.Time // when the number of voters became even

	peersMu sync.Mutex
	peers   map[trust.Server]*http.Transport

	mu          sync.Mutex
	raft        *raft.Raft // nil until claimed or added to a network
	genesis     trust.Signed
	log         *trust.Log // nil until claimed, or until another server sends it
	saved       int        // how many of its entries are on disk
	roster      []trust.Server
	rosterSeq   uint64
	rosterEntry trust.Signed
	active      bool
	leader      *leader // the active server, if it is another one
	health      map[trust.Key]health
	agreed      uint64 // Raft index up to which nothing may change
	snaps       raft.SnapshotStore

	leavingSince time.Time // when a removed server was first seen in the cluster
	shunned      bool      // removed servers are no longer listened to

	changed chan struct{} // closed and replaced on every change

	// Only the active server has these.
	epoch   string
	pending map[trust.Key]pending
	ann     map[trust.Key]announcement
	version uint64

	relayMu sync.RWMutex // taken after mu when both are needed
	relays  map[trust.Key]*relayConn
}

// Open loads or initializes a server.
func Open(cfg Config) (*Server, error) {
	if cfg.Heartbeat == 0 {
		cfg.Heartbeat = time.Second
	}
	if err := noLinks(cfg.Path, snapshots(cfg.Path)); err != nil {
		return nil, err
	}
	db, err := bolt.Open(cfg.Path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", cfg.Path, err)
	}
	s := &Server{
		cfg: cfg, db: db, fatal: make(chan error, 1), peers: map[trust.Server]*http.Transport{},
		pending: map[trust.Key]pending{}, ann: map[trust.Key]announcement{}, changed: make(chan struct{}),
		relays: map[trust.Key]*relayConn{},
	}
	s.ctx, s.stop = context.WithCancel(context.Background())
	if err = s.load(); err == nil {
		if cfg.TakeOver {
			err = s.takeOver()
		}
		if err == nil && s.genesis.Payload != nil {
			err = s.startRaft()
		}
	}
	if err != nil {
		s.stop()
		db.Close()
		return nil, fmt.Errorf("loading %s: %w", cfg.Path, err)
	}
	return s, nil
}

// noLinks refuses data with a link in it. The data may belong to a user with
// fewer rights than this process has, as when root runs the server by hand on
// what the service uses. A link there could have it write to any file.
func noLinks(paths ...string) error {
	for _, p := range paths {
		err := filepath.WalkDir(p, func(name string, d fs.DirEntry, err error) error {
			if err == nil && d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("%s is a link, and the server does not follow links in its data; put the file or folder itself there", name)
			}
			return err
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Server) load() error {
	var servers, newer trust.Signed
	var entries []trust.Signed
	err := s.db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketMeta, bucketLog, bucketRaftLog, bucketRaftMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		meta := tx.Bucket(bucketMeta)
		if meta.Get(keySeed) == nil {
			var code trust.Key
			rand.Read(code[:])
			if err := errors.Join(meta.Put(keySeed, trust.NewSigningKey().Seed()), meta.Put(keyClaim, code[:])); err != nil {
				return err
			}
		}
		seed := meta.Get(keySeed)
		if len(seed) != ed25519.SeedSize {
			return errors.New("stored server key is damaged")
		}
		s.priv = ed25519.NewKeyFromSeed(seed)
		copy(s.claim[:], meta.Get(keyClaim))
		for k, e := range map[string]*trust.Signed{string(keyGenesis): &s.genesis, string(keyServers): &servers, string(keyNewer): &newer} {
			if v := meta.Get([]byte(k)); v != nil {
				if err := json.Unmarshal(v, e); err != nil {
					return err
				}
			}
		}
		s.planted = meta.Get(keyPlanted) != nil
		if v := tx.Bucket(bucketRaftMeta).Get(keyAgreed); len(v) == 8 {
			s.agreed = binary.BigEndian.Uint64(v)
		}
		return tx.Bucket(bucketLog).ForEach(func(_, v []byte) error {
			var e trust.Signed
			err := json.Unmarshal(v, &e)
			entries = append(entries, e)
			return err
		})
	})
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if s.genesis.Payload == nil { // from an earlier version
			s.genesis = entries[0]
			if err := s.putMeta(keyGenesis, s.genesis); err != nil {
				return err
			}
		}
		if s.log, err = trust.Load(trust.EntryHash(s.genesis), entries); err != nil {
			return err
		}
		s.saved = len(entries)
	}
	if newer.Payload != nil && s.log != nil {
		seq, readable := trust.Peek(newer)
		ahead := seq >= uint64(s.log.Len()) && s.log.Append(newer) != nil
		switch {
		case ahead && !readable:
			return fmt.Errorf("the network's log %w", trust.ErrNewer)
		case ahead && s.cfg.TakeOver:
			return errors.New("the other servers have changes that this one does not; start it normally, so that it gets them")
		case !ahead:
			if err := errors.Join(s.save(), s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Delete(keyNewer) })); err != nil {
				return err
			}
		}
	}
	if servers.Payload != nil {
		if s.rosterSeq, s.roster, err = trust.OpenServers(s.genesis, servers); err != nil {
			return err
		}
		s.rosterEntry = servers
	}
	if s.log != nil {
		return s.checkRoster()
	}
	return nil
}

// Close disconnects everyone and closes the database.
func (s *Server) Close() error {
	s.stop()
	s.mu.Lock()
	r := s.raft
	s.mu.Unlock()
	var err error
	if r != nil {
		err = r.Shutdown().Error()
	}
	s.wg.Wait()
	s.peersMu.Lock()
	for _, t := range s.peers {
		t.CloseIdleConnections()
	}
	s.peersMu.Unlock()
	return errors.Join(err, s.db.Close())
}

// Key is the server's public key, which links pin.
func (s *Server) Key() trust.Key { return s.self() }

// ClaimCode returns the code that takes ownership, or false once claimed.
func (s *Server) ClaimCode() (trust.Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claim, s.raft == nil
}

// Listed returns the servers of the network, if there are several.
func (s *Server) Listed() []trust.Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.roster)
}

// Serve handles connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	cfg, err := transport.ServerConfig(s.priv)
	if err != nil {
		return err
	}
	base, stop := context.WithCancel(context.Background())
	defer stop()
	outer := ctx
	ctx, cancel := context.WithCancelCause(outer)
	defer cancel(nil)
	go func() {
		select {
		case err := <-s.fatal:
			cancel(err)
		case <-ctx.Done():
		}
	}()
	h := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         cfg,
		TLSNextProto:      s.NextProtos(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       api.PollTime + 30*time.Second,
		WriteTimeout:      api.PollTime + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return base },
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	finished := make(chan struct{})
	unhook := context.AfterFunc(ctx, func() {
		defer close(finished)
		s.handOver()
		stop() // releases long polls
		s.stop()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if h.Shutdown(c) != nil {
			h.Close()
		}
	})
	defer unhook()
	err = h.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		<-finished // let requests in progress complete
		if outer.Err() == nil {
			return context.Cause(ctx)
		}
		return nil
	}
	return err
}

type handler func(who trust.Key, w http.ResponseWriter, r *http.Request) (any, error)

func fail(status int, format string, a ...any) error {
	return &api.Error{Status: status, Message: fmt.Sprintf(format, a...)}
}

// Handler returns the control API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// These are about this server itself.
	for pattern, h := range map[string]handler{
		"POST /v1/claim":       s.handleClaim,
		"POST /v1/enlist":      s.handleEnlist,
		"POST /v1/restore":     s.handleRestore,
		"GET /v1/introduction": s.handleIntroduction,
		"GET /v1/state":        s.handleState,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			var out any
			who, err := transport.PeerKey(r.TLS)
			if err != nil {
				err = fail(http.StatusUnauthorized, "%v", err)
			} else {
				limit := int64(maxBody)
				if r.URL.Path == "/v1/restore" && s.restoring(who) {
					limit = maxRestore
				}
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				out, err = h(who, w, r)
			}
			reply(w, out, err)
		})
	}
	// The active server answers these.
	for pattern, h := range map[string]handler{
		"GET /v1/log":           s.handleLog,
		"POST /v1/entries":      s.handleSubmit,
		"POST /v1/join":         s.handleJoin,
		"GET /v1/sign-in":       s.handleSignIn,
		"GET /v1/pending":       s.handlePending,
		"POST /v1/announce":     s.handleAnnounce,
		"GET /v1/announcements": s.handleAnnouncements,
		"GET /v1/sync":          s.handleSync,
		"GET /v1/servers":       s.handleServers,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			who, passedOn, err := s.caller(r)
			var l *leader
			if err == nil {
				l, err = s.turn(r.Context(), passedOn)
			}
			if err != nil {
				reply(w, nil, err)
				return
			}
			limit := int64(maxBody)
			s.mu.Lock()
			if s.log != nil && s.log.IsAdmin(who) {
				limit = maxAdmin
			}
			s.mu.Unlock()
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			var out any
			if l == nil {
				out, err = h(who, w, r)
			} else if err = s.pass(l, who, w, r); err == nil {
				return
			}
			reply(w, out, err)
		})
	}
	return mux
}

// caller returns who made a request. Another server of the network can pass one
// on, and then says for whom.
func (s *Server) caller(r *http.Request) (who trust.Key, passedOn bool, err error) {
	if who, err = transport.PeerKey(r.TLS); err != nil {
		return who, false, fail(http.StatusUnauthorized, "%v", err)
	}
	v := r.Header.Get(forHeader)
	if v == "" {
		return who, false, nil
	}
	if !s.isPeer(who) {
		return who, false, fail(http.StatusForbidden, "only servers can pass on requests")
	}
	if who, err = trust.ParseKey(v); err != nil {
		return who, false, fail(http.StatusBadRequest, "malformed request")
	}
	return who, true, nil
}

func reply(w http.ResponseWriter, out any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var e *api.Error
		if !errors.As(err, &e) {
			slog.Error("request failed", "err", err)
			e = &api.Error{Status: http.StatusInternalServerError, Message: "internal server error"}
		}
		w.WriteHeader(e.Status)
		out = e
	}
	json.NewEncoder(w).Encode(out)
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "malformed request")
	}
	return nil
}

type role int

const (
	admin role = 1 << iota
	device
	invite
)

// require checks who has one of the roles right now. Callers hold s.mu.
func (s *Server) require(who trust.Key, allowed role) error {
	if s.log == nil {
		return fail(http.StatusNotFound, "this server has no network yet; run 'knk create' first")
	}
	if allowed&admin != 0 && s.log.IsAdmin(who) {
		return nil
	}
	if _, ok := s.log.Device(who); ok && allowed&device != 0 {
		return nil
	}
	if i, ok := s.log.Invite(who); ok && allowed&invite != 0 {
		if i.Live(time.Now()) {
			return nil
		}
		return fail(http.StatusForbidden, "this invite is expired, used up or revoked")
	}
	return fail(http.StatusForbidden, "not authorized")
}

func (s *Server) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// checkClock matters because no later entry may be older than this one: one
// entry dated far ahead would block the network until that time.
func checkClock(signed time.Time) error {
	if d := time.Since(signed); d > trust.MaxClockSkew || d < -trust.MaxClockSkew {
		return fail(http.StatusBadRequest, "your clock and the server's differ by %s; correct it and retry", d.Abs().Round(time.Second))
	}
	return nil
}

// checkAhead is checkClock for what may have been signed a while ago, because an
// answer was lost then. An entry from the future would hold up all later ones.
func checkAhead(signed time.Time) error {
	if time.Until(signed) <= 0 {
		return nil
	}
	return checkClock(signed)
}

func (s *Server) handleClaim(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.ClaimRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.claimMu.Lock()
	defer s.claimMu.Unlock()
	if err := s.checkClaim(in.Code); err != nil {
		return nil, err
	}
	l, err := trust.Load(trust.EntryHash(in.Entry), []trust.Signed{in.Entry})
	if err != nil {
		return nil, fail(http.StatusBadRequest, "%v", err)
	}
	if !l.IsAdmin(who) {
		return nil, fail(http.StatusForbidden, "only an admin of the new network can create it")
	}
	if _, at, err := trust.EntrySigner(in.Entry); err != nil {
		return nil, err
	} else if err := checkClock(at); err != nil {
		return nil, err
	}
	if err := s.begin(r.Context(), l); err != nil {
		return nil, err
	}
	slog.Info("network created", "name", l.Name(), "id", l.ID())
	return struct{}{}, nil
}

// begin makes this server the only one of the network with this history. What an
// earlier try may have left behind goes. Callers hold s.claimMu.
func (s *Server) begin(ctx context.Context, l *trust.Log) error {
	all := l.Since(0)
	if err := s.db.Update(func(tx *bolt.Tx) error {
		for _, k := range [][]byte{keyServers, keyPlanted, keyNewer} {
			if err := tx.Bucket(bucketMeta).Delete(k); err != nil {
				return err
			}
		}
		if err := tx.DeleteBucket(bucketLog); err != nil {
			return err
		}
		log, err := tx.CreateBucket(bucketLog)
		if err != nil {
			return err
		}
		for i, e := range all {
			v, err := json.Marshal(e)
			if err == nil {
				err = log.Put(index(uint64(i)), v)
			}
			if err == nil && i == 0 {
				err = tx.Bucket(bucketMeta).Put(keyGenesis, v)
			}
			if err != nil {
				return err
			}
		}
		return tx.Bucket(bucketMeta).Delete(keyClaim)
	}); err != nil {
		return err
	}
	s.mu.Lock()
	s.genesis, s.log, s.saved = all[0], l, len(all)
	s.roster, s.rosterSeq, s.rosterEntry, s.planted = nil, 0, trust.Signed{}, false
	err := s.checkRoster()
	s.mu.Unlock()
	if err := errors.Join(err, s.startRaft()); err != nil {
		return err
	}
	return s.ready(ctx)
}

// ready waits until this server, which is alone, serves its network.
func (s *Server) ready(ctx context.Context) error {
	// The network is stored and this server is its only one, so there is nothing
	// to wait for but this server itself. On a slow computer that takes longer
	// than a request waits for the servers to choose, and an error then would
	// tell the admin that no network was made when one was.
	for {
		_, err := s.turn(ctx, true)
		if err == nil {
			return nil
		}
		var e *api.Error
		if !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable || ctx.Err() != nil || s.ctx.Err() != nil {
			return err
		}
	}
}

// handleRestore gives this server, which is new, the history of a network that
// has lost its servers. Nothing is kept until all of it was checked.
func (s *Server) handleRestore(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.RestoreRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.claimMu.Lock()
	defer s.claimMu.Unlock()
	s.mu.Lock()
	done := s.raft != nil && s.log != nil && s.log.ID() == in.Network && s.log.IsAdmin(who) && s.log.Contains(in.Head)
	s.mu.Unlock()
	if done { // and the caller did not hear the first answer
		_, err := s.turn(r.Context(), true)
		return api.RestoreResponse{Done: err == nil}, err
	}
	if err := s.checkClaim(in.Code); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.comer = who
	s.mu.Unlock()
	l := s.coming
	switch {
	case len(in.Entries) == 0:
		return nil, fail(http.StatusBadRequest, "malformed request")
	case in.From == 0:
		var err error
		if l, err = trust.Load(in.Network, in.Entries[:1]); err != nil {
			return nil, fail(http.StatusBadRequest, "%v", err)
		}
		in.Entries = in.Entries[1:]
	case l == nil || l.ID() != in.Network || l.Len() != in.From:
		return nil, fail(http.StatusConflict, "this is not the next part of the history; start again")
	}
	s.coming = nil // one that is wrong somewhere is of no use
	for _, e := range in.Entries {
		if err := l.Append(e); err != nil {
			return nil, fail(http.StatusBadRequest, "%v", err)
		}
	}
	if l.Head() != in.Head {
		s.coming = l
		return api.RestoreResponse{}, nil
	}
	// The others are lost, or must not be listened to any more, so the list
	// has to end with them. An admin can add more servers afterwards.
	if list := l.Servers(); len(list) != 1 || list[0].Key != s.self() || trust.EntryHash(l.ServersEntry()) != l.Head() {
		return nil, fail(http.StatusBadRequest, "the history does not end with a list of servers that has this one alone")
	}
	by, at, err := trust.EntrySigner(l.ServersEntry())
	if err != nil {
		return nil, err
	}
	if by != who {
		return nil, fail(http.StatusForbidden, "the list of servers must be signed by the caller")
	}
	if err := checkAhead(at); err != nil {
		return nil, err
	}
	if err := s.begin(r.Context(), l); err != nil {
		return nil, err
	}
	slog.Info("network restored", "name", l.Name(), "id", l.ID(), "entries", l.Len())
	return api.RestoreResponse{Done: true}, nil
}

// handleIntroduction shows who asks for this network that this server belongs to
// it. That is for devices which knew another server at this address.
func (s *Server) handleIntroduction(_ trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log == nil || r.FormValue("for") != trust.Question(s.log.ID(), s.self()).String() ||
		!slices.ContainsFunc(s.log.Servers(), func(x trust.Server) bool { return x.Key == s.self() }) {
		return nil, fail(http.StatusNotFound, "this server cannot show that it belongs to that network")
	}
	return api.IntroductionResponse{Genesis: s.genesis, Servers: s.log.ServersEntry()}, nil
}

// restoring reports whether who has shown the claim code and sends a history.
// Only then does this server read long requests.
func (s *Server) restoring(who trust.Key) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.raft == nil && s.comer == who && !who.IsZero()
}

func (s *Server) unclaimed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.raft == nil
}

// checkClaim decides whether the holder of code may give this server a network.
// Callers hold s.claimMu.
func (s *Server) checkClaim(code trust.Key) error {
	if !s.unclaimed() {
		return fail(http.StatusConflict, "this server already has a network")
	}
	if subtle.ConstantTimeCompare(code[:], s.claim[:]) != 1 {
		return fail(http.StatusForbidden, "wrong claim code")
	}
	return nil
}

// handleEnlist makes this server one of a network that exists. The others then
// send it the log.
func (s *Server) handleEnlist(_ trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.EnlistRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.claimMu.Lock()
	defer s.claimMu.Unlock()
	s.mu.Lock()
	again := s.raft != nil && s.log == nil && trust.EntryHash(s.genesis) == trust.EntryHash(in.Genesis)
	s.mu.Unlock()
	if !again {
		if err := s.checkClaim(in.Code); err != nil {
			return nil, err
		}
	}
	_, list, err := trust.OpenServers(in.Genesis, in.Servers)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "%v", err)
	}
	if len(list) < 2 || !slices.ContainsFunc(list, func(x trust.Server) bool { return x.Key == s.self() }) {
		return nil, fail(http.StatusBadRequest, "the list does not add this server to others")
	}
	s.mu.Lock()
	s.genesis = in.Genesis
	err = errors.Join(s.putMeta(keyGenesis, in.Genesis), s.setRoster(in.Servers, false))
	s.mu.Unlock()
	if !again {
		s.planted = true // it gets everything from the others
		err = errors.Join(err, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put(keyPlanted, []byte{1}) }))
	}
	if err != nil || again {
		return struct{}{}, err
	}
	if err := s.startRaft(); err != nil {
		return nil, err
	}
	slog.Info("added to a network", "id", trust.EntryHash(in.Genesis))
	return struct{}{}, nil
}

func (s *Server) since(r *http.Request) ([]trust.Signed, error) {
	n, err := strconv.Atoi(r.FormValue("from"))
	if err != nil || n < 0 {
		return nil, fail(http.StatusBadRequest, "bad log position")
	}
	if n > s.log.Len() {
		return nil, fail(http.StatusConflict, "server has fewer log entries than you; was it restored from an old backup?")
	}
	out := s.log.Since(n)
	size := 0
	for i, e := range out {
		if size += len(e.Payload); size > maxPage && i > 0 {
			return out[:i], nil
		}
	}
	return out, nil
}

func (s *Server) handleLog(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.require(who, admin|device|invite); err != nil {
		return nil, err
	}
	e, err := s.since(r)
	return api.LogResponse{Entries: e}, err
}

func (s *Server) handleSubmit(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.EntryRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	signer, at, err := trust.EntrySigner(in.Entry)
	if err != nil {
		// Most often a change of a kind that this server is too old to know.
		return nil, fail(http.StatusBadRequest, "this server cannot read the entry (%v); if it is of a newer kind, update the server first", err)
	}
	if signer != who {
		return nil, fail(http.StatusBadRequest, "entry must be signed by the caller")
	}
	s.mu.Lock()
	if s.log != nil && s.log.Contains(trust.EntryHash(in.Entry)) {
		s.mu.Unlock()
		return struct{}{}, nil // the caller did not hear the first answer
	}
	err = s.require(who, admin|invite)
	// An admin's computer sends an entry again when it did not hear what became
	// of it, maybe a day later, because signing another in its place would give
	// the network two histories. An old entry holds nobody up. An invite's stays
	// refused: its holder could date it back to before the invite expired.
	late := err == nil && r.FormValue("again") != "" && s.log.IsAdmin(who) && time.Since(at) > 0
	if err == nil {
		err = s.log.Precheck(in.Entry)
	}
	s.mu.Unlock()
	if err == nil {
		if !late {
			err = checkClock(at)
		}
		if err == nil {
			err = s.commit(in.Entry)
		}
	}
	var e *api.Error
	switch {
	case err == nil:
		return struct{}{}, nil
	case errors.As(err, &e):
		return nil, err
	case errors.Is(err, trust.ErrConflict):
		return nil, fail(http.StatusConflict, "%v", err)
	}
	return nil, fail(http.StatusUnprocessableEntity, "%v", err)
}

func (s *Server) handleJoin(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.JoinBody
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if len(in.IDToken) > maxToken {
		return nil, fail(http.StatusBadRequest, "sign-in is too large")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log == nil {
		return nil, s.require(who, admin)
	}
	req, err := trust.OpenJoin(in.Entry, s.log.ID())
	if err != nil || req.Identity != who {
		return nil, fail(http.StatusBadRequest, "invalid join request")
	}
	if _, ok := s.log.Device(who); ok {
		return struct{}{}, nil
	}
	for id, p := range s.pending {
		if time.Since(p.at) > pendingTTL {
			delete(s.pending, id)
		}
	}
	if _, ok := s.pending[who]; !ok && len(s.pending) >= maxPending {
		return nil, fail(http.StatusTooManyRequests, "too many devices are waiting for approval; try later or use an invite")
	}
	s.pending[who] = pending{in, time.Now()}
	return struct{}{}, nil
}

// handleSignIn answers anyone who has the current join link, which names the entry.
func (s *Server) handleSignIn(_ trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log != nil {
		if _, e := s.log.SignIn(); e.Payload != nil && r.FormValue("id") == trust.EntryHash(e).String() {
			return api.EntryRequest{Entry: e}, nil
		}
	}
	return nil, fail(http.StatusNotFound, "signing in has changed since this link was made; ask for a new link")
}

func (s *Server) handlePending(who trust.Key, _ http.ResponseWriter, _ *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.require(who, admin); err != nil {
		return nil, err
	}
	out := api.PendingResponse{}
	for _, p := range s.pending {
		if time.Since(p.at) <= pendingTTL {
			out.Requests = append(out.Requests, p.JoinBody)
		}
	}
	return out, nil
}

func (s *Server) handleAnnounce(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.EntryRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.require(who, device); err != nil {
		return nil, err
	}
	a, err := trust.OpenAnnouncement(in.Entry, s.log.ID())
	if err != nil {
		return nil, fail(http.StatusBadRequest, "%v", err)
	}
	if a.Identity != who || a.Time <= s.ann[who].time {
		return nil, fail(http.StatusBadRequest, "announcement is stale or not yours")
	}
	s.version++
	s.ann[who] = announcement{in.Entry, a.Time, s.version}
	s.notify()
	return struct{}{}, nil
}

func (s *Server) handleAnnouncements(who trust.Key, _ http.ResponseWriter, _ *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.require(who, admin); err != nil {
		return nil, err
	}
	out := api.LogResponse{}
	for _, a := range s.ann {
		out.Entries = append(out.Entries, a.signed)
	}
	return out, nil
}

func (s *Server) handleSync(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	cursor, err := strconv.ParseUint(r.FormValue("cursor"), 10, 64)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "bad cursor")
	}
	timeout := time.NewTimer(api.PollTime)
	defer timeout.Stop()
	for expired := false; ; {
		s.mu.Lock()
		// Checked on every pass, so revocation also ends open polls.
		err := s.require(who, device)
		if !s.active {
			err = fail(http.StatusServiceUnavailable, "another server is becoming active")
		}
		var out api.SyncResponse
		if err == nil {
			out, err = s.sync(who, cursor, r)
		}
		changed := s.changed
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if expired || len(out.Entries) > 0 || len(out.Announcements) > 0 || r.FormValue("epoch") != out.Epoch {
			return out, nil
		}
		select {
		case <-changed:
		case <-timeout.C:
			expired = true
		case <-r.Context().Done():
			return nil, fail(http.StatusServiceUnavailable, "server is shutting down")
		}
	}
}

func (s *Server) sync(who trust.Key, cursor uint64, r *http.Request) (out api.SyncResponse, err error) {
	out.Epoch, out.Cursor = s.epoch, s.version
	if r.FormValue("epoch") != s.epoch {
		cursor = 0
	}
	if out.Entries, err = s.since(r); err != nil {
		return out, err
	}
	for id, a := range s.ann {
		if a.version > cursor && id != who {
			out.Announcements = append(out.Announcements, a.signed)
		}
	}
	return out, nil
}
