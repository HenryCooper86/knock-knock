// Package server is the control server. It enforces the same rules as clients,
// but clients do not rely on that.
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
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"knock-knock/internal/api"
	"knock-knock/internal/transport"
	"knock-knock/internal/trust"
)

const (
	maxBody    = 64 << 10
	maxAdmin   = 512 << 10 // an admin may submit a large policy
	maxPage    = 4 << 20   // log entries per response
	maxPending = 100
	maxToken   = 16 << 10
	pendingTTL = time.Hour
)

var (
	bucketMeta = []byte("meta")
	bucketLog  = []byte("log")
	keySeed    = []byte("server_seed")
	keyClaim   = []byte("claim_code")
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

// Server holds the log and passes messages between devices.
type Server struct {
	db    *bolt.DB
	priv  ed25519.PrivateKey
	claim trust.Key
	epoch string
	ctx   context.Context // ends when the server closes
	stop  context.CancelFunc

	mu      sync.Mutex
	log     *trust.Log // nil until claimed
	pending map[trust.Key]pending
	ann     map[trust.Key]announcement
	version uint64
	changed chan struct{} // closed and replaced on every change

	relayMu sync.RWMutex // taken after mu when both are needed
	relays  map[trust.Key]*relayConn
}

// Open loads or initializes the database at path.
func Open(path string) (*Server, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	s := &Server{
		db: db, epoch: rand.Text(),
		pending: map[trust.Key]pending{}, ann: map[trust.Key]announcement{}, changed: make(chan struct{}),
		relays: map[trust.Key]*relayConn{},
	}
	s.ctx, s.stop = context.WithCancel(context.Background())
	var entries []trust.Signed
	err = db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists(bucketMeta)
		if err != nil {
			return err
		}
		logb, err := tx.CreateBucketIfNotExists(bucketLog)
		if err != nil {
			return err
		}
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
		return logb.ForEach(func(_, v []byte) error {
			var e trust.Signed
			entries = append(entries, e)
			return json.Unmarshal(v, &entries[len(entries)-1])
		})
	})
	if err == nil && len(entries) > 0 {
		s.log, err = trust.Load(trust.EntryHash(entries[0]), entries)
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("loading %s: %w", path, err)
	}
	return s, nil
}

// Close disconnects relayed devices and closes the database.
func (s *Server) Close() error { s.stop(); return s.db.Close() }

// Key is the server's public key, which links pin.
func (s *Server) Key() trust.Key { return trust.PublicKey(s.priv) }

// ClaimCode returns the code that takes ownership, or false once claimed.
func (s *Server) ClaimCode() (trust.Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claim, s.log == nil
}

// Serve handles connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	cfg, err := transport.ServerConfig(s.priv)
	if err != nil {
		return err
	}
	base, stop := context.WithCancel(context.Background())
	defer stop()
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
	for pattern, h := range map[string]handler{
		"POST /v1/claim":        s.handleClaim,
		"GET /v1/log":           s.handleLog,
		"POST /v1/entries":      s.handleSubmit,
		"POST /v1/join":         s.handleJoin,
		"GET /v1/sign-in":       s.handleSignIn,
		"GET /v1/pending":       s.handlePending,
		"POST /v1/announce":     s.handleAnnounce,
		"GET /v1/announcements": s.handleAnnouncements,
		"GET /v1/sync":          s.handleSync,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			var out any
			who, err := transport.PeerKey(r.TLS)
			if err != nil {
				err = fail(http.StatusUnauthorized, "%v", err)
			} else {
				limit := int64(maxBody)
				s.mu.Lock()
				if s.log != nil && s.log.IsAdmin(who) {
					limit = maxAdmin
				}
				s.mu.Unlock()
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				out, err = h(who, w, r)
			}
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				var e *api.Error
				if !errors.As(err, &e) {
					slog.Error("request failed", "path", r.URL.Path, "err", err)
					e = &api.Error{Status: http.StatusInternalServerError, Message: "internal server error"}
				}
				w.WriteHeader(e.Status)
				out = e
			}
			json.NewEncoder(w).Encode(out)
		})
	}
	return mux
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
		return fail(http.StatusNotFound, "this server has no network yet; run 'knock create' first")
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

func (s *Server) store(seq int, e trust.Signed) error {
	v, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(bucketLog).Put(binary.BigEndian.AppendUint64(nil, uint64(seq)), v); err != nil {
			return err
		}
		return tx.Bucket(bucketMeta).Delete(keyClaim)
	})
}

// checkClock matters because no later entry may be older than this one: one
// entry dated far ahead would block the network until that time.
func checkClock(signed time.Time) error {
	if d := time.Since(signed); d > trust.MaxClockSkew || d < -trust.MaxClockSkew {
		return fail(http.StatusBadRequest, "your clock and the server's differ by %s; correct it and retry", d.Abs().Round(time.Second))
	}
	return nil
}

func (s *Server) handleClaim(who trust.Key, _ http.ResponseWriter, r *http.Request) (any, error) {
	var in api.ClaimRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log != nil {
		return nil, fail(http.StatusConflict, "this server already has a network")
	}
	if subtle.ConstantTimeCompare(in.Code[:], s.claim[:]) != 1 {
		return nil, fail(http.StatusForbidden, "wrong claim code")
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
	if err := s.store(0, in.Entry); err != nil {
		return nil, err
	}
	s.log = l
	slog.Info("network created", "name", l.Name(), "id", l.ID())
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
	if err != nil || signer != who {
		return nil, fail(http.StatusBadRequest, "entry must be signed by the caller")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.require(who, admin|invite); err != nil {
		return nil, err
	}
	if err := checkClock(at); err != nil {
		return nil, err
	}
	if err := s.log.Append(in.Entry); errors.Is(err, trust.ErrConflict) {
		return nil, fail(http.StatusConflict, "%v", err)
	} else if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%v", err)
	}
	seq := s.log.Len() - 1
	if err := s.store(seq, in.Entry); err != nil {
		// Memory must not get ahead of disk, so rebuild without the entry.
		l, lerr := trust.Load(s.log.ID(), s.log.Since(0)[:seq])
		if lerr != nil {
			return nil, errors.Join(err, lerr)
		}
		s.log = l
		return nil, err
	}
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
	s.dropRelays()
	s.notify()
	return struct{}{}, nil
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
	if r.FormValue("epoch") != s.epoch {
		cursor = 0
	}
	timeout := time.NewTimer(api.PollTime)
	defer timeout.Stop()
	for expired := false; ; {
		s.mu.Lock()
		// Checked on every pass, so revocation also ends open polls.
		err := s.require(who, device)
		var out api.SyncResponse
		if err == nil {
			out, err = s.sync(who, cursor, r)
		}
		changed := s.changed
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if expired || len(out.Entries) > 0 || len(out.Announcements) > 0 || r.FormValue("epoch") != s.epoch {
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
