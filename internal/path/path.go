// Package path finds and maintains the best route to each peer: direct UDP
// when a NAT allows it, through a device that an admin made a relay when both
// reach one, and the servers' encrypted relay when not. WireGuard sees one
// fixed endpoint per peer, so changing route never interrupts a session.
package path

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/HenryCooper86/knock-knock/internal/relay"
	"github.com/HenryCooper86/knock-knock/internal/stun"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const (
	activeFor      = 30 * time.Second // traffic within this makes a peer active
	pingActive     = time.Second
	pingIdle       = 20 * time.Second        // also keeps the NAT mapping open
	doubtAfter     = 2500 * time.Millisecond // no pong for this long: also send via relay
	deadAfter      = 6 * time.Second         // a ping unanswered this long: abandon the path
	recheckActive  = time.Minute             // look for something better than a working path
	recheckCarried = 20 * time.Second        // and for a direct one, while a relay carries
	maxRoundGap    = 2 * time.Minute
	tickEvery      = 500 * time.Millisecond
	stunEvery      = 20 * time.Second
	stunLife       = 70 * time.Second
	maxLearned     = 8
	maxSources     = 4096             // addresses tracked for receipts
	proofWait      = 3 * time.Second  // data unconfirmed this long: also send via relay
	proofFail      = 6 * time.Second  // and this long: stop using the path
	proofAnswers   = 4                // if it answered this many pings meanwhile
	askEvery       = 2 * time.Second  // how often a watched peer is asked whether it forwards, while that matters
	askIdle        = 20 * time.Second // and how often while nothing is sent through any of them
	silentAfter    = 7 * time.Second  // no answer for this long: it cannot be reached
	byeLife        = 30 * time.Second // a bye older than this says nothing any more
	banFirst       = time.Minute
	banMax         = 32 * time.Minute
	maxCallGap     = 30 * time.Second

	// Limits on probing an IP that has never answered, so that false addresses
	// cannot turn devices into a flood against someone else.
	coldBurst = 20
	coldRate  = 2 // per second
)

// Config configures a Bind.
type Config struct {
	Identity ed25519.PrivateKey
	// Servers returns the servers to use for the relay (TCP) and STUN (UDP).
	Servers func() []trust.Server
	// Allowed filters addresses worth sending to.
	Allowed func(netip.AddrPort) bool
	// OnChange is called when this device's public address changes.
	OnChange func()
	// OnPath is called when a peer, or every peer, may have become reachable.
	OnPath func()
}

// Status describes the current route to a peer.
type Status struct {
	Direct netip.AddrPort // invalid when relayed or unreachable
	RTT    time.Duration
	// Through is the device that carries the packets, when one does.
	Through trust.Key
	Relay   bool // the servers' relay can be used
	// Testing means a direct path was found but has not yet been shown to
	// carry WireGuard. It needs traffic to be tested with.
	Testing bool
}

type candidate struct {
	addr     netip.AddrPort // not valid for a path through a relay
	via      *peer          // the relay that carries on this path, or nil
	ep       conn.Endpoint
	learned  bool // from a probe rather than an announcement
	lastPing time.Time
	lastPong time.Time
	silent   time.Time // first ping since the last pong
	rtt      time.Duration
	sent     sent
	banned   time.Time // not usable before this
	bans     int
}

// route is what the send path needs, swapped atomically.
type route struct {
	direct *candidate
	relay  bool
	// also is the path through a relay that carried before direct was
	// found. Packets go both ways until direct has shown that it carries them.
	also *candidate
}

type peer struct {
	id     trust.Key
	ip     netip.Addr
	route  atomic.Pointer[route]
	active atomic.Int64 // Unix nanoseconds of the last real traffic sent
	// carry seals what is carried to or from this peer: as a relay, for it;
	// as a device, through it. These are read for every carried packet, so
	// without the lock.
	carry   atomic.Pointer[sealer]
	proved  atomic.Pointer[[]netip.AddrPort] // where it has answered a ping
	relay   atomic.Bool                      // an admin made it a relay
	carries atomic.Int64                     // Unix nanoseconds of the last packet carried for it
	used    atomic.Int64                     // and of the last sent through it

	// Guarded by Bind.mu.
	probeKey  trust.Key
	seal      *sealer
	cands     []*candidate
	best      *candidate
	fallback  *candidate // through a relay, until best has shown that it carries traffic
	attempt   int
	nextRound time.Time
	lastRound time.Time
	lastCall  uint64    // newest call accepted, Unix milliseconds
	callAt    time.Time // when we last answered one
	callGap   time.Duration
	bare      bool // WireGuard has no session with it: it is here for its path alone
	passive   bool // and only to be carried for: it comes to this device

	watched  bool      // asked whether it forwards
	watching time.Time // since when
	asks     [4]txID   // the last questions, newest first
	askedAt  time.Time // when the newest was sent
	waiting  time.Time // when the oldest that it has not answered was sent
	answered time.Time // when it last answered one of them
	forwards bool      // what it answered
	lastBye  uint64    // newest bye accepted, Unix milliseconds
	left     bool      // the last thing heard was a bye
}

// Answer is what a watched peer says about leading to networks.
type Answer int

const (
	Silent Answer = iota // it has not answered lately, by any path
	Ready                // it forwards
	Idle                 // it answers, and does not forward
	Left                 // it said that it stops, and has said nothing since
)

// endpoint is WireGuard's unchanging handle for a peer.
type endpoint struct{ p *peer }

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return e.p.id.String() }
func (e endpoint) DstToBytes() []byte  { return e.p.id[:] }
func (e endpoint) DstIP() netip.Addr   { return e.p.ip }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type pending struct {
	p     *peer
	c     *candidate
	sent  time.Time
	named session // in the ping
}

type mapping struct {
	addr netip.AddrPort
	at   time.Time
	id   stun.TxID
}

// Bind implements conn.Bind for WireGuard.
type Bind struct {
	cfg   Config
	udp   conn.Bind
	relay *relay.Client
	probe *ecdh.PrivateKey

	noUDP    atomic.Bool
	forwards atomic.Bool // what this device answers when asked
	parted   atomic.Bool // it said that it leaves, so it answers no more
	relaying atomic.Bool // this device carries packets between others
	carriedN atomic.Uint64

	openMu  sync.Mutex
	closed  chan struct{} // nil when not open
	relayed chan relay.Frame

	mu      sync.Mutex
	peers   map[trust.Key]*peer // by identity
	pending map[txID]pending
	mapped  [2]mapping // IPv4, IPv6
	stunOK  bool       // the last request was answered
	cold    map[netip.Addr]*bucket
	relays  map[trust.Key]bool // devices that may carry for this one
	// index is the peers as they were last changed, for carried packets.
	index atomic.Pointer[map[trust.Key]*peer]

	busy  bool // traffic went to a watched peer lately
	eager bool // tests: ask as if traffic always did
	mute  bool // tests: answer no question, as a knock from before them

	recvMu sync.RWMutex
	recv   map[source]*received // sources that sent an authentic ping

	stunNow chan struct{}
}

type bucket struct {
	tokens float64
	at     time.Time
}

// New returns a Bind. Call Run to start finding paths.
func New(cfg Config) *Bind {
	b := &Bind{
		cfg: cfg, udp: conn.NewStdNetBind(), probe: ProbeKey(cfg.Identity), relayed: make(chan relay.Frame, 256),
		peers: map[trust.Key]*peer{}, pending: map[txID]pending{},
		cold: map[netip.Addr]*bucket{}, relays: map[trust.Key]bool{}, recv: map[source]*received{}, stunNow: make(chan struct{}, 1),
	}
	b.relay = relay.NewClient(cfg.Servers, cfg.Identity, b.fromRelay, func() { b.wake(); cfg.OnPath() })
	b.reindex()
	return b
}

// DisableUDP makes the device behave as if a firewall blocked all UDP.
func (b *Bind) DisableUDP(off bool) { b.noUDP.Store(off) }

// RelayConnected reports whether the relay is available.
func (b *Bind) RelayConnected() bool { return b.relay.Connected() }

// ServerBack says that a server answers again. The connection to its relay
// may be waiting to retry, with a wait that grew while the servers were away.
func (b *Bind) ServerBack() { b.relay.Hurry() }

// Forwarding sets what this device answers a peer that asks whether it leads
// to networks right now.
func (b *Bind) Forwarding(on bool) {
	b.forwards.Store(on)
	b.parted.Store(false)
}

// Mute makes this device answer no question, as a knock from before there
// were any. It is for tests.
func (b *Bind) Mute() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mute = true
}

// Leave tells every peer that this device stops forwarding now, and reports
// whether there was anything to tell. It is a courtesy: a device that hears
// nothing finds out by the silence. From then on it answers no question, since
// it can take a while to end, and an answer would take back the goodbye.
func (b *Bind) Leave() bool {
	if !b.forwards.Swap(false) {
		return false // it led nowhere, so nobody waits for it
	}
	b.parted.Store(true)
	b.mu.Lock()
	defer b.mu.Unlock()
	var id txID
	binary.BigEndian.PutUint64(id[:], uint64(time.Now().UnixMilli()))
	for _, p := range b.peers {
		if p.seal == nil {
			continue
		}
		pkt := p.seal.seal(bye, id, receipt{})
		if r := p.route.Load(); r.direct != nil {
			b.out(p, r.direct, pkt)
		}
		b.relay.Send(p.id, pkt)
	}
	return true
}

// Watch starts or stops asking a peer whether it forwards. Asking shows
// within seconds that it cannot be reached, by a direct path or the relay,
// which WireGuard alone shows only after minutes.
func (b *Bind) Watch(id trust.Key, on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[id]; p != nil && p.watched != on {
		p.watched, p.watching, p.asks, p.askedAt, p.waiting, p.answered, p.forwards, p.left = on, time.Now(), [4]txID{}, time.Time{}, time.Time{}, time.Time{}, false, false
	}
}

// Asked returns what a watched peer last answered.
func (b *Bind) Asked(id trust.Key) Answer {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[id]
	switch {
	case p == nil || !p.watched || p.answered.IsZero():
		return Silent
	// A question went unanswered for too long, or none was asked for
	// longer than is ever left between two.
	case !p.waiting.IsZero() && time.Since(p.waiting) > silentAfter, time.Since(p.answered) > askIdle+2*silentAfter:
		return Silent
	case p.left:
		return Left
	case p.forwards:
		return Ready
	}
	return Idle
}

// AddPeer registers a peer and returns the endpoint string to give WireGuard.
func (b *Bind) AddPeer(id trust.Key, ip netip.Addr) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peers[id] == nil {
		p := &peer{id: id, ip: ip}
		p.route.Store(&route{relay: true})
		p.relay.Store(b.relays[id])
		b.peers[id] = p
		b.reindex()
	}
	return id.String()
}

// RemovePeer forgets a peer. Packets to it are dropped from now on.
func (b *Bind) RemovePeer(id trust.Key) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[id]; p != nil {
		p.route.Store(&route{})
		delete(b.peers, id)
		b.reindex()
		for t, x := range b.pending {
			if x.p == p || x.c.via == p {
				delete(b.pending, t)
			}
		}
		// Nothing goes through a device that is gone.
		for _, o := range b.peers {
			b.prune(o)
		}
	}
}

// SetCandidates records where a peer says it can be reached.
func (b *Bind) SetCandidates(id, probeKey trust.Key, addrs []netip.AddrPort) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[id]
	if p == nil {
		return
	}
	if p.probeKey != probeKey {
		s, err := newSealer(trust.PublicKey(b.cfg.Identity), b.probe, probeKey)
		if err != nil {
			slog.Warn("ignoring unusable probe key", "err", err)
			return
		}
		p.probeKey, p.seal = probeKey, s
		p.carry.Store(s)
	}
	keep := p.cands[:0:0]
	changed := false
	for _, a := range addrs {
		a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
		if !b.cfg.Allowed(a) || find(keep, a) != nil {
			continue
		}
		c := find(p.cands, a)
		if c == nil {
			if c = b.candidate(a); c == nil {
				continue
			}
			changed = true
		}
		c.learned = false
		keep = append(keep, c)
	}
	for _, c := range p.cands {
		if c.via != nil {
			keep = append(keep, c) // nobody announces a path through a relay
			continue
		}
		if !b.cfg.Allowed(c.addr) {
			// A new route leads this address into the tunnel itself.
			if c == p.best {
				p.best, p.fallback, p.attempt, p.nextRound = nil, nil, 0, time.Time{}
				p.route.Store(&route{relay: true})
			}
			continue
		}
		// The path in use stays until it stops working.
		if (c.learned || c == p.best) && find(keep, c.addr) == nil {
			c.learned = true
			keep = append(keep, c)
		}
	}
	p.cands = keep
	p.prove()
	if changed {
		p.attempt, p.nextRound, p.callGap = 0, time.Time{}, 0
	}
}

// find returns the candidate at an address.
func find(cs []*candidate, a netip.AddrPort) *candidate {
	for _, c := range cs {
		if c.via == nil && c.addr == a {
			return c
		}
	}
	return nil
}

func (b *Bind) candidate(a netip.AddrPort) *candidate {
	ep, err := b.udp.ParseEndpoint(a.String())
	if err != nil {
		return nil
	}
	return &candidate{addr: a, ep: ep}
}

// wake looks for paths to unreachable peers now rather than after a backoff.
func (b *Bind) wake() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.peers {
		p.attempt, p.nextRound = 0, time.Time{}
	}
}

// Reprobe checks every path again now, including those in use.
func (b *Bind) Reprobe() {
	b.wake()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.peers {
		b.doubt(p, time.Now())
	}
}

// NetworkChanged recovers quickly after this device moves network or wakes:
// existing connections and addresses are probably no longer valid.
func (b *Bind) NetworkChanged() {
	b.relay.Reconnect()
	b.mu.Lock()
	for _, p := range b.peers {
		for _, c := range p.cands {
			c.banned, c.bans = time.Time{}, 0 // earned on the old network
		}
	}
	b.mu.Unlock()
	b.Reprobe()
	select {
	case b.stunNow <- struct{}{}:
	default:
	}
}

// Doubt makes a peer's direct path prove itself again, with the relay as backup.
func (b *Bind) Doubt(id trust.Key) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[id]; p != nil {
		b.doubt(p, time.Now())
	}
}

// doubt is Doubt for callers that hold b.mu.
func (b *Bind) doubt(p *peer, now time.Time) {
	if c := p.best; c != nil && now.Sub(c.lastPing) > tickEvery/2 {
		c.sent.distrust(now)
		p.route.Store(&route{direct: c, relay: true})
		b.ping(p, c, now)
	}
}

// Public returns this device's addresses as seen from the internet.
func (b *Bind) Public() (out []netip.AddrPort) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.mapped {
		if m.addr.IsValid() {
			out = append(out, m.addr)
		}
	}
	return
}

// Status returns the current route to a peer.
func (b *Bind) Status(id trust.Key) (s Status) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[id]; p != nil {
		if p.best != nil {
			ok, _, _ := p.best.sent.state(time.Now())
			ok = ok || p.bare // nothing of WireGuard's goes to it that could show more
			if ok && p.best.via != nil {
				return Status{Through: p.best.via.id, RTT: p.best.rtt, Relay: b.relay.Connected()}
			}
			if ok {
				return Status{Direct: p.best.addr, RTT: p.best.rtt}
			}
			s.Testing = true
		}
		s.Relay = b.relay.Connected()
	}
	return
}

// Run maintains paths until ctx ends.
func (b *Bind) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { b.relay.Run(ctx) })
	wg.Go(func() { b.stunLoop(ctx) })
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	last := time.Now().Round(0) // wall clock, which advances during sleep
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
			now := time.Now()
			if wall := now.Round(0); wall.Sub(last) > 10*time.Second {
				slog.Info("resuming after sleep")
				b.NetworkChanged()
			}
			last = now.Round(0)
			b.mu.Lock()
			b.busy = b.eager
			for _, p := range b.peers {
				b.busy = b.busy || p.watched && now.UnixNano()-p.active.Load() < int64(activeFor)
			}
			for _, p := range b.peers {
				b.tick(p, now)
			}
			for id, x := range b.pending {
				if now.Sub(x.sent) > 2*deadAfter {
					delete(b.pending, id)
				}
			}
			for ip, k := range b.cold {
				if now.Sub(k.at) > time.Minute {
					delete(b.cold, ip)
				}
			}
			b.mu.Unlock()
			b.recvMu.Lock()
			for a, r := range b.recv {
				if r.idle(now) > 3*pingIdle {
					delete(b.recv, a)
				}
			}
			b.recvMu.Unlock()
		}
	}
}

// tick decides what a peer's paths need now. Callers hold b.mu.
func (b *Bind) tick(p *peer, now time.Time) {
	if p.seal == nil {
		return
	}
	// What goes through a relay, or is carried for a device, keeps the path
	// to it as busy as traffic of its own would.
	active := now.UnixNano()-max(p.active.Load(), p.used.Load(), p.carries.Load()) < int64(activeFor)
	if p.watched {
		// While traffic goes to the network, while an answer is due, and
		// for the first while, when devices are still being set up, a gap
		// of seconds matters. Otherwise it is enough to know within the
		// minute, and a phone need not wake for it every two seconds.
		every := askIdle
		if b.busy || now.Sub(p.watching) < activeFor || !p.waiting.IsZero() && now.Sub(p.waiting) <= silentAfter+askEvery {
			every = askEvery
		}
		if now.Sub(p.askedAt) >= every-tickEvery/2 {
			b.ask(p, now)
		}
	}
	// A path through a relay is no better than the path to the relay. No
	// ping goes out on it then, so its silence would never be noticed.
	if c := p.best; c != nil && c.via != nil && !b.usable(c.via) {
		slog.Info(c.kind()+" lost: the relay cannot be reached", "peer", p.ip, "addr", c.where())
		b.giveUp(p, now)
	}
	if c := p.best; c != nil && !c.silent.IsZero() && now.Sub(c.silent) > deadAfter {
		slog.Info(c.kind()+" lost", "peer", p.ip, "addr", c.where())
		b.giveUp(p, now)
	}
	if c := p.best; c != nil {
		if _, _, failed := c.sent.state(now); failed {
			// It answers probes but WireGuard does not get through.
			ban := min(banFirst<<min(c.bans, 10), banMax)
			slog.Warn(c.kind()+" drops traffic; not using it", "peer", p.ip, "addr", c.where(), "for", ban)
			c.banned = now.Add(ban)
			c.bans++
			c.sent.reset()
			b.giveUp(p, now)
		}
	}
	if c := p.best; c != nil {
		ok, waiting, _ := c.sent.state(now)
		if p.bare {
			// No WireGuard goes to it that could prove the path. What goes
			// through it is proven from end to end instead.
			ok, waiting = true, false
		}
		if f := p.fallback; f != nil {
			often := pingIdle
			if active {
				often = pingActive
			}
			if ok || !b.holds(p, f, now) {
				p.fallback = nil
			} else if now.Sub(f.lastPing) >= often-tickEvery/2 {
				b.ping(p, f, now)
			}
		}
		every := pingIdle
		if active || !ok || waiting {
			every = pingActive
		}
		if now.Sub(c.lastPong) >= every-tickEvery/2 && now.Sub(c.lastPing) >= pingActive-tickEvery/2 {
			b.ping(p, c, now)
		}
		backup := !ok || now.Sub(c.lastPong) > doubtAfter
		p.route.Store(&route{direct: c, relay: backup, also: p.fallback})
		if active && backup {
			b.relay.Check()
		}
		// A path through a relay works, and a direct one would be better:
		// both sides have to look for it at the same moment.
		if c.via != nil && active && now.Sub(p.lastRound) > recheckCarried {
			b.call(p, now)
			b.round(p, now)
		}
		if active && now.Sub(p.lastRound) > recheckActive {
			b.round(p, now)
		}
		return
	}
	if active {
		b.relay.Check()
	}
	p.route.Store(&route{relay: true})
	if p.passive || now.Before(p.nextRound) {
		return
	}
	b.call(p, now)
	b.round(p, now)
	gap := min(time.Second<<min(p.attempt, 10), maxRoundGap)
	if active {
		gap = min(gap, activeFor)
	}
	p.attempt++
	p.nextRound = now.Add(gap)
}

// holds reports whether a path through a relay that carried before can
// still be sent through. Callers hold b.mu.
func (b *Bind) holds(p *peer, f *candidate, now time.Time) bool {
	return f.via != nil && slices.Contains(p.cands, f) && b.usable(f.via) && (f.silent.IsZero() || now.Sub(f.silent) <= deadAfter)
}

// giveUp stops using p's path. The relay that carried before it, if it still
// can, carries again from this moment. Callers hold b.mu.
func (b *Bind) giveUp(p *peer, now time.Time) {
	f := p.fallback
	p.best, p.fallback, p.attempt, p.nextRound = nil, nil, 0, time.Time{}
	if f != nil && b.holds(p, f, now) {
		slog.Info(f.kind()+" again", "peer", p.ip, "addr", f.where())
		p.best = f
		f.sent.reset()
	}
}

// call asks the peer to probe at the same moment, so each side's outgoing
// probe opens its own NAT for the other's. Callers hold b.mu.
func (b *Bind) call(p *peer, now time.Time) {
	var id txID
	binary.BigEndian.PutUint64(id[:], uint64(now.UnixMilli()))
	pkt := p.seal.seal(call, id, receipt{})
	b.relay.Send(p.id, pkt)
	if c := p.best; c != nil && c.via != nil {
		b.out(p, c, pkt) // the servers may be away
	}
}

// ask sends a watched peer the question, by every way its traffic would go.
// Callers hold b.mu.
func (b *Bind) ask(p *peer, now time.Time) {
	var id txID
	rand.Read(id[:])
	copy(p.asks[1:], p.asks[:])
	p.asks[0], p.askedAt = id, now
	late := !p.waiting.IsZero()
	if !late {
		p.waiting = now
	}
	pkt := p.seal.seal(ask, id, receipt{})
	r := p.route.Load()
	if r.direct != nil {
		b.out(p, r.direct, pkt)
	}
	// Through the relay where there is no direct path, and as well once a
	// question on the direct path went unanswered.
	if r.direct == nil || late {
		b.relay.Send(p.id, pkt)
	}
}

// round probes every candidate. Callers hold b.mu.
func (b *Bind) round(p *peer, now time.Time) {
	p.lastRound = now
	b.through(p)
	for _, c := range p.cands {
		b.ping(p, c, now)
	}
}

func (b *Bind) ping(p *peer, c *candidate, now time.Time) {
	if c.via != nil {
		if !b.usable(c.via) {
			return // the relay cannot be reached itself
		}
	} else if c.lastPong.IsZero() && !b.allowCold(c.addr.Addr(), now) {
		return
	}
	var id txID
	rand.Read(id[:])
	s := c.sent.current()
	b.pending[id] = pending{p, c, now, s}
	c.lastPing = now
	if c.silent.IsZero() {
		c.silent = now
	}
	b.out(p, c, p.seal.seal(ping, id, receipt{digest{0: s[0], 1: s[1], 2: s[2], 3: s[3]}}))
}

// kind and where name a path for the log.
func (c *candidate) kind() string {
	if c.via != nil {
		return "path through a relay"
	}
	return "direct path"
}

func (c *candidate) where() string {
	if c.via != nil {
		return c.via.ip.String()
	}
	return c.addr.String()
}

func (b *Bind) allowCold(ip netip.Addr, now time.Time) bool {
	k := b.cold[ip]
	if k == nil {
		k = &bucket{tokens: coldBurst, at: now}
		b.cold[ip] = k
	}
	k.tokens = min(coldBurst, k.tokens+coldRate*now.Sub(k.at).Seconds())
	k.at = now
	if k.tokens < 1 {
		return false
	}
	k.tokens--
	return true
}

func (b *Bind) sendUDP(pkt []byte, ep conn.Endpoint) error {
	if b.noUDP.Load() {
		return nil
	}
	return b.udp.Send([][]byte{pkt}, ep)
}

// onProbe handles a probe. from is invalid if it came through a relay, and
// via is the device that carried it, if one did.
func (b *Bind) onProbe(pkt []byte, sender trust.Key, from netip.AddrPort, via *peer) {
	now := time.Now()
	b.mu.Lock()
	p := b.peers[sender]
	if p == nil || p.seal == nil {
		b.mu.Unlock()
		return
	}
	typ, id, got, ok := p.seal.open(pkt)
	found := false
	switch {
	case !ok:
	case typ == call && !from.IsValid():
		at := binary.BigEndian.Uint64(id[:])
		if at <= p.lastCall || at > uint64(now.Add(trust.MaxClockSkew).UnixMilli()) {
			break
		}
		p.lastCall = at
		// The peer has no working path, so ours may be dead too.
		b.doubt(p, now)
		// Repeated calls are answered less and less often.
		since := now.Sub(p.callAt)
		if since > 2*maxCallGap {
			p.callGap = 0
		}
		if (p.best == nil || p.best.via != nil) && since >= p.callGap && now.Sub(p.lastRound) > tickEvery {
			p.callAt, p.callGap = now, min(max(2*p.callGap, tickEvery), maxCallGap)
			b.round(p, now)
		}
	case typ == ask && (b.mute || b.parted.Load()):
	case typ == ask:
		// The answer goes back the way the question came, and to an address
		// only if the peer is known to be there.
		answer := idle
		if b.forwards.Load() {
			answer = ready
		}
		pkt := p.seal.seal(answer, id, receipt{})
		if c := find(p.cands, from); from.IsValid() && c != nil && b.cfg.Allowed(from) {
			b.sendUDP(pkt, c.ep)
		} else if via != nil {
			b.forward(via, p.id, pkt)
		} else {
			b.relay.Send(p.id, pkt)
		}
	case typ == bye:
		// Its time keeps a recorded one from being used again, or much later.
		at := binary.BigEndian.Uint64(id[:])
		if !p.watched && !b.relays[p.id] || at <= p.lastBye || at > uint64(now.Add(trust.MaxClockSkew).UnixMilli()) || at < uint64(now.Add(-byeLife).UnixMilli()) {
			break
		}
		p.lastBye = at
		if p.watched {
			// Answers still on their way were given before it left.
			p.asks, p.waiting, p.answered, p.forwards, p.left = [4]txID{}, time.Time{}, now, false, true
		}
		if b.relays[p.id] {
			b.gone(p)
		}
	case typ == ready || typ == idle:
		// Only an answer to a question of ours counts, so nothing that was
		// recorded makes a device that is gone look as if it were there.
		if p.watched && id != (txID{}) && slices.Contains(p.asks[:], id) {
			p.answered, p.waiting, p.forwards, p.left = now, time.Time{}, typ == ready, false
		}
	case typ == ping && via != nil:
		// The peer reaches this device through a relay. The answer goes back
		// the same way, and so does a probe of our own.
		c := findVia(p.cands, via)
		if c == nil {
			if p.passive {
				break
			}
			c = &candidate{via: via}
			p.cands = append(p.cands, c)
		}
		b.out(p, c, p.seal.seal(pong, id, b.receipts(source{via: via.id, peer: p.id}, session(got[0][:]), now)))
		if p.best == nil && now.Sub(c.lastPing) > tickEvery {
			b.ping(p, c, now)
		}
	case typ == ping && from.IsValid() && b.cfg.Allowed(from):
		c := find(p.cands, from)
		if c == nil {
			// The peer's NAT used an address it could not know about.
			if c = b.candidate(from); c == nil {
				break
			}
			c.learned = true
			if !p.learn(c, now) {
				break
			}
			p.prove()
		}
		b.sendUDP(p.seal.seal(pong, id, b.receipts(source{addr: from}, session(got[0][:]), now)), c.ep)
		if p.best != nil && c != p.best {
			b.recheck(p, now)
		}
		// A device may send from one of its addresses and be answered at
		// another. What is carried is taken only from where its sender has
		// answered, so each address is asked once.
		carries := b.relaying.Load() || b.relays[p.id]
		if (p.best == nil || carries && c.lastPong.IsZero()) && now.Sub(c.lastPing) > tickEvery {
			b.ping(p, c, now)
		}
	case typ == pong && (from.IsValid() || via != nil):
		x, ok := b.pending[id]
		if !ok || x.p != p || x.c.addr != from || x.c.via != via {
			break
		}
		delete(b.pending, id)
		c := x.c
		first := c.lastPong.IsZero()
		c.lastPong, c.silent, c.rtt = now, time.Time{}, now.Sub(x.sent)
		c.sent.confirm(x.named, got)
		if first {
			p.prove()
		}
		if !slices.Contains(p.cands, c) {
			break // replaced while the ping was in flight
		}
		// With nothing else to send by, a path that once failed is still
		// worth trying.
		failed := now.Before(c.banned)
		if failed && (b.relay.Connected() || p.best != nil && p.best != c) {
			break
		}
		// Anything is better than a path that was found to drop traffic, and
		// a direct path is better than one through a relay, whatever each
		// measures. Between two of a kind, move only for a clear gain, or
		// similar paths would alternate.
		old := p.best
		if old == nil || c != old && (now.Before(old.banned) && !failed || old.via != nil && c.via == nil ||
			(old.via == nil) == (c.via == nil) && c.rtt+2*time.Millisecond < old.rtt*8/10) {
			found = old == nil
			slog.Info(c.kind(), "peer", p.ip, "addr", c.where(), "rtt", c.rtt.Round(100*time.Microsecond))
			p.best, p.fallback = c, nil
			c.sent.reset()
			// Answering probes is not carrying traffic. The relay that
			// carried goes on doing so until the direct path has shown it.
			if old != nil && old.via != nil && c.via == nil {
				p.fallback = old
			}
		}
		if c == p.best {
			proven, _, _ := c.sent.state(now)
			if proven || p.bare {
				p.fallback = nil
			}
			p.route.Store(&route{direct: c, relay: !proven && !p.bare, also: p.fallback})
		}
		if found && c.via == nil && b.relays[p.id] {
			b.offer(p, now)
		}
	}
	b.mu.Unlock()
	if found {
		b.cfg.OnPath()
	}
}

// recheck pings the current path when the peer shows up somewhere else, which
// may mean it has moved. Callers hold b.mu.
func (b *Bind) recheck(p *peer, now time.Time) {
	if now.Sub(p.best.lastPing) > tickEvery {
		b.ping(p, p.best, now)
	}
}

// receipts returns what has arrived from an address that just sent a ping.
func (b *Bind) receipts(from source, s session, now time.Time) receipt {
	b.recvMu.Lock()
	defer b.recvMu.Unlock()
	r := b.recv[from]
	if r == nil {
		if len(b.recv) >= maxSources {
			return receipt{} // the path stays unproven, with the relay as backup
		}
		r = &received{}
		b.recv[from] = r
	}
	return r.ping(s, now)
}

// learn adds c, dropping the learned candidate that answered longest ago if
// there are too many. Those still being tested stay, so replayed probes from
// false addresses cannot push out a real one. It reports whether c was added.
func (p *peer) learn(c *candidate, now time.Time) bool {
	n, oldest := 0, -1
	for i, x := range p.cands {
		if x.learned && x != p.best {
			n++
			if now.Sub(x.lastPing) < deadAfter && x.lastPong.IsZero() {
				continue
			}
			if oldest < 0 || x.lastPong.Before(p.cands[oldest].lastPong) {
				oldest = i
			}
		}
	}
	if n >= maxLearned {
		if oldest < 0 {
			return false
		}
		p.cands[oldest] = c
		return true
	}
	p.cands = append(p.cands, c)
	return true
}

func (b *Bind) stunLoop(ctx context.Context) {
	server := 0
	for first := 0; ; first++ {
		b.mu.Lock()
		if first > 0 && !b.stunOK {
			server++ // it did not answer, so ask the next one
		}
		b.stunOK = false
		b.mu.Unlock()
		servers := b.cfg.Servers()
		host, port, _ := net.SplitHostPort(servers[server%len(servers)].Addr)
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, _ := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
		p, perr := net.DefaultResolver.LookupPort(rctx, "udp", port)
		cancel()
		now := time.Now()
		changed := false
		b.mu.Lock()
		for i := range b.mapped {
			m := &b.mapped[i]
			if m.addr.IsValid() && now.Sub(m.at) > stunLife {
				m.addr, changed = netip.AddrPort{}, true
			}
			for _, ip := range ips {
				if ip = ip.Unmap(); perr == nil && ip.Is6() == (i == 1) {
					rand.Read(m.id[:])
					if ep, err := b.udp.ParseEndpoint(netip.AddrPortFrom(ip, uint16(p)).String()); err == nil {
						b.sendUDP(stun.Request(m.id), ep)
					}
					break
				}
			}
		}
		known := b.mapped[0].addr.IsValid() || b.mapped[1].addr.IsValid()
		b.mu.Unlock()
		if changed {
			b.cfg.OnChange()
		}
		wait := stunEvery
		if !known && first < 10 {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-b.stunNow:
			first = 0
		case <-time.After(wait):
		}
	}
}

func (b *Bind) onSTUN(pkt []byte) {
	id, addr, err := stun.ParseResponse(pkt)
	if err != nil || !b.cfg.Allowed(addr) {
		return
	}
	b.mu.Lock()
	m := &b.mapped[0]
	if addr.Addr().Is6() {
		m = &b.mapped[1]
	}
	changed := false
	if m.id == id && id != (stun.TxID{}) {
		changed = m.addr != addr
		m.addr, m.at, m.id = addr, time.Now(), stun.TxID{}
		b.stunOK = true
	}
	b.mu.Unlock()
	if changed {
		b.cfg.OnChange()
	}
}

func (b *Bind) fromRelay(f relay.Frame) {
	if sender, ok := probeSender(f.Packet); ok {
		b.onProbe(f.Packet, sender, netip.AddrPort{}, nil)
		return
	}
	select {
	case b.relayed <- f:
	default:
	}
}

// The methods below implement conn.Bind.

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.openMu.Lock()
	defer b.openMu.Unlock()
	fns, actual, err := b.udp.Open(port)
	if err != nil {
		return nil, 0, err
	}
	for i, fn := range fns {
		fns[i] = b.filter(fn)
	}
	closed := make(chan struct{})
	b.closed = closed
	return append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			select {
			case <-closed:
				return 0, net.ErrClosed
			case f := <-b.relayed:
				b.mu.Lock()
				p := b.peers[f.Key]
				b.mu.Unlock()
				if p == nil || len(f.Packet) > len(bufs[0]) {
					continue
				}
				sizes[0], eps[0] = copy(bufs[0], f.Packet), endpoint{p}
				return 1, nil
			}
		}
	}), actual, nil
}

// filter removes our own messages from what WireGuard receives.
func (b *Bind) filter(fn conn.ReceiveFunc) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := fn(bufs, sizes, eps)
		for i := range n {
			pkt := bufs[i][:sizes[i]]
			if b.noUDP.Load() {
				sizes[i] = 0
			} else if sender, ok := probeSender(pkt); ok {
				if ep, ok := eps[i].(*conn.StdNetEndpoint); ok {
					b.onProbe(pkt, sender, netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port()), nil)
				}
				sizes[i] = 0 // WireGuard skips empty packets
			} else if sender, ok := carrySender(pkt); ok {
				sizes[i] = 0
				if ep, ok := eps[i].(*conn.StdNetEndpoint); ok {
					// What a relay passed on for WireGuard takes the place of what carried it.
					if inner, p := b.carried(pkt, sender, netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())); p != nil {
						sizes[i], eps[i] = copy(bufs[i], inner), endpoint{p}
					}
				}
			} else if stun.Is(pkt) {
				b.onSTUN(pkt)
				sizes[i] = 0
			} else if isData(pkt) {
				if ep, ok := eps[i].(*conn.StdNetEndpoint); ok {
					b.recvMu.RLock()
					r := b.recv[source{addr: netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())}]
					b.recvMu.RUnlock()
					if r != nil {
						r.note(pkt, time.Now())
					}
				}
			}
		}
		return n, err
	}
}

func (b *Bind) Close() error {
	b.openMu.Lock()
	defer b.openMu.Unlock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	return b.udp.Close()
}

func (b *Bind) SetMark(mark uint32) error { return b.udp.SetMark(mark) }
func (b *Bind) BatchSize() int            { return b.udp.BatchSize() }

// ParseEndpoint accepts only strings returned by AddPeer.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	id, err := trust.ParseKey(s)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[id]; p != nil {
		return endpoint{p}, nil
	}
	return nil, errors.New("unknown peer")
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(endpoint)
	if !ok {
		// WireGuard answers unauthenticated senders directly when under load.
		if b.noUDP.Load() {
			return nil
		}
		return b.udp.Send(bufs, ep)
	}
	now := time.Now()
	r := e.p.route.Load()
	for _, m := range bufs {
		if !isData(m) {
			continue
		}
		if len(m) > 32 { // 32 bytes is an empty keepalive
			e.p.active.Store(now.UnixNano())
		}
		if r.direct != nil {
			r.direct.sent.note(m, now)
		}
	}
	useRelay := r.relay
	if r.direct != nil && !b.noUDP.Load() {
		if v := r.direct.via; v != nil {
			v.used.Store(now.UnixNano())
			for _, m := range bufs {
				if !b.forward(v, e.p.id, m) {
					useRelay = true // the relay cannot be reached itself
				}
			}
		} else if err := b.udp.Send(bufs, r.direct.ep); err != nil {
			useRelay = true // for example, the network just went away
		}
	}
	if a := r.also; a != nil && !b.noUDP.Load() {
		a.via.used.Store(now.UnixNano())
		for _, m := range bufs {
			b.forward(a.via, e.p.id, m)
		}
	}
	if useRelay {
		for _, m := range bufs {
			b.relay.Send(e.p.id, m)
		}
	}
	return nil
}
