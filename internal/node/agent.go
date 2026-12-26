package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"knock-knock/internal/api"
	"knock-knock/internal/path"
	"knock-knock/internal/trust"
)

const (
	// WireGuard sessions expire after 180 seconds without a new handshake.
	sessionLife     = 185 * time.Second
	kickInterval    = 6 * time.Second // just over WireGuard's handshake rate limit
	maxKickInterval = 90 * time.Second
	announceEvery   = time.Minute
	defaultPort     = 41820
	maxRetryBackoff = 30 * time.Second
)

// ErrRevoked means an admin removed this device.
var ErrRevoked = errors.New("this device was removed from the network by an admin")

// Options configures an Agent.
type Options struct {
	Dir       Dir
	Tun       tun.Device
	Port      int              // 0 means the default, falling back to any free port
	Endpoints []netip.AddrPort // extra addresses to announce, such as a port forward
	// allowLoopback lets tests run both ends on one machine.
	allowLoopback bool
	onlyEndpoints bool // tests: announce nothing else
	noUDP         bool // tests: start with UDP blocked
}

type peer struct {
	device    trust.Device
	announced trust.Announcement
	signed    trust.Signed
	kicked    time.Time     // last handshake attempt
	wait      time.Duration // before the next one
}

// Agent runs an enrolled device.
type Agent struct {
	opt    Options
	id     Identity
	self   trust.Device
	client *api.Client
	engine *engine
	bind   *path.Bind
	port   int
	kick   chan struct{}

	mu        sync.Mutex
	log       *trust.Log
	dirty     bool // log changes not yet enforced and saved
	peers     map[trust.Key]*peer
	connected bool
	lastErr   string
	announce  chan struct{}
}

// NewAgent loads saved state and starts WireGuard. It does not need the server.
func NewAgent(opt Options) (*Agent, error) {
	id, err := opt.Dir.LoadIdentity()
	if missing(err) {
		return nil, errors.New("this device is not enrolled; run 'knock join <link>' first")
	} else if err != nil {
		return nil, err
	}
	l, err := opt.Dir.LoadLog(id.Network)
	if missing(err) {
		return nil, errors.New("enrollment did not finish; run 'knock join <link>' again")
	} else if err != nil {
		return nil, err
	}
	self, ok := l.Device(id.ID())
	if !ok {
		return nil, ErrRevoked
	}
	a := &Agent{opt: opt, id: id, self: self, log: l, peers: map[trust.Key]*peer{}, announce: make(chan struct{}, 1), kick: make(chan struct{}, 1)}
	if a.client, err = api.NewClient(id.Server, id.ServerKey, id.Key()); err != nil {
		return nil, err
	}
	if a.bind, err = path.New(path.Config{
		Identity: id.Key(), Server: id.Server, Key: id.ServerKey, Allowed: a.dialable(l.Prefix()),
		OnChange: a.announceSoon, OnPath: func() { signal(a.kick) },
	}); err != nil {
		return nil, err
	}
	a.bind.DisableUDP(opt.noUDP)
	port := opt.Port
	if port == 0 {
		port = defaultPort
	}
	if a.engine, err = newEngine(opt.Tun, a.bind, id.WireGuard, port); err != nil {
		return nil, err
	}
	if a.port, _, err = a.engine.stats(); err == nil {
		err = a.reconcile()
	}
	if err != nil {
		a.Close()
		return nil, err
	}
	// Saved endpoints let devices reconnect while the server is down.
	var saved []trust.Signed
	if err := opt.Dir.Load(fileEndpoints, &saved); err != nil && !missing(err) {
		slog.Warn("ignoring saved endpoints", "err", err)
	}
	for _, s := range saved {
		a.hear(s)
	}
	return a, nil
}

// Self returns this device's record.
func (a *Agent) Self() trust.Device { return a.self }

// Prefix returns the overlay address range.
func (a *Agent) Prefix() netip.Prefix { return a.log.Prefix() }

// Close stops WireGuard and closes the interface.
func (a *Agent) Close() {
	a.engine.close()
	a.client.Close()
}

// Run keeps the device up to date until ctx ends or the device is revoked.
func (a *Agent) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	for _, loop := range []func(context.Context) error{a.syncLoop, a.announceLoop, a.kickLoop,
		func(ctx context.Context) error { a.bind.Run(ctx); return nil }} {
		wg.Go(func() {
			if err := loop(ctx); err != nil {
				cancel(err)
			}
		})
	}
	select {
	case <-ctx.Done():
	case <-a.engine.dev.Wait():
		cancel(errors.New("the network interface was closed or removed"))
	}
	wg.Wait()
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (a *Agent) syncLoop(ctx context.Context) error {
	var epoch string
	var cursor uint64
	backoff := time.Second
	for ctx.Err() == nil {
		a.mu.Lock()
		n := a.log.Len()
		a.mu.Unlock()
		r, err := a.client.Sync(ctx, n, epoch, cursor)
		if err == nil {
			err = a.apply(r)
		}
		// Retry even when the server is unreachable or sent nothing new.
		a.mu.Lock()
		err = errors.Join(err, a.flush())
		a.mu.Unlock()
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		a.setServerError(err)
		if err != nil {
			// Jitter keeps devices from all returning at once after an outage.
			if !sleep(ctx, backoff/2+rand.N(backoff/2)) {
				return nil
			}
			backoff = min(backoff*2, maxRetryBackoff)
			continue
		}
		backoff = time.Second
		if r.Epoch != epoch {
			a.announceSoon() // a restarted server has forgotten us
		}
		epoch, cursor = r.Epoch, r.Cursor
	}
	return nil
}

func (a *Agent) setServerError(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.connected = err == nil
	msg := ""
	if err != nil {
		msg = err.Error()
		if api.IsStatus(err, http.StatusForbidden) {
			msg = "the server says this device is not authorized; it may have been removed"
		}
	}
	if msg != a.lastErr && msg != "" {
		slog.Warn("cannot sync; existing connections continue", "err", msg)
	} else if msg == "" && a.lastErr != "" {
		slog.Info("sync restored")
	}
	a.lastErr = msg
}

// apply verifies what the server sent. Valid entries before a bad one are kept.
func (a *Agent) apply(r api.SyncResponse) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var bad error
	for _, e := range r.Entries {
		if err := a.log.Append(e); err != nil {
			bad = fmt.Errorf("server sent an invalid %w", err)
			break
		}
		a.dirty = true
	}
	changed := a.dirty
	if err := errors.Join(bad, a.flush()); err != nil {
		return err
	}
	if changed {
		a.announceSoon()
	}
	heard := false
	for _, s := range r.Announcements {
		heard = a.hear(s) || heard
	}
	if heard {
		var all []trust.Signed
		for _, p := range a.peers {
			if p.signed.Payload != nil {
				all = append(all, p.signed)
			}
		}
		return a.opt.Dir.Save(fileEndpoints, all)
	}
	return nil
}

// flush enforces and saves log changes. If either fails, the next call retries,
// so a revocation is not forgotten when the device restarts.
func (a *Agent) flush() error {
	if !a.dirty {
		return nil
	}
	// Enforce first: a full disk must not delay a revocation.
	err := a.reconcile()
	if serr := a.opt.Dir.SaveLog(a.log); serr != nil {
		err = errors.Join(err, fmt.Errorf("cannot save network changes on this device: %w", serr))
	}
	a.dirty = err != nil
	return err
}

// reconcile makes WireGuard's peers match the log.
func (a *Agent) reconcile() error {
	if _, ok := a.log.Device(a.id.ID()); !ok {
		for _, p := range a.peers {
			a.engine.remove(p.device.WireGuard)
			a.bind.RemovePeer(p.device.Identity)
		}
		clear(a.peers)
		return ErrRevoked
	}
	var errs error
	// Remove first, because a new device may take over an old address.
	for id, p := range a.peers {
		if _, ok := a.log.Device(id); !ok {
			if err := a.engine.remove(p.device.WireGuard); err != nil {
				errs = errors.Join(errs, err)
				continue
			}
			a.bind.RemovePeer(id)
			delete(a.peers, id)
			slog.Info("peer removed", "name", p.device.Name)
		}
	}
	for _, d := range a.log.Devices() {
		if a.peers[d.Identity] != nil || d.Identity == a.self.Identity {
			continue
		}
		if err := a.engine.add(d.WireGuard, d.IP, a.bind.AddPeer(d.Identity, d.IP)); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		a.peers[d.Identity] = &peer{device: d}
		slog.Info("peer added", "name", d.Name, "ip", d.IP)
	}
	return errs
}

// hear records a peer's announcement if it is genuine and newer.
func (a *Agent) hear(s trust.Signed) bool {
	ann, err := trust.OpenAnnouncement(s, a.id.Network)
	if err != nil {
		slog.Warn("ignoring announcement", "err", err)
		return false
	}
	p := a.peers[ann.Identity]
	if p == nil || ann.Time <= p.announced.Time {
		return false
	}
	p.announced, p.signed = ann, s
	p.wait = 0 // it is online, so try soon
	a.bind.SetCandidates(ann.Identity, ann.ProbeKey, ann.Endpoints)
	return true
}

// dialable returns a filter for addresses that are safe and useful to send to.
func (a *Agent) dialable(overlay netip.Prefix) func(netip.AddrPort) bool {
	return func(ep netip.AddrPort) bool {
		ip := ep.Addr().Unmap()
		return ep.IsValid() && ep.Port() != 0 && !ip.IsUnspecified() && !ip.IsMulticast() && ip.Zone() == "" &&
			(!ip.IsLoopback() || a.opt.allowLoopback) &&
			!overlay.Contains(ip) // would route the tunnel through itself
	}
}

func localPrefixes() (out []netip.Prefix) {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().IsGlobalUnicast() {
				out = append(out, p)
			}
		}
	}
	return
}

func (a *Agent) endpoints() []netip.AddrPort {
	ok := a.dialable(a.log.Prefix())
	var out []netip.AddrPort
	add := func(ep netip.AddrPort) {
		if ok(ep) && !slices.Contains(out, ep) {
			out = append(out, ep)
		}
	}
	for _, ep := range slices.Concat(a.opt.Endpoints, a.bind.Public()) {
		add(ep)
	}
	for _, p := range localPrefixes() {
		if a.opt.onlyEndpoints {
			break
		}
		add(netip.AddrPortFrom(p.Addr(), uint16(a.port)))
	}
	return out[:min(len(out), trust.MaxEndpoints)]
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (a *Agent) announceSoon() { signal(a.announce) }

func (a *Agent) announceLoop(ctx context.Context) error {
	var last trust.Announcement
	var sent time.Time
	probeKey := path.PublicProbeKey(path.ProbeKey(a.id.Key()))
	local := localPrefixes()
	for {
		// Checking often notices network changes; unchanged state is sent rarely.
		force := false
		select {
		case <-ctx.Done():
			return nil
		case <-a.announce:
			force = true
		case <-time.After(2 * time.Second):
		}
		if l := localPrefixes(); !slices.Equal(l, local) {
			slog.Info("network changed")
			local = l
			a.bind.NetworkChanged()
		}
		a.mu.Lock()
		n := trust.Announcement{Network: a.id.Network, Time: max(time.Now().UnixMilli(), last.Time+1), ProbeKey: probeKey, Endpoints: a.endpoints(), Entries: uint64(a.log.Len()), Head: a.log.Head()}
		a.mu.Unlock()
		if !force && time.Since(sent) < announceEvery && slices.Equal(n.Endpoints, last.Endpoints) && n.Head == last.Head {
			continue
		}
		s, err := trust.SignAnnouncement(a.id.Key(), n)
		if err != nil {
			return err
		}
		if err := a.client.Announce(ctx, s); err != nil {
			slog.Debug("announcing", "err", err)
			continue
		}
		last, sent = n, time.Now()
	}
}

// kickLoop starts handshakes with peers that have no session, less and less
// often while they stay silent.
func (a *Agent) kickLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-a.kick: // a path appeared
			a.mu.Lock()
			for _, p := range a.peers {
				p.wait = 0
			}
			a.mu.Unlock()
		case <-time.After(time.Second):
		}
		_, stats, err := a.engine.stats()
		if err != nil {
			return err
		}
		a.mu.Lock()
		for id, p := range a.peers {
			st := a.bind.Status(id)
			if time.Since(stats[p.device.WireGuard].Handshake) < sessionLife {
				p.wait = 0
				// A new path is proven by traffic, so provide some.
				if st.Testing && time.Since(p.kicked) > time.Second {
					p.kicked = time.Now()
					a.engine.kick(p.device.WireGuard)
				}
				continue
			}
			if time.Since(p.kicked) < max(p.wait, kickInterval) || !st.Relay && !st.Testing && !st.Direct.IsValid() {
				continue
			}
			p.kicked, p.wait = time.Now(), min(max(p.wait, kickInterval/2)*2, maxKickInterval)
			a.bind.Doubt(id)
			if err := a.engine.kick(p.device.WireGuard); err != nil {
				slog.Warn("starting handshake", "peer", p.device.Name, "err", err)
			}
		}
		a.mu.Unlock()
	}
}
