package node

import (
	"context"
	"errors"
	"fmt"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/flow"
	"github.com/HenryCooper86/knock-knock/internal/path"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/stream"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const (
	// WireGuard sessions expire after 180 seconds without a new handshake.
	sessionLife     = 185 * time.Second
	kickInterval    = 6 * time.Second // just over WireGuard's handshake rate limit
	maxKickInterval = 90 * time.Second
	announceEvery   = time.Minute
	defaultPort     = 41820
	maxRetryBackoff = 30 * time.Second
	changeServer    = 5 * time.Minute    // see api.Client.Next
	rememberAccess  = 7 * 24 * time.Hour // how long withdrawn access affects unknown connections
)

// ErrRevoked means an admin removed this device.
var ErrRevoked = errors.New("this device was removed from the network by an admin")

// Options configures an Agent.
type Options struct {
	Dir       Dir
	Tun       tun.Device
	Port      int              // 0 means the default, falling back to any free port
	Endpoints []netip.AddrPort // extra addresses to announce, such as a port forward
	Router    bool             // forward for routes that an admin assigns to this device
	ExitNode  bool             // forward to the internet for an exit that an admin assigns to this device
	Relay     bool             // carry packets between devices that cannot reach each other, if an admin makes this device a relay
	Exit      string           // name of the exit to send this device's internet traffic through
	Mark      uint32           // put on this program's own packets, which must not enter an exit
	DNS       bool             // use the DNS servers the log names
	Names     bool             // make peers' names resolvable here
	System    System           // nil changes nothing outside the interface
	// A phone's system cannot be asked what follows, so the app says it.
	// Each is nil where the system can be asked.
	Local     func() []netip.Prefix // the addresses of this device's network interfaces
	Resolvers func() []netip.Addr   // the DNS servers this device asks
	Platform  *trust.Report         // the system and its version; the version of knock is filled in
	// NoForwarder means the System answers DNS questions itself, so nothing
	// listens for them here.
	NoForwarder bool
	// allowLoopback lets tests run both ends on one machine.
	allowLoopback bool
	onlyEndpoints bool          // tests: announce nothing else
	noUDP         bool          // tests: start with UDP blocked
	streamTick    time.Duration // tests: how often events are sent on
	report        *trust.Report // tests: say this instead of what the device runs
	mute          bool          // tests: answer no question about forwarding, as a knock from before them
	// tests: runs before the running device writes a file, and can refuse that
	disk func(file string) error
	// tests: addresses this device cannot send to, as if a NAT were in the way
	unreachable func(netip.AddrPort) bool
}

type access struct{ in, out policy.Set }

type peer struct {
	device    trust.Device
	linked    bool // the policy connects us, so WireGuard knows it
	hop       bool // not linked, and a path to it is kept: it is a relay, or this device carries for it
	announced trust.Announcement
	signed    trust.Signed
	kicked    time.Time      // last handshake attempt
	wait      time.Duration  // before the next one
	nets      []netip.Prefix // networks reached through it
	watched   bool           // it leads to a network that others lead to as well, so it is asked whether it forwards
	lead      standing       // what it says, while watched
}

// toldOf is how much of the log this device tells others about, and the last
// entry of that: what is on disk, or what the disk refused. If others heard of
// a change sooner, a power cut could make this device forget it, and then tell
// of it a second time and run its workflows again.
type toldOf struct {
	entries int
	head    trust.Hash
}

// Agent runs an enrolled device.
type Agent struct {
	opt    Options
	id     Identity
	self   trust.Device
	client *api.Client
	engine *engine
	bind   *path.Bind
	filter *filter.Filter
	port   int
	kick   chan struct{}
	system chan struct{}

	left    atomic.Bool // it told the others that it stops forwarding
	routing atomic.Pointer[routing]
	servers atomic.Pointer[[]trust.Server] // listed by an admin, or from the link

	mu        sync.Mutex
	log       *trust.Log
	dirty     bool         // changes not yet enforced
	unsaved   bool         // log changes not yet on disk; only the sync loop uses it
	told      toldOf       // as much of the log as others hear of
	report    trust.Report // what this device says it runs
	refit     bool         // a peer changed what it says it runs, so access may have changed
	expired   bool         // this device has expired and waits to be renewed
	peers     map[trust.Key]*peer
	past      map[trust.Key]access // everything allowed recently, including now
	connected bool
	lastErr   string
	announce  chan struct{}

	// streams sends what this device verified and saw to log systems.
	streams *stream.Runner
	// flows runs this device's workflows on the same events.
	flows *flow.Runner

	// via is the device each network with several is reached through now,
	// by the network's name.
	via map[string]trust.Key

	carrying     bool // this device carries packets for others now
	askedToCarry bool // an admin made it a relay, when last looked

	routeProblems map[string]string // by route name
	exitProblem   string
	dnsProblem    string
	dnsZones      []netif.Zone // in use
}

// NewAgent loads saved state and starts WireGuard. It does not need the server.
func NewAgent(opt Options) (*Agent, error) {
	id, err := opt.Dir.LoadIdentity()
	if missing(err) {
		return nil, errors.New("this device is not enrolled; run 'knk join <link>' first")
	} else if err != nil {
		return nil, err
	}
	l, err := opt.Dir.LoadLog(id.Network)
	if missing(err) {
		return nil, errors.New("enrollment did not finish; run 'knk join <link>' again")
	} else if err != nil {
		return nil, err
	}
	self, ok := l.Device(id.ID())
	if !ok {
		return nil, ErrRevoked
	}
	a := &Agent{opt: opt, id: id, self: self, log: l, report: report(), peers: map[trust.Key]*peer{}, via: map[string]trust.Key{}, past: map[trust.Key]access{}, announce: make(chan struct{}, 1), kick: make(chan struct{}, 1), system: make(chan struct{}, 1)}
	a.told = toldOf{l.Len(), l.Head()}
	a.routing.Store(&routing{})
	a.streams = stream.NewRunner(string(opt.Dir), a)
	a.flows = flow.NewRunner(string(opt.Dir), a)
	if opt.streamTick > 0 {
		a.streams.Tick = opt.streamTick
		a.flows.Tick = opt.streamTick
	}
	if p := opt.Platform; p != nil {
		a.report.System, a.report.Release = p.System, clean(p.Release)
	}
	if opt.report != nil {
		a.report = *opt.report
	}
	since := time.Now().Add(-rememberAccess)
	if err := trust.Walk(id.Network, l.Since(0), func(l *trust.Log, changed time.Time) {
		if self, ok := l.Device(id.ID()); ok && changed.After(since) {
			for _, d := range l.Devices() {
				a.remember(l.Policy(), self, d)
			}
		}
	}); err != nil {
		return nil, err
	}
	if a.client, err = api.NewClient(id.Key(), id.servers()...); err != nil {
		return nil, err
	}
	if err := a.useServers(); err != nil {
		return nil, err
	}
	a.bind = path.New(path.Config{
		Identity: id.Key(), Servers: func() []trust.Server { return *a.servers.Load() }, Allowed: a.dialable(l.Prefix()),
		OnChange: a.announceSoon, OnPath: func() { signal(a.kick) },
	})
	a.bind.DisableUDP(opt.noUDP)
	if opt.mute {
		a.bind.Mute()
	}
	// The filter refuses everything until reconcile gives it the rules.
	a.filter = filter.New(opt.Tun, self.IP)
	port := opt.Port
	if port == 0 {
		port = defaultPort
	}
	if a.engine, err = newEngine(a.filter, a.bind, id.WireGuard, port); err != nil {
		return nil, err
	}
	if opt.Mark != 0 {
		if err := a.engine.dev.IpcSet(fmt.Sprintf("fwmark=%d\n", opt.Mark)); err != nil {
			a.Close()
			return nil, fmt.Errorf("marking WireGuard's packets: %w", err)
		}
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
	// The paths outlive the rest by a moment, so that a device that leads
	// to a network, or carries for others, can still say that it stops.
	paths, stopPaths := context.WithCancel(context.WithoutCancel(ctx))
	pathsDone := make(chan struct{})
	go func() { a.bind.Run(paths); close(pathsDone) }()
	defer func() {
		left := a.left.Swap(false)
		if a.bind.StopCarrying() || left {
			time.Sleep(200 * time.Millisecond)
		}
		stopPaths()
		<-pathsDone
	}()
	for _, loop := range []func(context.Context) error{a.syncLoop, a.announceLoop, a.kickLoop, a.systemLoop, a.clockLoop, a.watchLoop,
		func(ctx context.Context) error { a.streams.Run(ctx); return nil }, func(ctx context.Context) error { a.flows.Run(ctx); return nil }} {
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
	if errors.Is(context.Cause(ctx), ErrRevoked) {
		// The last change this device verified is its own removal. Whoever
		// reads its events should hear that from it, and not only silence.
		last, stop := context.WithTimeout(context.Background(), 10*time.Second)
		a.streams.Flush(last)
		stop()
		last, stop = context.WithTimeout(context.Background(), 10*time.Second)
		a.flows.Flush(last)
		stop()
	}
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// clockCheck is how often a device looks whether time alone has changed what
// is allowed: a device expired or a rule ended. No server is needed for that.
var clockCheck = 10 * time.Second

func (a *Agent) clockLoop(ctx context.Context) error {
	last := time.Now()
	for sleep(ctx, clockCheck) {
		now := time.Now()
		a.mu.Lock()
		// A clock that was set back may bring something back, too.
		if now.Before(last) || a.log.Passed(last, now) {
			if err := a.reconcile(); err != nil {
				a.dirty = true // the sync loop tries again
				slog.Warn("cannot apply an expiry yet", "err", err)
			}
		}
		a.mu.Unlock()
		last = now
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
	since := time.Now()
	for ctx.Err() == nil {
		if time.Since(since) > changeServer {
			a.client.Next()
			since = time.Now()
		}
		a.mu.Lock()
		n := a.log.Len()
		a.mu.Unlock()
		r, err := a.client.Sync(ctx, n, epoch, cursor)
		if err == nil {
			err = a.apply(r)
		}
		// Retry even when the server is unreachable or sent nothing new.
		err = errors.Join(err, a.flush())
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if err = a.follow(ctx, err); err == nil {
				backoff = time.Second
				continue
			}
		}
		a.setServerError(err)
		if err != nil {
			a.client.Next()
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
		a.bind.ServerBack()
	}
	a.lastErr = msg
}

// useServers follows the admin's list of servers. Callers hold a.mu, except
// before the agent runs.
func (a *Agent) useServers() error {
	list := a.log.Servers()
	if len(list) == 0 {
		list = a.id.servers()
	}
	if old := a.servers.Swap(&list); old != nil && slices.Equal(*old, list) {
		return nil
	}
	return a.client.SetServers(list)
}

// apply verifies what the server sent. Valid entries before a bad one are kept.
func (a *Agent) apply(r api.SyncResponse) error {
	a.mu.Lock()
	var bad error
	for _, e := range r.Entries {
		if err := a.log.Append(e); err != nil {
			bad = fmt.Errorf("server sent an invalid %w", err)
			break
		}
		a.dirty, a.unsaved = true, true
	}
	changed := a.unsaved
	err := errors.Join(bad, a.enforce())
	a.mu.Unlock()
	if err := errors.Join(err, a.save()); err != nil {
		return err
	}
	if changed {
		a.announceSoon()
	}
	all, err := a.hearAll(r.Announcements)
	if err != nil || len(all) == 0 {
		return err
	}
	return a.write(fileEndpoints, all)
}

// hearAll records what peers announced. If any of it is new, it returns the
// newest announcement of every peer, to be saved.
func (a *Agent) hearAll(said []trust.Signed) (all []trust.Signed, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	heard := false
	for _, s := range said {
		heard = a.hear(s) || heard
	}
	if a.refit {
		a.refit, a.dirty = false, true
		if err := a.enforce(); err != nil {
			return nil, err
		}
	}
	if !heard {
		return nil, nil
	}
	for _, p := range a.peers {
		if p.signed.Payload != nil {
			all = append(all, p.signed)
		}
	}
	return all, nil
}

// flush enforces and saves log changes. If either fails, the next call retries
// that, so a revocation is not forgotten when the device restarts. Only the
// sync loop calls it.
func (a *Agent) flush() error {
	// Enforce first: a full or slow disk must not delay a revocation.
	a.mu.Lock()
	err := a.enforce()
	a.mu.Unlock()
	return errors.Join(err, a.save())
}

// enforce makes this device do what the log says now. Callers hold a.mu.
func (a *Agent) enforce() error {
	if !a.dirty {
		return nil
	}
	err := errors.Join(a.reconcile(), a.useServers())
	a.dirty = err != nil
	return err
}

// save writes log changes to disk. Callers do not hold a.mu: a disk can take
// long, and nothing else that this device does has to wait for it. Only the
// sync loop calls it, and only that loop adds to the log.
func (a *Agent) save() error {
	if !a.unsaved {
		return nil
	}
	err := a.write(fileLog, a.log.Since(0))
	if err != nil {
		err = fmt.Errorf("cannot save network changes on this device: %w", err)
	}
	a.unsaved = err != nil
	a.mu.Lock()
	defer a.mu.Unlock()
	a.told = toldOf{a.log.Len(), a.log.Head()}
	return err
}

// write replaces one of this device's files. Callers do not hold a.mu.
func (a *Agent) write(file string, v any) error {
	if a.opt.disk != nil {
		if err := a.opt.disk(file); err != nil {
			return err
		}
	}
	return a.opt.Dir.Save(file, v)
}

// reconcile makes the filter and WireGuard's peers match the log. Devices the
// policy does not connect to this one are left out of WireGuard entirely, so
// they cannot even complete a handshake.
func (a *Agent) reconcile() error {
	self, ok := a.log.Device(a.id.ID())
	if !ok {
		a.filter.Set(filter.Rules{})
		for _, p := range a.peers {
			a.unlink(p)
		}
		clear(a.peers)
		a.carryNothing()
		return ErrRevoked
	}
	// An expired device is a stranger until an admin renews it. It keeps
	// following the log so that it learns of the renewal.
	if self.Expired(time.Now()) {
		a.filter.Set(filter.Rules{})
		var errs error
		for _, p := range a.peers {
			errs = errors.Join(errs, a.unlink(p))
		}
		a.carryNothing()
		if !a.expired {
			slog.Warn("this device has expired and is disconnected until an admin renews it", "since", self.Expires)
		}
		a.expired = true
		signal(a.system)
		return errs
	}
	if a.expired {
		slog.Info("this device was renewed")
	}
	a.expired = false
	var errs error
	// Removed devices go first, before another device's rules can apply to
	// their address.
	stuck := map[netip.Addr]bool{}
	for id, p := range a.peers {
		if _, exists := a.log.Device(id); exists {
			continue
		}
		if err := a.unlink(p); err != nil {
			errs = errors.Join(errs, err)
			stuck[p.device.IP] = true
			continue
		}
		slog.Info("peer removed", "name", p.device.Name)
		delete(a.peers, id)
	}
	rules := map[netip.Addr]filter.Peer{}
	current := a.log.Devices()
	for _, d := range current {
		if d.Identity != self.Identity && !stuck[d.IP] {
			now := a.remember(a.log.Policy(), self, d)
			was := a.past[d.Identity]
			// Unconnected devices stay in the filter so refusals can name them.
			rules[d.IP] = filter.Peer{ID: d.Identity, Name: d.Name, In: now.in, Out: now.out, WasIn: was.in, WasOut: was.out}
		}
	}
	a.repick(time.Now())
	routes := a.routeAccess(self, stuck)
	a.filter.Set(filter.Rules{Peers: rules, Routes: routes.rules})
	defer signal(a.system)
	needed := func(d trust.Device) bool {
		r := rules[d.IP]
		return !r.In.Empty() || !r.Out.Empty() || routes.peers[d.Identity]
	}

	for id, p := range a.peers {
		if _, exists := a.log.Device(id); !exists || !p.linked {
			continue
		}
		if !needed(p.device) {
			if err := a.unlink(p); err != nil {
				errs = errors.Join(errs, err)
				continue
			}
			slog.Info("peer disconnected by policy", "name", p.device.Name)
		}
	}
	for _, d := range current {
		if d.Identity == self.Identity {
			continue
		}
		p := a.peers[d.Identity]
		if p == nil {
			p = &peer{device: d}
			a.peers[d.Identity] = p
		}
		p.device = d // groups may have changed
		nets := routes.nets[d.Identity]
		if !needed(d) || p.linked && slices.Equal(p.nets, nets) {
			continue
		}
		if err := a.engine.add(d.WireGuard, d.IP, nets, a.bind.AddPeer(d.Identity, d.IP)); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		p.nets = nets
		if p.linked {
			continue
		}
		p.linked, p.wait = true, 0
		if p.signed.Payload != nil {
			a.bind.SetCandidates(d.Identity, p.announced.ProbeKey, p.announced.Endpoints)
		}
		slog.Info("peer connected by policy", "name", d.Name, "ip", d.IP)
	}
	a.carry(self)
	a.watch(routes.watch, time.Now())
	return errs
}

// said returns what a device says it runs: this one, or a peer by its last
// announcement. A peer that has announced nothing has said nothing.
func (a *Agent) said(d trust.Device) trust.Report {
	if d.Identity == a.id.ID() {
		return a.report
	}
	if p := a.peers[d.Identity]; p != nil {
		return p.announced.Report
	}
	return trust.Report{}
}

// open returns what from may open on a target: what the rules allow, or
// nothing while from does not meet a requirement for it.
func (a *Agent) open(p *trust.Policy, from trust.Device, to policy.Target) policy.Set {
	if !policy.Fit(p, from, a.said(from)) {
		return policy.Set{}
	}
	return policy.To(p, from, to)
}

// remember returns what a policy allows between this device and d, and adds it
// to what was allowed recently.
func (a *Agent) remember(p *trust.Policy, self, d trust.Device) access {
	now := access{in: a.open(p, d, policy.Target{Device: self}), out: a.open(p, self, policy.Target{Device: d})}
	was := a.past[d.Identity]
	a.past[d.Identity] = access{was.in.Union(now.in), was.out.Union(now.out)}
	return now
}

// unlink takes a peer out of WireGuard and forgets the paths to it. One that
// this device still sends through, or carries for, gets its path back from
// carry, without WireGuard.
func (a *Agent) unlink(p *peer) error {
	if !p.linked && !p.hop {
		return nil
	}
	if p.linked {
		if err := a.engine.remove(p.device.WireGuard); err != nil {
			return err
		}
	}
	a.bind.RemovePeer(p.device.Identity)
	p.linked, p.watched, p.hop = false, false, false
	return nil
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
	// What it may open can depend on what it says it runs.
	a.refit = a.refit || ann.Report != p.announced.Report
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
			(a.opt.unreachable == nil || !a.opt.unreachable(ep)) &&
			!overlay.Contains(ip) && !a.routing.Load().tunneled(ip) // would route the tunnel through itself
	}
}

// localPrefixes are the addresses of this device's network interfaces, with
// the networks they are in.
func (a *Agent) localPrefixes() (out []netip.Prefix) {
	if a.opt.Local != nil {
		return slices.DeleteFunc(a.opt.Local(), func(p netip.Prefix) bool { return !p.Addr().IsGlobalUnicast() })
	}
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
	for _, p := range a.localPrefixes() {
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
	local := a.localPrefixes()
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
		if l := a.localPrefixes(); !slices.Equal(l, local) {
			slog.Info("network changed")
			local = l
			a.bind.NetworkChanged()
			signal(a.system)
		}
		a.mu.Lock()
		n := trust.Announcement{Network: a.id.Network, Time: max(time.Now().UnixMilli(), last.Time+1), ProbeKey: probeKey, Endpoints: a.endpoints(), Entries: uint64(a.told.entries), Head: a.told.head, Report: a.report}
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
			if !p.linked {
				continue
			}
			st := a.bind.Status(id)
			// One that this device waits to hear from is asked more often
			// than WireGuard would try by itself.
			if p.watched && p.lead.old && !p.lead.up && time.Since(p.kicked) > kickInterval {
				p.wait = 0
			}
			if time.Since(stats[p.device.WireGuard].Handshake) < sessionLife {
				p.wait = 0
				// A new path is proven by traffic, so provide some.
				if st.Testing && time.Since(p.kicked) > time.Second {
					p.kicked = time.Now()
					a.engine.kick(p.device.WireGuard)
				}
				continue
			}
			if time.Since(p.kicked) < max(p.wait, kickInterval) || !st.Relay && !st.Testing && !st.Direct.IsValid() && st.Through == (trust.Key{}) {
				continue
			}
			p.kicked, p.wait = time.Now(), min(max(p.wait, kickInterval/2)*2, maxKickInterval)
			a.bind.Doubt(id)
			if err := a.engine.kick(p.device.WireGuard); err != nil {
				slog.Warn("starting handshake", "peer", p.device.Name, "err", err)
			}
		}
		// Which device a network is reached through follows what they say.
		now := time.Now()
		a.listen(func(p *peer) bool { return now.Sub(stats[p.device.WireGuard].Handshake) < sessionLife }, now)
		if a.repick(now) {
			if err := a.reconcile(); err != nil {
				a.dirty = true // the sync loop tries again
				slog.Warn("cannot move a network to another device yet", "err", err)
			}
		}
		a.mu.Unlock()
	}
}
