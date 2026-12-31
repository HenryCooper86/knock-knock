package path

import (
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A device that an admin made a relay carries packets between two devices
// that both reach it and cannot reach each other. The packets are WireGuard's
// or probes, sealed between those two already; each hop seals them once more,
// so that a relay carries only for devices it knows, and a device takes only
// what a relay it knows passed on.
//
//	magic[4] | sender identity[32] | nonce[24] | sealed(way[1] | other[32] | packet)
//
// To the relay, way is toward and other is where the packet should go. From
// the relay, way is onward and other is where it came from. What leaves the
// relay is as long as what came in, so it amplifies nothing.
const (
	carryMagic = "KNK2"
	carryHead  = 4 + 32 + chacha20poly1305.NonceSizeX
	// CarryOverhead is what a hop through a relay adds to a packet.
	CarryOverhead = carryHead + 1 + 32 + chacha20poly1305.Overhead

	toward byte = 1
	onward byte = 2
)

// wrap seals pkt for the hop to or from a relay.
func (s *sealer) wrap(way byte, other trust.Key, pkt []byte) []byte {
	n := 1 + 32 + len(pkt)
	b := make([]byte, carryHead+n, CarryOverhead+len(pkt))
	copy(b, carryMagic)
	copy(b[4:], s.self[:])
	rand.Read(b[36:carryHead])
	b[carryHead] = way
	copy(b[carryHead+1:], other[:])
	copy(b[carryHead+33:], pkt)
	return s.pass.Seal(b[:carryHead], b[36:carryHead], b[carryHead:], b[:36])
}

// unwrap opens what wrap made, in place: pkt is part of b.
func (s *sealer) unwrap(b []byte) (way byte, other trust.Key, pkt []byte, ok bool) {
	p, err := s.take.Open(b[carryHead:carryHead], b[36:carryHead], b[carryHead:], b[:36])
	if err != nil || len(p) < 33 {
		return 0, other, nil, false
	}
	return p[0], trust.Key(p[1:33]), p[33:], true
}

// carrySender returns the claimed sender if b is shaped like a carried packet.
func carrySender(b []byte) (k trust.Key, ok bool) {
	if len(b) < CarryOverhead || string(b[:4]) != carryMagic {
		return k, false
	}
	return trust.Key(b[4:36]), true
}

// source is where packets arrive from: an address, or a peer by way of a relay.
type source struct {
	addr      netip.AddrPort
	via, peer trust.Key
}

// Relaying says whether this device carries packets for others. An admin has
// to have made it a relay, and whoever runs it has to have agreed.
func (b *Bind) Relaying(on bool) { b.relaying.Store(on) }

// SetRelays names the devices that may carry packets for this one.
func (b *Bind) SetRelays(ids []trust.Key) {
	b.mu.Lock()
	defer b.mu.Unlock()
	more := false
	for _, id := range ids {
		more = more || !b.relays[id]
	}
	clear(b.relays)
	for _, id := range ids {
		b.relays[id] = true
	}
	for _, p := range b.peers {
		p.relay.Store(b.relays[p.id])
		b.prune(p)
		// A new relay is a new way to every peer there is no path to, and
		// worth trying now rather than after a backoff.
		if more && p.best == nil {
			p.attempt, p.nextRound = 0, time.Time{}
		}
	}
}

// StopCarrying tells the devices this one carries for that it stops, and
// reports whether there was anything to tell. Like Leave it is a courtesy,
// for a relay that is shut down or restarted: without it they find out by
// the silence, some seconds later.
func (b *Bind) StopCarrying() bool {
	if !b.relaying.Swap(false) {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var id txID
	binary.BigEndian.PutUint64(id[:], uint64(time.Now().UnixMilli()))
	told := false
	for _, p := range b.peers {
		if r := p.route.Load(); p.seal != nil && r.direct != nil && r.direct.via == nil {
			b.out(p, r.direct, p.seal.seal(bye, id, receipt{}))
			told = true
		}
	}
	return told
}

// gone is for a relay that said it stops: nothing is sent through it from
// now on, and other ways are looked for at once. If it is back, the next
// round finds it. Callers hold b.mu.
func (b *Bind) gone(v *peer) {
	for _, o := range b.peers {
		if f := o.fallback; f != nil && f.via == v {
			o.fallback = nil
			if c := o.best; c != nil {
				o.route.Store(&route{direct: c, relay: true})
			}
		}
		if c := o.best; c != nil && c.via == v {
			slog.Info("the relay stopped", "peer", o.ip, "relay", v.ip)
			o.best, o.attempt, o.nextRound = nil, 0, time.Time{}
			o.route.Store(&route{relay: true})
			// The servers carry from here. If the connection to them is
			// waiting to retry, it is needed now.
			b.relay.Hurry()
		}
	}
}

// PathOnly says that WireGuard has no session with a peer: it is here to
// carry, or to be carried for. A passive one is only carried for: it comes to
// this device, which does not go looking for it.
func (b *Bind) PathOnly(id trust.Key, on, passive bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[id]; p != nil {
		p.bare, p.passive = on, on && passive
		if p.passive {
			b.prune(p)
		}
	}
}

// reindex copies the peers for those who read them without the lock.
// Callers hold b.mu.
func (b *Bind) reindex() {
	m := make(map[trust.Key]*peer, len(b.peers))
	for id, p := range b.peers {
		m[id] = p
	}
	b.index.Store(&m)
}

// prove records where p has answered a ping. Callers hold b.mu.
func (p *peer) prove() {
	var at []netip.AddrPort
	for _, c := range p.cands {
		if c.via == nil && !c.lastPong.IsZero() {
			at = append(at, c.addr)
		}
	}
	if old := p.proved.Load(); old == nil || !slices.Equal(*old, at) {
		p.proved.Store(&at)
	}
}

func (p *peer) answeredFrom(a netip.AddrPort) bool {
	at := p.proved.Load()
	return at != nil && slices.Contains(*at, a)
}

// Carrying returns how many devices this one has carried packets for lately,
// and how many packets it has carried since it started.
func (b *Bind) Carrying() (devices int, packets uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now().UnixNano()
	for _, p := range b.peers {
		if at := p.carries.Load(); at != 0 && now-at < int64(activeFor) {
			devices++
		}
	}
	return devices, b.carriedN.Load()
}

// usable reports whether a relay can be sent through now: it is a peer with
// a direct path of its own. Callers hold b.mu.
func (b *Bind) usable(v *peer) bool {
	if v == nil || b.peers[v.id] != v || !b.relays[v.id] || v.carry.Load() == nil {
		return false
	}
	r := v.route.Load()
	return r.direct != nil && r.direct.via == nil
}

// prune drops p's paths through devices that are relays no longer. Callers hold b.mu.
func (b *Bind) prune(p *peer) {
	gone := func(c *candidate) bool {
		return c.via != nil && (p.passive || !b.relays[c.via.id] || b.peers[c.via.id] != c.via || c.via == p)
	}
	if f := p.fallback; f != nil && gone(f) {
		p.fallback = nil
		if c := p.best; c != nil && !gone(c) {
			p.route.Store(&route{direct: c, relay: true})
		}
	}
	if p.best != nil && gone(p.best) {
		p.best, p.attempt, p.nextRound = nil, 0, time.Time{}
		p.route.Store(&route{relay: true})
	}
	p.cands = slices.DeleteFunc(p.cands, gone)
}

// through gives p a path to try through every relay. Callers hold b.mu.
func (b *Bind) through(p *peer) {
	b.prune(p)
	if p.passive {
		return
	}
	for id := range b.relays {
		v := b.peers[id]
		if v == nil || v == p || findVia(p.cands, v) != nil {
			continue
		}
		p.cands = append(p.cands, &candidate{via: v})
	}
}

// offer tries a relay that can just now be reached for every peer there is
// no path to, without waiting for that peer's next round. Callers hold b.mu.
func (b *Bind) offer(v *peer, now time.Time) {
	for _, o := range b.peers {
		if o == v || o.passive || o.best != nil || o.seal == nil {
			continue
		}
		b.through(o)
		if c := findVia(o.cands, v); c != nil && now.Sub(c.lastPing) > tickEvery {
			b.ping(o, c, now)
		}
	}
}

func findVia(cs []*candidate, v *peer) *candidate {
	for _, c := range cs {
		if c.via == v {
			return c
		}
	}
	return nil
}

// out sends a probe to p along one path.
func (b *Bind) out(p *peer, c *candidate, pkt []byte) {
	if c.via != nil {
		b.forward(c.via, p.id, pkt)
		return
	}
	b.sendUDP(pkt, c.ep)
}

// forward hands pkt to a relay for to, and reports whether it could.
func (b *Bind) forward(v *peer, to trust.Key, pkt []byte) bool {
	s, r := v.carry.Load(), v.route.Load()
	if s == nil || r.direct == nil || r.direct.via != nil {
		return false
	}
	return b.sendUDP(s.wrap(toward, to, pkt), r.direct.ep) == nil
}

// carried handles a packet that came wrapped, from an address. As a relay it
// passes the packet on. Otherwise the packet is for this device: a probe is
// dealt with here, and a WireGuard packet is returned with the peer it is from.
// It runs for every such packet, and takes no lock for WireGuard's.
func (b *Bind) carried(pkt []byte, sender trust.Key, from netip.AddrPort) ([]byte, *peer) {
	peers := *b.index.Load()
	p := peers[sender]
	if p == nil {
		return nil, nil
	}
	// Only from where the sender has answered a challenge, so that what was
	// recorded cannot be sent again from somewhere else.
	s := p.carry.Load()
	if s == nil || !p.answeredFrom(from) {
		return nil, nil
	}
	way, other, inner, ok := s.unwrap(pkt)
	if !ok || other == sender {
		return nil, nil
	}
	o := peers[other]
	if o == nil {
		return nil, nil
	}
	now := time.Now()
	relay := p.relay.Load()
	switch way {
	case toward:
		if !b.relaying.Load() {
			return nil, nil
		}
		// Only along a path that the other device has itself answered on.
		if b.forwardOn(o, sender, inner) {
			p.carries.Store(now.UnixNano())
			b.carriedN.Add(1)
		}
	case onward:
		if !relay {
			return nil, nil // an admin did not make the sender a relay
		}
		if claimed, ok := probeSender(inner); ok {
			if claimed == other {
				b.onProbe(inner, other, netip.AddrPort{}, p)
			}
			return nil, nil
		}
		if isData(inner) {
			b.recvMu.RLock()
			r := b.recv[source{via: sender, peer: other}]
			b.recvMu.RUnlock()
			if r != nil {
				r.note(inner, now)
			}
		}
		return inner, o
	}
	return nil, nil
}

// forwardOn passes a packet from one device on to another, as a relay.
func (b *Bind) forwardOn(to *peer, from trust.Key, pkt []byte) bool {
	s, r := to.carry.Load(), to.route.Load()
	if s == nil || r.direct == nil || r.direct.via != nil {
		return false
	}
	return b.sendUDP(s.wrap(onward, from, pkt), r.direct.ep) == nil
}
