// Package filter enforces access rules on packets between WireGuard and the
// operating system. The receiving device always decides, so a peer running
// modified software gains nothing.
package filter

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
)

const (
	tcpLife   = 5 * 24 * time.Hour
	udpLife   = 3 * time.Minute
	icmpLife  = 30 * time.Second
	fragLife  = 15 * time.Second
	maxFlows  = 8192 // per peer
	maxFrags  = 1024 // per peer
	maxBlocks = 100  // distinct blocked connections remembered
)

const (
	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17
)

// Peer is what each side may open on the other.
type Peer struct {
	ID   trust.Key
	Name string
	In   policy.Set // the peer may open these here
	Out  policy.Set // this device may open these there

	// WasIn and WasOut also include what was allowed recently. They settle who
	// opened a TCP connection that is not in the table, for example after a
	// restart: if it may be one whose access was withdrawn, it is refused.
	WasIn, WasOut policy.Set
}

// opener is the side that started a connection. Only its permission counts, for
// packets in both directions.
type opener bool

const (
	ours   opener = true
	theirs opener = false
)

type flow struct {
	proto        byte
	local, other uint16
}

// echo is a ping. Both sides may use the same ID at once, so the opener is part
// of the key.
type echo struct {
	by opener
	id uint16
}

type fragment struct {
	in    bool
	proto byte
	id    uint16
}

type peer struct {
	Peer
	*state
}

// state survives policy changes. Flows are checked against the current rules on
// every packet, so nothing has to be cleared when access is withdrawn.
type state struct {
	mu    sync.Mutex
	flows *table[flow, opener]
	pings *table[echo, struct{}]
	frags *table[fragment, struct{}]
}

func newState() *state {
	return &state{
		flows: newTable[flow, opener](maxFlows),
		pings: newTable[echo, struct{}](maxFlows),
		frags: newTable[fragment, struct{}](maxFrags),
	}
}

// Block is a kind of traffic that was refused.
type Block struct {
	Inbound bool      `json:"inbound"`
	Peer    string    `json:"peer"`
	Service string    `json:"service"`
	Count   int       `json:"count"`
	Last    time.Time `json:"last"`
}

type blockKey struct {
	in      bool
	peer    string
	service string
}

// Filter wraps a TUN device.
type Filter struct {
	tun.Device
	self  netip.Addr
	peers atomic.Pointer[map[netip.Addr]*peer]

	mu     sync.Mutex
	blocks map[blockKey]*Block
}

// New wraps dev. Everything is refused until Set is called.
func New(dev tun.Device, self netip.Addr) *Filter {
	f := &Filter{Device: dev, self: self, blocks: map[blockKey]*Block{}}
	f.peers.Store(&map[netip.Addr]*peer{})
	return f
}

// Set replaces the rules. It affects connections that are already open.
func (f *Filter) Set(peers map[netip.Addr]Peer) {
	old := *f.peers.Load()
	m := make(map[netip.Addr]*peer, len(peers))
	for ip, p := range peers {
		st := newState()
		if o := old[ip]; o != nil && o.ID == p.ID {
			st = o.state
		}
		m[ip] = &peer{p, st}
	}
	f.peers.Store(&m)
}

// Blocks returns recently refused traffic, newest first.
func (f *Filter) Blocks() []Block {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Block, 0, len(f.blocks))
	for _, b := range f.blocks {
		out = append(out, *b)
	}
	slices.SortFunc(out, func(a, b Block) int { return b.Last.Compare(a.Last) })
	return out
}

// Read passes on packets from the operating system that may be sent.
func (f *Filter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := f.Device.Read(bufs, sizes, offset)
	now := time.Now()
	for i := range n {
		if sizes[i] > 0 && !f.allow(bufs[i][offset:offset+sizes[i]], false, now) {
			sizes[i] = 0 // WireGuard skips empty packets
		}
	}
	return n, err
}

// Write passes on packets from peers that may be received.
func (f *Filter) Write(bufs [][]byte, offset int) (int, error) {
	now := time.Now()
	ok := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if len(b) > offset && f.allow(b[offset:], true, now) {
			ok = append(ok, b)
		}
	}
	if len(ok) > 0 {
		if n, err := f.Device.Write(ok, offset); err != nil {
			return n, err
		}
	}
	return len(bufs), nil
}

// allow decides one IPv4 packet. in means it came from a peer.
func (f *Filter) allow(b []byte, in bool, now time.Time) bool {
	if len(b) < 20 || b[0]>>4 != 4 {
		return false // the overlay has no IPv6 addresses
	}
	hl := int(b[0]&15) * 4
	total := int(binary.BigEndian.Uint16(b[2:]))
	if hl < 20 || total < hl || total > len(b) {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(b[12:])), netip.AddrFrom4([4]byte(b[16:]))
	self, other := src, dst
	if in {
		self, other = dst, src
	}
	if self != f.self {
		return false
	}
	p := (*f.peers.Load())[other]
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	proto := b[9]
	body := b[hl:total]
	id := binary.BigEndian.Uint16(b[4:])
	frag := binary.BigEndian.Uint16(b[6:])
	first, more := frag&0x1fff == 0, frag&0x2000 != 0
	if !first {
		// Later fragments have no ports, so they follow the first one's verdict.
		// They may not reach back into its headers and rewrite the ports.
		_, known := p.frags.get(fragment{in, proto, id}, now)
		return known && int(frag&0x1fff)*8 >= 24
	}
	ok, service := p.verdict(proto, body, in, src, dst, now)
	if !ok {
		f.block(in, p.Name, service, now)
	} else if more {
		if len(body) < 24 {
			return false // too short to hold all the headers just checked
		}
		p.frags.put(fragment{in, proto, id}, struct{}{}, now.Add(fragLife))
	}
	return ok
}

// verdict decides an unfragmented packet or first fragment. Callers hold p.mu.
func (p *peer) verdict(proto byte, b []byte, in bool, src, dst netip.Addr, now time.Time) (ok bool, service string) {
	sender, receiver := ours, theirs
	open, reply := &p.Out, &p.In // what the sender, and the receiver, may open
	wasOpen, wasReply := &p.WasOut, &p.WasIn
	if in {
		sender, receiver = theirs, ours
		open, reply = &p.In, &p.Out
		wasOpen, wasReply = &p.WasIn, &p.WasOut
	}
	switch proto {
	case protoTCP, protoUDP:
		size, name, life := 20, "tcp", tcpLife
		mayOpen, mayReply := open.TCP, reply.TCP
		if proto == protoUDP {
			size, name, life = 8, "udp", udpLife
			mayOpen, mayReply = open.UDP, reply.UDP
		}
		if len(b) < size {
			return false, name
		}
		sport, dport := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
		k := flow{proto, sport, dport}
		if in {
			k = flow{proto, dport, sport}
		}
		const syn, ack = 0x02, 0x10
		starts := proto == protoTCP && b[13]&(syn|ack) == syn
		by, known := p.flows.get(k, now)
		switch {
		case starts || !known && proto == protoUDP:
			// A refused SYN must not change who opened an existing connection.
			if ok = mayOpen(dport); ok {
				p.flows.put(k, sender, now.Add(life))
			}
		case !known:
			// A TCP connection already in progress. While both sides may have
			// opened it, it is allowed but not recorded, because guessing wrong
			// would matter once either side's access is withdrawn.
			bySender, byReceiver := mayOpen(dport), mayReply(sport)
			switch {
			case bySender && byReceiver:
				ok = true
			case bySender && !wasReply.TCP(sport):
				ok = true
				p.flows.put(k, sender, now.Add(life))
			case byReceiver && !wasOpen.TCP(dport):
				ok = true
				p.flows.put(k, receiver, now.Add(life))
			}
		case by == sender:
			// Refused TCP packets also renew the entry, or a connection whose
			// access was withdrawn could later pass for one the other side opened.
			ok = mayOpen(dport)
			if ok || proto == protoTCP {
				p.flows.put(k, by, now.Add(life))
			}
		default:
			ok = mayReply(sport)
			// UDP replies do not renew, so a peer cannot hold a port open.
			if proto == protoTCP {
				p.flows.put(k, by, now.Add(life))
			}
		}
		if ok {
			return true, ""
		}
		return false, name + "/" + itoa(dport)
	case protoICMP:
		if len(b) < 8 {
			return false, "icmp"
		}
		id := binary.BigEndian.Uint16(b[4:])
		switch b[0] {
		case 8: // echo request
			if open.ICMP() {
				p.pings.put(echo{sender, id}, struct{}{}, now.Add(icmpLife))
				return true, ""
			}
		case 0: // echo reply
			if _, asked := p.pings.get(echo{receiver, id}, now); asked && reply.ICMP() {
				return true, ""
			}
		case 3, 11, 12:
			// Errors, needed for path MTU. The quoted packet must be one the
			// receiver sent to this sender, or a peer could disturb connections
			// to other devices.
			if q := b[8:]; len(q) >= 20 && q[0]>>4 == 4 && netip.AddrFrom4([4]byte(q[12:])) == dst && netip.AddrFrom4([4]byte(q[16:])) == src &&
				(!open.Empty() || !reply.Empty()) {
				return true, ""
			}
		default:
			if open.Any() {
				return true, ""
			}
		}
		return false, "icmp"
	}
	// Replies cannot be told apart from new connections here, so these need a
	// rule in each direction.
	return open.Any(), "protocol " + itoa(uint16(proto))
}

func (f *Filter) block(in bool, name, service string, now time.Time) {
	k := blockKey{in, name, service}
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.blocks[k]
	if b == nil {
		if len(f.blocks) >= maxBlocks {
			var oldest blockKey
			var at time.Time
			for x, y := range f.blocks {
				if at.IsZero() || y.Last.Before(at) {
					oldest, at = x, y.Last
				}
			}
			delete(f.blocks, oldest)
		}
		b = &Block{Inbound: in, Peer: name, Service: service}
		f.blocks[k] = b
	}
	b.Count++
	b.Last = now
}

func itoa(n uint16) string {
	var b [5]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		if n /= 10; n == 0 {
			return string(b[i:])
		}
	}
}
