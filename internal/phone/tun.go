// Package phone runs a device on a system that hands an app one tunnel and
// little else: no routing table to change and no hosts file to write. Android
// and iOS are such systems. Android has no DNS settings per domain either;
// iOS has, and System.PerDomain uses them.
//
// The app builds the tunnel when it is told what must lead into it, and builds
// it again when that changes. The device's own DNS questions are sent into the
// tunnel and answered here, which is how other devices' names work.
package phone

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/dns"
	"github.com/HenryCooper86/knock-knock/internal/netif"
)

const (
	// room is kept free in front of a packet, for devices that put a header there.
	room = 16
	// maxBusy is how many questions wait for other servers at a time.
	maxBusy = 128
	ipv4UDP = 28 // bytes of header before a UDP payload
)

// Tun is the tunnel as WireGuard sees it. The device under it is replaced
// each time the app builds the tunnel again; until the first one is there,
// reading waits. Questions to the DNS address are answered and not passed on.
type Tun struct {
	self, dns netip.Addr
	res       *dns.Resolver
	events    chan tun.Event
	busy      chan struct{}

	mu     sync.Mutex
	wake   *sync.Cond
	cur    tun.Device
	closed bool
}

func newTun(self, dnsAddr netip.Addr, res *dns.Resolver) *Tun {
	t := &Tun{self: self, dns: dnsAddr, res: res, events: make(chan tun.Event, 1), busy: make(chan struct{}, maxBusy)}
	t.wake = sync.NewCond(&t.mu)
	t.events <- tun.EventUp
	return t
}

// Swap puts d in use and closes the device before it.
func (t *Tun) Swap(d tun.Device) {
	t.mu.Lock()
	old := t.cur
	if t.closed {
		old = d
	} else {
		t.cur = d
	}
	t.wake.Broadcast()
	t.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

// built reports whether the app has built a tunnel yet.
func (t *Tun) built() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur != nil
}

// device waits for a device to read from.
func (t *Tun) device() (tun.Device, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for t.cur == nil && !t.closed {
		t.wake.Wait()
	}
	if t.closed {
		return nil, os.ErrClosed
	}
	return t.cur, nil
}

func (t *Tun) current() (tun.Device, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur, t.closed
}

// Read returns one packet that the system sent into the tunnel.
func (t *Tun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		d, err := t.device()
		if err != nil {
			return 0, err
		}
		n, err := d.Read(bufs[:1], sizes[:1], offset)
		if err != nil {
			if now, closed := t.current(); closed {
				return 0, os.ErrClosed
			} else if now != d {
				continue // the app built the tunnel again
			}
			return 0, err
		}
		if n == 0 || sizes[0] == 0 || t.question(bufs[0][offset:offset+sizes[0]]) {
			continue
		}
		return 1, nil
	}
}

// Write hands packets from peers to the system. One that arrives while the
// tunnel is being built again is lost, as on any network.
func (t *Tun) Write(bufs [][]byte, offset int) (int, error) {
	d, closed := t.current()
	if closed {
		return 0, os.ErrClosed
	}
	if d == nil {
		return len(bufs), nil
	}
	n, err := d.Write(bufs, offset)
	if err != nil {
		if now, closed := t.current(); !closed && now != d {
			return len(bufs), nil
		}
	}
	return n, err
}

func (t *Tun) File() *os.File           { return nil }
func (t *Tun) MTU() (int, error)        { return netif.MTU, nil }
func (t *Tun) Name() (string, error)    { return "knock", nil }
func (t *Tun) Events() <-chan tun.Event { return t.events }
func (t *Tun) BatchSize() int           { return 1 }

func (t *Tun) Close() error {
	t.mu.Lock()
	d := t.cur
	was := t.closed
	t.cur, t.closed = nil, true
	t.wake.Broadcast()
	t.mu.Unlock()
	if !was {
		close(t.events)
	}
	if d != nil {
		return d.Close()
	}
	return nil
}

// question takes a packet for the DNS address out of the tunnel's traffic
// and reports whether it was one. Only this device's own questions over UDP
// are answered; anything else sent there is dropped.
func (t *Tun) question(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || netip.AddrFrom4([4]byte(pkt[16:20])) != t.dns {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	fragment := binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0
	if ihl < 20 || total > len(pkt) || total < ihl+8 || fragment || pkt[9] != 17 || netip.AddrFrom4([4]byte(pkt[12:16])) != t.self {
		return true
	}
	udp := pkt[ihl:total]
	if binary.BigEndian.Uint16(udp[2:]) != 53 || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) {
		return true
	}
	from := binary.BigEndian.Uint16(udp)
	msg := append([]byte(nil), udp[8:]...)
	select {
	case t.busy <- struct{}{}:
	default:
		return true // the asker tries again
	}
	go func() {
		defer func() { <-t.busy }()
		out := t.res.Answer(msg)
		if len(out) > netif.MTU-ipv4UDP {
			out = truncated(msg)
		}
		if out == nil {
			return
		}
		if d, _ := t.current(); d != nil {
			d.Write([][]byte{datagram(t.dns, t.self, 53, from, out)}, room)
		}
	}()
	return true
}

// truncated answers that the real answer does not fit, so that the asker
// knows it got none. It cannot ask again over TCP: nothing here answers that.
func truncated(msg []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, Truncated: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true})
	if b.StartQuestions() != nil || b.Question(q) != nil {
		return nil
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// datagram builds an IPv4 UDP packet, with room in front of it.
func datagram(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	buf := make([]byte, room+ipv4UDP+len(payload))
	ip := buf[room:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(ipv4UDP+len(payload)))
	ip[8] = 64
	ip[9] = 17
	s, d := src.As4(), dst.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], ^sum(0, ip[:20]))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp, sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	copy(udp[8:], payload)
	// The checksum also covers both addresses, the protocol and the length.
	pseudo := uint32(sum(0, ip[12:20])) + 17 + uint32(len(udp))
	c := ^sum(pseudo, udp)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], c)
	return buf
}

// sum is the Internet checksum of b before it is inverted, carried on from start.
func sum(start uint32, b []byte) uint16 {
	s := start
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
