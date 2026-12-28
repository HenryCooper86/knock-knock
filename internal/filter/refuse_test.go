package filter

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

// valid reports whether the checksums of an IPv4 packet are right, of the
// header and of what it carries.
func valid(t *testing.T, pkt []byte) {
	t.Helper()
	if len(pkt) < 20 || pkt[0] != 0x45 || int(binary.BigEndian.Uint16(pkt[2:])) != len(pkt) {
		t.Fatalf("not a whole IPv4 packet: % x", pkt)
	}
	if checksum(0, pkt[:20]) != 0xffff {
		t.Errorf("the header's checksum is wrong")
	}
	body := pkt[20:]
	switch pkt[9] {
	case protoTCP:
		pseudo := uint32(checksum(0, pkt[12:20])) + protoTCP + uint32(len(body))
		if checksum(pseudo, body) != 0xffff {
			t.Errorf("the TCP checksum is wrong")
		}
	case protoICMP:
		if checksum(0, body) != 0xffff {
			t.Errorf("the ICMP checksum is wrong")
		}
	}
}

func from(pkt []byte) (src, dst netip.Addr) {
	return netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
}

// segment is a TCP packet whose header says how long it is, which the ones
// from tcp do not: the rules never needed it.
func segment(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	pkt := tcp(src, dst, sport, dport, flags)
	pkt[20+12] = 6 << 4
	return pkt
}

func TestAConnectionThatMayNotOpenIsReset(t *testing.T) {
	// A program here tries to connect: the answer is what a closed port sends.
	pkt := segment(me, nas, 40000, 22, syn)
	binary.BigEndian.PutUint32(pkt[20+4:], 1000)
	out := refusal(pkt, me, 16)
	if out == nil {
		t.Fatal("no answer")
	}
	out = out[16:]
	valid(t, out)
	if src, dst := from(out); src != nas || dst != me || out[9] != protoTCP {
		t.Fatalf("from %v to %v, protocol %d", src, dst, out[9])
	}
	seg := out[20:]
	if binary.BigEndian.Uint16(seg) != 22 || binary.BigEndian.Uint16(seg[2:]) != 40000 {
		t.Errorf("ports % x", seg[:4])
	}
	if seg[13] != tcpRST|tcpACK || binary.BigEndian.Uint32(seg[8:]) != 1001 || binary.BigEndian.Uint32(seg[4:]) != 0 {
		t.Errorf("flags %#x, acknowledges %d", seg[13], binary.BigEndian.Uint32(seg[8:]))
	}

	// Later in a connection, the reset stands where the other side's next
	// byte was expected.
	pkt = segment(me, nas, 40000, 22, ack)
	binary.BigEndian.PutUint32(pkt[20+8:], 777)
	out = refusal(pkt, me, 0)
	valid(t, out)
	if seg := out[20:]; seg[13] != tcpRST || binary.BigEndian.Uint32(seg[4:]) != 777 {
		t.Errorf("flags %#x, sequence %d", seg[13], binary.BigEndian.Uint32(seg[4:]))
	}
}

func TestOtherTrafficIsToldItIsProhibited(t *testing.T) {
	for name, pkt := range map[string][]byte{"udp": udp(me, nas, 5000, 53), "ping": icmp(me, nas, icmpEcho, 7), "another protocol": ip(me, nas, 47, make([]byte, 12))} {
		out := refusal(pkt, me, 4)
		if out == nil {
			t.Fatalf("%s: no answer", name)
		}
		out = out[4:]
		valid(t, out)
		msg := out[20:]
		if src, dst := from(out); src != nas || dst != me || out[9] != protoICMP || msg[0] != icmpUnreachable || msg[1] != icmpProhibited {
			t.Errorf("%s: from %v to %v, protocol %d, message %d/%d", name, src, dst, out[9], msg[0], msg[1])
		}
		// It quotes the packet's header and the next eight bytes.
		if string(msg[8:]) != string(pkt[:28]) {
			t.Errorf("%s: quotes % x", name, msg[8:])
		}
	}
}

func TestWhatIsNotAQuestionGetsNoAnswer(t *testing.T) {
	short := segment(me, nas, 40000, 22, syn) // its header says it is longer than it is
	short[20+12] = 15 << 4
	for name, pkt := range map[string][]byte{
		"a reset":                  segment(me, nas, 40000, 22, tcpRST),
		"an error message":         icmp(me, nas, icmpUnreachable, 0),
		"an answer to a ping":      icmp(me, nas, 0, 7),
		"another machine's packet": udp(other, nas, 1, 2),
		"a packet to many":         udp(me, netip.MustParseAddr("224.0.0.251"), 5353, 5353),
		"a packet to everyone":     udp(me, netip.MustParseAddr("255.255.255.255"), 68, 67),
		"a later fragment":         fragmented(udp(me, nas, 1, 2), 9, 24, false),
		"a broken segment":         short,
		"IPv6":                     {0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"nothing":                  nil,
	} {
		if out := refusal(pkt, me, 0); out != nil {
			t.Errorf("%s was answered: % x", name, out)
		}
	}
}

// loop is a tunnel that hands the filter the packets in out, one a read,
// and keeps what is written to it.
type loop struct {
	mu   sync.Mutex
	out  [][]byte
	back [][]byte
}

func (l *loop) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.out) == 0 {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], l.out[0])
	l.out = l.out[1:]
	return 1, nil
}

func (l *loop) Write(bufs [][]byte, offset int) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, b := range bufs {
		l.back = append(l.back, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func (l *loop) File() *os.File           { return nil }
func (l *loop) MTU() (int, error)        { return 1280, nil }
func (l *loop) Name() (string, error)    { return "loop", nil }
func (l *loop) Events() <-chan tun.Event { return nil }
func (l *loop) BatchSize() int           { return 1 }
func (l *loop) Close() error             { return nil }

// send has the system send pkt and reports whether the filter let it go on
// to the peer, and what the system got back.
func send(f *Filter, l *loop, pkt []byte) (passed bool, back [][]byte) {
	l.mu.Lock()
	l.out, l.back = [][]byte{pkt}, nil
	l.mu.Unlock()
	bufs, sizes := [][]byte{make([]byte, 16+1500)}, []int{0}
	f.Read(bufs, sizes, 16)
	l.mu.Lock()
	defer l.mu.Unlock()
	return sizes[0] > 0, l.back
}

func TestThePersonHearsNoAtOnce(t *testing.T) {
	l := &loop{}
	f := New(l, me)
	// Until the rules are known nothing is said: the door may be open in a moment.
	if passed, back := send(f, l, segment(me, nas, 40000, 22, syn)); passed || len(back) != 0 {
		t.Fatalf("before the rules are known: passed=%v, answered %d", passed, len(back))
	}
	f.Set(Rules{Peers: map[netip.Addr]Peer{nas: {ID: [32]byte{2}, Name: "nas", Out: set(t, "tcp/443")}}})
	if passed, back := send(f, l, segment(me, nas, 40000, 443, syn)); !passed || len(back) != 0 {
		t.Fatalf("an open door: passed=%v, answered %d", passed, len(back))
	}
	passed, back := send(f, l, segment(me, nas, 40001, 22, syn))
	if passed || len(back) != 1 || back[0][9] != protoTCP || back[0][20+13]&tcpRST == 0 {
		t.Fatalf("a shut door: passed=%v, answered %x", passed, back)
	}
	// A device with which there is no door at all, and an address nobody has.
	for _, to := range []netip.Addr{other, netip.MustParseAddr("100.80.9.9")} {
		if passed, back := send(f, l, udp(me, to, 5000, 53)); passed || len(back) != 1 || back[0][9] != protoICMP {
			t.Fatalf("to %v: passed=%v, answered %x", to, passed, back)
		}
	}
	// What a peer sends and may not is dropped in silence, as before.
	if n, err := f.Write([][]byte{append(make([]byte, 16), tcp(nas, me, 5, 22, syn)...)}, 16); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if l.mu.Lock(); len(l.back) != 1 {
		t.Fatalf("a peer's packet reached the system or was answered: %d", len(l.back))
	}
	l.mu.Unlock()
	// A program that floods is not answered packet for packet.
	answered := 0
	for range maxRefusals * 3 {
		_, back := send(f, l, udp(me, other, 5000, 53))
		answered += len(back)
	}
	if answered == 0 || answered > maxRefusals {
		t.Fatalf("answered %d of %d", answered, maxRefusals*3)
	}
}
