package path

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// member is a device in a test: a bind on this computer, with everything
// that reaches WireGuard through it kept.
type member struct {
	*Bind
	key  ed25519.PrivateKey
	id   trust.Key
	at   netip.AddrPort
	ip   netip.Addr
	deny sync.Map // addresses that it cannot send to, as if a NAT were in the way
	lose sync.Map // addresses that its probes reach and its WireGuard packets do not

	mu  sync.Mutex
	got []arrival
}

type arrival struct {
	pkt  []byte
	from trust.Key
}

// lossy is a network that lets probes through to some addresses and drops
// what WireGuard sends there, as a firewall that looks inside packets does.
type lossy struct {
	conn.Bind
	m *member
}

func (l lossy) Send(bufs [][]byte, ep conn.Endpoint) error {
	if e, ok := ep.(*conn.StdNetEndpoint); ok {
		if _, lost := l.m.lose.Load(netip.AddrPortFrom(e.Addr().Unmap(), e.Port())); lost {
			var kept [][]byte
			for _, pkt := range bufs {
				if !isData(pkt) {
					kept = append(kept, pkt)
				}
			}
			if bufs = kept; len(bufs) == 0 {
				return nil
			}
		}
	}
	return l.Bind.Send(bufs, ep)
}

var memberIP atomic.Uint32

func newMember(t *testing.T) *member {
	t.Helper()
	m := &member{key: trust.NewSigningKey()}
	m.id = trust.PublicKey(m.key)
	m.ip = netip.AddrFrom4([4]byte{100, 80, 0, byte(memberIP.Add(1) + 1)})
	m.Bind = New(Config{Identity: m.key, Servers: func() []trust.Server { return []trust.Server{{Addr: "127.0.0.1:1"}} },
		Allowed:  func(a netip.AddrPort) bool { _, no := m.deny.Load(a); return !no },
		OnChange: func() {}, OnPath: func() {}})
	m.udp = lossy{m.udp, m}
	fns, port, err := m.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	m.at = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	for _, fn := range fns {
		go func() {
			n := m.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				count, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				m.mu.Lock()
				for i := range count {
					if sizes[i] == 0 {
						continue
					}
					a := arrival{pkt: bytes.Clone(bufs[i][:sizes[i]])}
					if e, ok := eps[i].(endpoint); ok {
						a.from = e.p.id
					}
					m.got = append(m.got, a)
				}
				m.mu.Unlock()
			}
		}()
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done; m.Close() })
	return m
}

// knows gives m a peer, as the agent would once it heard from it.
func (m *member) knows(o *member) {
	m.AddPeer(o.id, o.ip)
	m.SetCandidates(o.id, PublicProbeKey(ProbeKey(o.key)), []netip.AddrPort{o.at})
}

// apart puts a NAT between two devices that lets nothing through.
func apart(a, b *member) {
	a.deny.Store(b.at, true)
	b.deny.Store(a.at, true)
}

// data makes what looks like a WireGuard data packet of one session, with a
// counter that both ends pick for a receipt.
func packet(session uint32, n uint64, body string) []byte {
	pkt := make([]byte, 16, 16+16+len(body))
	pkt[0] = 4
	binary.LittleEndian.PutUint32(pkt[4:], session)
	binary.LittleEndian.PutUint64(pkt[8:], n<<3)
	return append(append(pkt, body...), make([]byte, 16)...)
}

// say sends one packet from m to o, as WireGuard would.
func (m *member) say(t *testing.T, o *member, pkt []byte) {
	t.Helper()
	ep, err := m.ParseEndpoint(o.id.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send([][]byte{pkt}, ep); err != nil {
		t.Fatal(err)
	}
}

func (m *member) heard(from *member, pkt []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.got {
		if a.from == from.id && bytes.Equal(a.pkt, pkt) {
			return true
		}
	}
	return false
}

// talk keeps packets going from a to b until ok says it is enough.
func talk(t *testing.T, a, b *member, within time.Duration, what string, ok func() bool) {
	t.Helper()
	end := time.Now().Add(within)
	for n := uint64(time.Now().UnixNano()); !ok(); n++ {
		if time.Now().After(end) {
			t.Fatalf("%s: not within %s; to it: %+v", what, within, a.Status(b.id))
		}
		a.say(t, b, packet(7, n, "hello"))
		time.Sleep(20 * time.Millisecond)
	}
}

// trio is two devices that cannot reach each other and one that both reach,
// which an admin made a relay.
func trio(t *testing.T) (a, b, r *member) {
	t.Helper()
	a, b, r = newMember(t), newMember(t), newMember(t)
	apart(a, b)
	for _, m := range []*member{a, b} {
		m.SetRelays([]trust.Key{r.id})
		m.knows(r)
		m.PathOnly(r.id, true, false)
		r.knows(m)
		r.PathOnly(m.id, true, true)
	}
	a.knows(b)
	b.knows(a)
	r.Relaying(true)
	return
}

// lookAgain makes a device try every path to its peers at its next turn,
// which it would otherwise do some seconds later.
func (m *member) lookAgain() {
	m.Bind.mu.Lock()
	defer m.Bind.mu.Unlock()
	for _, p := range m.peers {
		p.lastRound = time.Time{}
	}
}

// stream sends packets from a to b for a while and returns how many were
// sent and how many of them arrived.
func stream(t *testing.T, a, b *member, session uint32, d time.Duration) (sent, arrived int) {
	t.Helper()
	var pkts [][]byte
	for end, n := time.Now().Add(d), uint64(1); time.Now().Before(end); n++ {
		pkt := packet(session, n, "counted")
		pkts = append(pkts, pkt)
		a.say(t, b, pkt)
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	b.mu.Lock()
	defer b.mu.Unlock()
	have := map[string]bool{}
	for _, x := range b.got {
		if x.from == a.id {
			have[string(x.pkt)] = true
		}
	}
	for _, pkt := range pkts {
		if have[string(pkt)] {
			arrived++
		}
	}
	return len(pkts), arrived
}

func TestWrappedPacketsOpenOnlyForWhomTheyAreSealed(t *testing.T) {
	t.Parallel()
	ak, bk := trust.NewSigningKey(), trust.NewSigningKey()
	aid, bid := trust.PublicKey(ak), trust.PublicKey(bk)
	a, err1 := newSealer(aid, ProbeKey(ak), PublicProbeKey(ProbeKey(bk)))
	b, err2 := newSealer(bid, ProbeKey(bk), PublicProbeKey(ProbeKey(ak)))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	other := trust.PublicKey(trust.NewSigningKey())
	inner := packet(1, 1, "a packet")
	w := a.wrap(toward, other, inner)
	if len(w) != len(inner)+CarryOverhead {
		t.Fatalf("a wrapped packet is %d longer, and CarryOverhead says %d", len(w)-len(inner), CarryOverhead)
	}
	if k, ok := carrySender(w); !ok || k != aid {
		t.Fatal("the sender cannot be read")
	}
	if _, ok := probeSender(w); ok {
		t.Fatal("a wrapped packet is taken for a probe")
	}
	if isData(w) {
		t.Fatal("a wrapped packet is taken for WireGuard's")
	}
	way, to, got, ok := b.unwrap(bytes.Clone(w))
	if !ok || way != toward || to != other || !bytes.Equal(got, inner) {
		t.Fatalf("opened as %v %v %x %v", way, to, got, ok)
	}
	// Its own sender cannot open it, so nothing can be sent back at a device.
	if _, _, _, ok := a.unwrap(bytes.Clone(w)); ok {
		t.Fatal("a wrapped packet opens for the one who sealed it")
	}
	for i := range w {
		bad := bytes.Clone(w)
		bad[i] ^= 1
		if _, _, _, ok := b.unwrap(bad); ok && i >= 4 {
			t.Fatalf("a packet changed at byte %d still opens", i)
		}
	}
	// A probe's key does not open it, nor its key a probe.
	probe := a.seal(ping, txID{1}, receipt{})
	fake := append([]byte(carryMagic), probe[4:]...)
	if _, _, _, ok := b.unwrap(fake); ok {
		t.Fatal("a probe opens as a wrapped packet")
	}
}

func TestTwoDevicesTalkThroughARelay(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	talk(t, a, b, 10*time.Second, "a path through the relay", func() bool { return a.Status(b.id).Through == r.id })
	if st := a.Status(b.id); st.Direct.IsValid() {
		t.Fatalf("a direct path where none can be: %+v", st)
	}
	// What arrives is what was sent, and WireGuard is told who sent it.
	pkt := packet(7, 1<<40, "exactly this")
	a.say(t, b, pkt)
	for end := time.Now().Add(2 * time.Second); !b.heard(a, pkt); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a packet sent through the relay did not arrive as it was sent")
		}
	}
	// And the other way, on the path the other end found for itself.
	talk(t, b, a, 10*time.Second, "the path back", func() bool { return b.Status(a.id).Through == r.id })
	if n, packets := r.Carrying(); n != 2 || packets == 0 {
		t.Fatalf("the relay says it carries for %d devices, %d packets", n, packets)
	}
	// The relay hands nothing of it to its own WireGuard.
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.got) != 0 {
		t.Fatalf("the relay took %d packets for itself", len(r.got))
	}
}

func TestADirectPathReplacesARelay(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	talk(t, a, b, 10*time.Second, "a path through the relay", func() bool { return a.Status(b.id).Through == r.id })
	// The NAT lets them through after all, and both look again.
	a.deny.Clear()
	b.deny.Clear()
	a.knows(b)
	b.knows(a)
	a.lookAgain()
	b.lookAgain()
	talk(t, a, b, 10*time.Second, "a direct path", func() bool { return a.Status(b.id).Direct == b.at })
	if st := a.Status(b.id); st.Through != (trust.Key{}) {
		t.Fatalf("still through the relay: %+v", st)
	}
}

func TestADeviceCarriesNothingUnlessItAgreed(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	r.Relaying(false)
	end := time.Now().Add(4 * time.Second)
	for n := uint64(1); time.Now().Before(end); n++ {
		a.say(t, b, packet(7, n, "hello"))
		time.Sleep(50 * time.Millisecond)
	}
	if st := a.Status(b.id); st.Through != (trust.Key{}) {
		t.Fatalf("a path through a device that does not carry: %+v", st)
	}
	if _, n := r.Carrying(); n != 0 {
		t.Fatalf("it carried %d packets", n)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.got) != 0 {
		t.Fatalf("%d packets arrived", len(b.got))
	}
}

func TestOnlyASignedRelayIsListenedTo(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	// b was not told that r is a relay: the admin's entry has not reached it,
	// or r only says so itself.
	b.SetRelays(nil)
	end := time.Now().Add(4 * time.Second)
	for n := uint64(1); time.Now().Before(end); n++ {
		a.say(t, b, packet(7, n, "hello"))
		time.Sleep(50 * time.Millisecond)
	}
	if st := a.Status(b.id); st.Through != (trust.Key{}) {
		t.Fatalf("a path that the other end does not accept: %+v", st)
	}
	b.mu.Lock()
	n := len(b.got)
	b.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d packets were taken from a device that is no relay", n)
	}
	// Once it is told, the path appears; once the relay is taken away, it goes at once.
	b.SetRelays([]trust.Key{r.id})
	talk(t, a, b, 40*time.Second, "a path through the relay", func() bool { return a.Status(b.id).Through == r.id })
	a.SetRelays(nil)
	if st := a.Status(b.id); st.Through != (trust.Key{}) {
		t.Fatalf("still through a device that is a relay no longer: %+v", st)
	}
}

func TestARelayCarriesOnlyForThoseItKnowsWhereTheyAre(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	talk(t, a, b, 10*time.Second, "a path through the relay", func() bool { return a.Status(b.id).Through == r.id })
	// Someone who has a's keys' output but not its address: what a sent,
	// recorded and sent again from elsewhere.
	s, err := newSealer(a.id, ProbeKey(a.key), PublicProbeKey(ProbeKey(r.key)))
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer elsewhere.Close()
	marked := packet(9, 8, "sent again from elsewhere")
	for range 20 {
		elsewhere.WriteToUDPAddrPort(s.wrap(toward, b.id, marked), r.at)
	}
	// And someone with no keys at all, who names a as the sender.
	junk := make([]byte, 200)
	copy(junk, carryMagic)
	copy(junk[4:], a.id[:])
	for range 20 {
		elsewhere.WriteToUDPAddrPort(junk, r.at)
	}
	time.Sleep(500 * time.Millisecond)
	if b.heard(a, marked) {
		t.Fatal("the relay carried a packet that did not come from where its sender is")
	}
	// Nor does it carry to a device it does not know, or back to the sender.
	stranger := trust.PublicKey(trust.NewSigningKey())
	a.Bind.mu.Lock()
	v := a.peers[r.id]
	a.Bind.mu.Unlock()
	a.forward(v, stranger, marked)
	a.forward(v, a.id, marked)
	time.Sleep(300 * time.Millisecond)
	a.mu.Lock()
	for _, x := range a.got {
		if bytes.Equal(x.pkt, marked) {
			t.Fatal("the relay sent a packet back to its sender")
		}
	}
	a.mu.Unlock()

	// And it does not count any of them as carried. The two devices stop
	// sending through it, pings included, so that nothing else is counted.
	a.SetRelays(nil)
	b.SetRelays(nil)
	time.Sleep(300 * time.Millisecond)
	_, before := r.Carrying()
	for range 20 {
		elsewhere.WriteToUDPAddrPort(s.wrap(toward, b.id, marked), r.at)
		elsewhere.WriteToUDPAddrPort(junk, r.at)
	}
	a.forward(v, stranger, marked)
	a.forward(v, a.id, marked)
	time.Sleep(300 * time.Millisecond)
	if _, after := r.Carrying(); after != before {
		t.Fatalf("it counted %d packets that it should not have carried", after-before)
	}
	a.forward(v, b.id, marked)
	time.Sleep(300 * time.Millisecond)
	if _, after := r.Carrying(); after != before+1 {
		t.Fatalf("one packet from where its sender is, and the count went from %d to %d", before, after)
	}
}

func TestWhenTheRelayStopsItIsGivenUp(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	talk(t, a, b, 10*time.Second, "a path through the relay", func() bool { return a.Status(b.id).Through == r.id })
	r.Relaying(false) // it carries nothing more and does not say so, as when its power is cut
	began := time.Now()
	talk(t, a, b, 15*time.Second, "giving up the relay", func() bool { return a.Status(b.id).Through == (trust.Key{}) })
	// The servers' relay is the backup well before the path is given up.
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("it took %s", took)
	}
	a.Bind.mu.Lock()
	defer a.Bind.mu.Unlock()
	if rt := a.peers[b.id].route.Load(); !rt.relay {
		t.Fatalf("nothing to send by: %+v", rt)
	}
}

// A device with several addresses may send to the relay from one and be
// answered at another. The relay takes what it carries from any address the
// device has answered at, and asks at each one it hears from.
func TestADeviceMaySendFromAnyAddressItAnswersAt(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	talk(t, a, b, 10*time.Second, "a path through the relay", func() bool { return a.Status(b.id).Through == r.id })
	s, err := newSealer(a.id, ProbeKey(a.key), PublicProbeKey(ProbeKey(r.key)))
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	marked := packet(9, 8, "from its other address")
	second.WriteToUDPAddrPort(s.wrap(toward, b.id, marked), r.at)
	time.Sleep(300 * time.Millisecond)
	if b.heard(a, marked) {
		t.Fatal("carried from an address the device never answered at")
	}
	// It is heard from there, asked, and answers.
	second.WriteToUDPAddrPort(s.seal(ping, txID{1, 2, 3}, receipt{}), r.at)
	buf := make([]byte, 2048)
	for answered := false; !answered; {
		second.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := second.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("the relay did not ask at the new address: ", err)
		}
		if typ, id, _, ok := s.open(buf[:n]); ok && typ == ping {
			second.WriteToUDPAddrPort(s.seal(pong, id, receipt{}), r.at)
			answered = true
		}
	}
	for end := time.Now().Add(3 * time.Second); !b.heard(a, marked); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not carried from an address the device answered at")
		}
		second.WriteToUDPAddrPort(s.wrap(toward, b.id, marked), r.at)
	}
}

// A relay that is shut down says so, and is not waited for. Its last word
// cannot be used again once it is back, and only a relay's counts.
func TestARelayThatSaysItStopsIsLeftAtOnce(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	through := func() bool { return a.Status(b.id).Through == r.id }
	talk(t, a, b, 10*time.Second, "a path through the relay", through)
	if !r.StopCarrying() {
		t.Fatal("a relay that carried had nobody to tell")
	}
	began := time.Now()
	for through() {
		if time.Since(began) > time.Second {
			t.Fatal("a relay that said it stops was waited for")
		}
		time.Sleep(10 * time.Millisecond)
	}
	a.Bind.mu.Lock()
	rt := a.peers[b.id].route.Load()
	a.Bind.mu.Unlock()
	if rt.direct != nil || !rt.relay {
		t.Fatalf("after the relay said it stops, packets go %+v", rt)
	}
	if r.StopCarrying() {
		t.Fatal("it said so twice")
	}

	// It is back, and is found again.
	r.Relaying(true)
	talk(t, a, b, 15*time.Second, "the path through the relay again", through)
	// What it said before is recorded and sent again; so is a goodbye from
	// long ago, and one from a device that is no relay.
	said, err := newSealer(r.id, ProbeKey(r.key), PublicProbeKey(ProbeKey(a.key)))
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(at time.Time) (id txID) {
		binary.BigEndian.PutUint64(id[:], uint64(at.UnixMilli()))
		return
	}
	other, err := newSealer(b.id, ProbeKey(b.key), PublicProbeKey(ProbeKey(a.key)))
	if err != nil {
		t.Fatal(err)
	}
	a.onProbe(said.seal(bye, stamp(began.Add(-time.Second)), receipt{}), r.id, r.at, nil)
	a.onProbe(said.seal(bye, stamp(time.Now().Add(-2*byeLife)), receipt{}), r.id, r.at, nil)
	a.onProbe(said.seal(bye, stamp(time.Now().Add(time.Hour)), receipt{}), r.id, r.at, nil)
	a.onProbe(other.seal(bye, stamp(time.Now()), receipt{}), b.id, netip.AddrPort{}, nil)
	a.onProbe(said.seal(bye, stamp(time.Now()), receipt{}), b.id, r.at, nil) // sealed for another
	if !through() {
		t.Fatal("a goodbye that was recorded, old, early or another's ended the path")
	}
	a.Bind.mu.Lock()
	noted := a.peers[b.id].lastBye
	a.Bind.mu.Unlock()
	if noted != 0 {
		t.Fatal("a goodbye from a device that is no relay was taken")
	}
	// A new one from the relay does.
	a.onProbe(said.seal(bye, stamp(time.Now()), receipt{}), r.id, r.at, nil)
	if through() {
		t.Fatal("a relay's goodbye did nothing")
	}
}

// A path that answers probes and drops WireGuard's packets is what receipts
// are for. With the servers away the relay is all there is: it carries until
// the direct path has shown that it works, and a path that was found out is
// not chosen again while the relay is there.
func TestADirectPathThatDropsTrafficDoesNotTakeOverFromARelay(t *testing.T) {
	t.Parallel()
	a, b, r := trio(t)
	through := func() bool { return a.Status(b.id).Through == r.id }
	talk(t, a, b, 10*time.Second, "a path through the relay", through)
	// The NAT now lets probes through, and nothing else.
	a.lose.Store(b.at, true)
	b.lose.Store(a.at, true)
	a.deny.Clear()
	b.deny.Clear()
	a.knows(b)
	b.knows(a)
	a.lookAgain()
	b.lookAgain()
	sent, arrived := stream(t, a, b, 11, 9*time.Second)
	if arrived < sent*95/100 {
		t.Fatalf("%d of %d packets arrived while the direct path was tried", arrived, sent)
	}
	a.Bind.mu.Lock()
	var tried int
	for _, c := range a.peers[b.id].cands {
		if c.via == nil {
			tried += c.bans
		}
	}
	a.Bind.mu.Unlock()
	if tried == 0 || !through() {
		t.Fatalf("the direct path was found out %d times, and packets go %+v", tried, a.Status(b.id))
	}
	// It answers probes still. Both look again, and stay with the relay.
	a.lookAgain()
	b.lookAgain()
	sent, arrived = stream(t, a, b, 12, 3*time.Second)
	if arrived < sent*95/100 || !through() {
		t.Fatalf("after another look %d of %d packets arrived, and packets go %+v", arrived, sent, a.Status(b.id))
	}
}

// A path through a relay is no better than the path to that relay. When that
// one goes, another relay is taken, and not after the first has been waited for.
func TestAnotherRelayIsTakenWhenOneCanNoLongerBeReached(t *testing.T) {
	t.Parallel()
	a, b, r1, r2 := newMember(t), newMember(t), newMember(t), newMember(t)
	apart(a, b)
	for _, m := range []*member{a, b} {
		m.SetRelays([]trust.Key{r1.id, r2.id})
		for _, r := range []*member{r1, r2} {
			m.knows(r)
			m.PathOnly(r.id, true, false)
			r.knows(m)
			r.PathOnly(m.id, true, true)
			r.Relaying(true)
		}
	}
	a.knows(b)
	b.knows(a)
	var first, second *member
	talk(t, a, b, 10*time.Second, "a path through a relay", func() bool {
		switch a.Status(b.id).Through {
		case r1.id:
			first, second = r1, r2
		case r2.id:
			first, second = r2, r1
		}
		return first != nil
	})
	// a can no longer reach the relay it uses, and knows: its addresses are gone.
	apart(a, first)
	a.SetCandidates(first.id, PublicProbeKey(ProbeKey(first.key)), nil)
	talk(t, a, b, 5*time.Second, "the other relay", func() bool { return a.Status(b.id).Through == second.id })
	if sent, arrived := stream(t, a, b, 13, 2*time.Second); arrived < sent*95/100 {
		t.Fatalf("%d of %d packets arrived through the other relay", arrived, sent)
	}
	// b learns it by the silence, and follows.
	talk(t, b, a, 20*time.Second, "the other relay, from the far side", func() bool { return b.Status(a.id).Through == second.id })
}
