package path

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A hostile member points every candidate at a victim and calls constantly.
func TestCannotFloodThirdParty(t *testing.T) {
	victim, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	me, evil := trust.NewSigningKey(), trust.NewSigningKey()
	b := New(Config{Identity: me, Servers: func() []trust.Server { return []trust.Server{{Addr: "127.0.0.1:1"}} }, Allowed: func(netip.AddrPort) bool { return true }, OnChange: func() {}, OnPath: func() {}})
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	id := trust.PublicKey(evil)
	b.AddPeer(id, netip.MustParseAddr("100.80.0.2"))
	addr := victim.LocalAddr().(*net.UDPAddr).AddrPort()
	b.SetCandidates(id, PublicProbeKey(ProbeKey(evil)), []netip.AddrPort{addr})
	s, err := newSealer(id, ProbeKey(evil), PublicProbeKey(ProbeKey(me)))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	end := time.Now().Add(3 * time.Second)
	for ; time.Now().Before(end); calls++ {
		var tx txID
		binary.BigEndian.PutUint64(tx[:], uint64(time.Now().UnixMilli()))
		b.mu.Lock()
		b.peers[id].lastRound, b.peers[id].callGap = time.Time{}, 0 // the worst case for the per-address limit
		b.mu.Unlock()
		b.onProbe(s.seal(call, tx, receipt{}), id, netip.AddrPort{}, nil)
		time.Sleep(5 * time.Millisecond)
	}
	got := 0
	buf := make([]byte, 1500)
	victim.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		if _, _, err := victim.ReadFrom(buf); err != nil {
			break
		}
		got++
	}
	if got == 0 || got > coldBurst+4*coldRate {
		t.Fatalf("%d calls sent %d packets to the victim", calls, got)
	}
}

func TestReplayedCallIsIgnored(t *testing.T) {
	me, peerKey := trust.NewSigningKey(), trust.NewSigningKey()
	b := New(Config{Identity: me, Servers: func() []trust.Server { return []trust.Server{{Addr: "127.0.0.1:1"}} }, Allowed: func(netip.AddrPort) bool { return true }, OnChange: func() {}, OnPath: func() {}})
	id := trust.PublicKey(peerKey)
	b.AddPeer(id, netip.MustParseAddr("100.80.0.2"))
	b.SetCandidates(id, PublicProbeKey(ProbeKey(peerKey)), nil)
	s, _ := newSealer(id, ProbeKey(peerKey), PublicProbeKey(ProbeKey(me)))
	send := func(at time.Time) time.Time {
		var tx txID
		binary.BigEndian.PutUint64(tx[:], uint64(at.UnixMilli()))
		b.peers[id].lastRound, b.peers[id].callGap = time.Time{}, 0
		b.onProbe(s.seal(call, tx, receipt{}), id, netip.AddrPort{}, nil)
		return b.peers[id].lastRound
	}
	now := time.Now()
	if send(now).IsZero() {
		t.Fatal("ignored a fresh call")
	}
	if !send(now).IsZero() || !send(now.Add(-time.Second)).IsZero() || !send(now.Add(time.Hour)).IsZero() {
		t.Fatal("accepted a replayed or future call")
	}
}

func TestReplayedPingsAreBounded(t *testing.T) {
	now := time.Now()
	b := &Bind{recv: map[source]*received{}}
	p := &peer{}
	ip := netip.MustParseAddr("198.51.100.1")
	genuine := &candidate{addr: netip.AddrPortFrom(ip, 1), learned: true, lastPing: now}
	p.learn(genuine, now)
	for i := range maxSources + 500 {
		a := netip.AddrPortFrom(ip, uint16(i+2))
		b.receipts(source{addr: a}, session{}, now)
		p.learn(&candidate{addr: a, learned: true, lastPing: now}, now)
	}
	if len(b.recv) > maxSources || len(p.cands) > maxLearned {
		t.Fatalf("grew to %d sources, %d candidates", len(b.recv), len(p.cands))
	}
	if find(p.cands, genuine.addr) == nil {
		t.Fatal("false addresses pushed out one still being tested")
	}
	if !p.learn(&candidate{addr: netip.AddrPortFrom(ip, 1)}, now.Add(time.Minute)) {
		t.Fatal("old failures block new addresses")
	}
}

func TestNetworkChangeClearsBans(t *testing.T) {
	b := New(Config{Identity: trust.NewSigningKey(), Servers: func() []trust.Server { return []trust.Server{{Addr: "127.0.0.1:1"}} }, Allowed: func(netip.AddrPort) bool { return true }, OnChange: func() {}, OnPath: func() {}})
	id := trust.Key{5}
	b.AddPeer(id, netip.MustParseAddr("100.80.0.2"))
	c := &candidate{banned: time.Now().Add(time.Hour), bans: 5}
	b.peers[id].cands = []*candidate{c}
	b.NetworkChanged()
	if !c.banned.IsZero() || c.bans != 0 {
		t.Fatal("ban survived a network change")
	}
}
