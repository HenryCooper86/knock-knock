package path

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// running opens a bind on this computer and reads what arrives, as WireGuard
// would.
func running(t *testing.T, key ed25519.PrivateKey) (*testBind, netip.AddrPort) {
	t.Helper()
	b := start(t, key)
	b.mu.Lock()
	b.eager = true // as if traffic went to the network all the time
	b.mu.Unlock()
	return b, b.at
}

func start(t *testing.T, key ed25519.PrivateKey) *testBind {
	t.Helper()
	b := New(Config{Identity: key, Servers: func() []trust.Server { return []trust.Server{{Addr: "127.0.0.1:1"}} }, Allowed: func(netip.AddrPort) bool { return true }, OnChange: func() {}, OnPath: func() {}})
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range fns {
		go func() {
			n := b.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				if _, err := fn(bufs, sizes, eps); err != nil {
					return
				}
			}
		}()
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done; b.Close() })
	return &testBind{b, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
}

type testBind struct {
	*Bind
	at netip.AddrPort
}

// A device asks one that leads to a network whether it forwards, and goes by
// the answer: yes, no, or nothing at all.
func TestAskedWhetherItForwards(t *testing.T) {
	deviceKey, routerKey := trust.NewSigningKey(), trust.NewSigningKey()
	device, deviceAt := running(t, deviceKey)
	router, routerAt := running(t, routerKey)
	deviceID, routerID := trust.PublicKey(deviceKey), trust.PublicKey(routerKey)
	device.AddPeer(routerID, netip.MustParseAddr("100.80.0.2"))
	router.AddPeer(deviceID, netip.MustParseAddr("100.80.0.3"))
	device.SetCandidates(routerID, PublicProbeKey(ProbeKey(routerKey)), []netip.AddrPort{routerAt})
	router.SetCandidates(deviceID, PublicProbeKey(ProbeKey(deviceKey)), []netip.AddrPort{deviceAt})

	becomes := func(want Answer) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); device.Asked(routerID) != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the router is %v to the device, want %v", device.Asked(routerID), want)
			}
		}
	}
	if device.Asked(routerID) != Silent {
		t.Fatal("a device that was never asked has answered")
	}
	device.Watch(routerID, true)
	becomes(Idle)
	router.Forwarding(true)
	becomes(Ready)
	router.Forwarding(false)
	becomes(Idle)
	router.Forwarding(true)
	becomes(Ready)

	// A router that stops says so, and is not waited for. Its last word
	// cannot be used again once it is back.
	before := time.Now()
	router.Leave()
	began := time.Now()
	becomes(Left)
	if took := time.Since(began); took > time.Second {
		t.Fatalf("a router that said it was leaving was waited for, %s", took)
	}
	// It can take a while to end. It is asked again meanwhile, and "I am here
	// and do not forward" would take back what it said.
	for end := time.Now().Add(askEvery + time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if got := device.Asked(routerID); got != Left && got != Silent {
			t.Fatalf("a router that said it was leaving is %v", got)
		}
	}
	router.Forwarding(true)
	becomes(Ready)
	var at txID
	binary.BigEndian.PutUint64(at[:], uint64(before.UnixMilli())) // no later than the one it sent
	leaving, err := newSealer(routerID, ProbeKey(routerKey), PublicProbeKey(ProbeKey(deviceKey)))
	if err != nil {
		t.Fatal(err)
	}
	device.onProbe(leaving.seal(bye, at, receipt{}), routerID, netip.AddrPort{}, nil)
	binary.BigEndian.PutUint64(at[:], uint64(time.Now().Add(-time.Hour).UnixMilli()))
	device.onProbe(leaving.seal(bye, at, receipt{}), routerID, netip.AddrPort{}, nil)
	binary.BigEndian.PutUint64(at[:], uint64(time.Now().Add(time.Hour).UnixMilli()))
	device.onProbe(leaving.seal(bye, at, receipt{}), routerID, netip.AddrPort{}, nil)
	if got := device.Asked(routerID); got != Ready {
		t.Fatalf("a recorded, old or future goodbye made a router that is there look %v", got)
	}

	// An answer that was recorded says nothing later: only an answer to a
	// question of ours counts.
	device.mu.Lock()
	old := device.peers[routerID].asks[0]
	device.mu.Unlock()
	from, err := newSealer(routerID, ProbeKey(routerKey), PublicProbeKey(ProbeKey(deviceKey)))
	if err != nil {
		t.Fatal(err)
	}
	recorded := from.seal(ready, old, receipt{})
	router.RemovePeer(deviceID) // the router is gone
	device.mu.Lock()
	p := device.peers[routerID]
	p.asks, p.waiting = [4]txID{}, time.Now().Add(-silentAfter-time.Second) // a question went unanswered
	device.mu.Unlock()
	device.onProbe(recorded, routerID, netip.AddrPort{}, nil)
	device.onProbe(from.seal(ready, txID{}, receipt{}), routerID, netip.AddrPort{}, nil)
	if got := device.Asked(routerID); got != Silent {
		t.Fatalf("a recorded answer made a router that is gone look %v", got)
	}
	time.Sleep(askEvery + time.Second)
	if got := device.Asked(routerID); got != Silent {
		t.Fatalf("a router that answers nothing is %v", got)
	}

}

// While nothing is sent through any of them a device asks rarely, so that a
// phone is not kept awake; as soon as something is, every two seconds.
func TestAsksRarelyWhileNothingIsSent(t *testing.T) {
	deviceKey, routerKey := trust.NewSigningKey(), trust.NewSigningKey()
	device, router := start(t, deviceKey), start(t, routerKey)
	deviceID, routerID := trust.PublicKey(deviceKey), trust.PublicKey(routerKey)
	device.AddPeer(routerID, netip.MustParseAddr("100.80.0.2"))
	router.AddPeer(deviceID, netip.MustParseAddr("100.80.0.3"))
	device.SetCandidates(routerID, PublicProbeKey(ProbeKey(routerKey)), []netip.AddrPort{router.at})
	router.SetCandidates(deviceID, PublicProbeKey(ProbeKey(deviceKey)), []netip.AddrPort{device.at})
	router.Forwarding(true)
	device.Watch(routerID, true)
	asked := func() time.Time {
		device.mu.Lock()
		defer device.mu.Unlock()
		return device.peers[routerID].askedAt
	}
	for end := time.Now().Add(8 * time.Second); device.Asked(routerID) != Ready; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the router never answered")
		}
	}
	// The first while is over.
	device.mu.Lock()
	device.peers[routerID].watching = time.Now().Add(-activeFor)
	device.mu.Unlock()
	time.Sleep(tickEvery)
	last := asked()
	time.Sleep(2*askEvery + time.Second)
	if now := asked(); now != last {
		t.Fatalf("asked again after %s with nothing sent", now.Sub(last))
	}
	if device.Asked(routerID) != Ready {
		t.Fatal("a router that was not asked for a while counts as gone")
	}
	// Something is sent to it.
	device.mu.Lock()
	device.peers[routerID].active.Store(time.Now().UnixNano())
	device.mu.Unlock()
	for end := time.Now().Add(askEvery); asked() == last; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not asked again once something was sent")
		}
	}
}
