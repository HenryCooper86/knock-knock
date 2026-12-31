package node

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// apart keeps devices from reaching each other directly, as two NATs would,
// while each still reaches everything else.
type apart struct {
	mu sync.Mutex
	at []netip.AddrPort
}

// behind is for the options of a device that is one of them.
func (x *apart) behind(o *Options) {
	x.mu.Lock()
	x.at = append(x.at, o.Endpoints[0])
	x.mu.Unlock()
	o.onlyEndpoints = true // or they would meet at another of this computer's addresses
	o.unreachable = func(a netip.AddrPort) bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		for _, other := range x.at {
			if other == a {
				return true
			}
		}
		return false
	}
}

func (r *running) peer(name string) PeerStatus {
	s, _ := r.Status()
	for _, p := range s.Peers {
		if p.Name == name {
			return p
		}
	}
	return PeerStatus{}
}

// pair starts two devices that the rules connect to each other and to
// nothing else, and that cannot reach each other directly.
func (n *network) pair() (a, b *running) {
	n.Helper()
	dirA, dirB := n.join("a"), n.join("b")
	n.refresh()
	n.policy("allow a -> b: any\nallow b -> a: any")
	var nat apart
	return n.with(dirA, nat.behind), n.with(dirB, nat.behind)
}

func (n *network) relay(r *running, on bool) {
	n.Helper()
	n.refresh()
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSetRelay(n.admin, r.id.ID(), on) })
}

// Two devices that cannot reach each other talk through a third, which the
// rules connect to neither, and go on doing so when the server is gone.
func TestDevicesTalkThroughADeviceThatIsARelay(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a, b := n.pair()
	r := n.with(n.join("r"), func(o *Options) { o.Relay = true })
	if !ping(a, b, 15*time.Second) {
		t.Fatal("no connection through the servers' relay")
	}
	if p := a.pathTo("b"); p != "relay" {
		t.Fatalf("the path is %q before any device is a relay", p)
	}
	started := a.peer("b").Handshake

	n.relay(r, true)
	eventually(t, "a path through the relay", func() bool {
		ping(a, b, time.Second)
		ping(b, a, time.Second)
		return a.peer("b").Through == "r" && b.peer("a").Through == "r"
	})
	// How long it takes is not asked for: on this computer it may round to nothing.
	if p := a.peer("b"); p.Path != "through" || p.RTTMillis < 0 {
		t.Fatalf("the path is shown as %+v", p)
	}
	// The relay is no peer of WireGuard's to anyone: the rules connect it to nothing.
	if linked(r) != 0 || a.peer("r").Linked || a.peer("r").Path != "" {
		t.Fatalf("the relay is connected to devices: %d, and a shows it as %+v", linked(r), a.peer("r"))
	}
	s, _ := r.Status()
	if s.Relay == nil || !s.Relay.Signed || !s.Relay.On || s.Relay.Devices != 2 || s.Relay.Packets == 0 {
		t.Fatalf("the relay says of itself: %+v", s.Relay)
	}
	s, _ = a.Status()
	if s.Relay == nil || s.Relay.Signed || len(s.Relay.Others) != 1 || s.Relay.Others[0].Name != "r" || !s.Relay.Others[0].Reached {
		t.Fatalf("a says of the relays: %+v", s.Relay)
	}

	// With no server at all, traffic goes on.
	n.front.Close()
	eventually(t, "the devices to notice that the server is gone", func() bool { return !a.bind.RelayConnected() && !b.bind.RelayConnected() })
	for i := range 5 {
		if !ping(a, b, 3*time.Second) || !ping(b, a, 3*time.Second) {
			t.Fatalf("round %d: lost without the server", i)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if p := a.peer("b"); p.Through != "r" || !p.Handshake.Equal(started) && time.Since(started) < 100*time.Second {
		t.Fatalf("after the server went: %+v, and the session began %s", p, started)
	}
}

// An admin's signature and the device's own agreement are both needed, and
// taking either away ends it.
func TestARelayIsSignedAndAgrees(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a, b := n.pair()
	willing, unwilling := n.with(n.join("willing"), func(o *Options) { o.Relay = true }), n.up(n.join("unwilling"))
	if !ping(a, b, 15*time.Second) {
		t.Fatal("no connection through the servers' relay")
	}
	stays := func(why string) {
		t.Helper()
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
			if !ping(a, b, 2*time.Second) {
				t.Fatalf("%s: traffic is lost", why)
			}
			if p := a.peer("b"); p.Path != "relay" {
				t.Fatalf("%s: the path is %+v", why, p)
			}
		}
	}
	// One that would carry, and that no admin made a relay.
	stays("a device that only says so itself")
	if s, _ := willing.Status(); s.Relay != nil {
		t.Fatalf("it says: %+v", s.Relay)
	}
	// One that an admin made a relay, and that was not started to be one.
	n.relay(unwilling, true)
	eventually(t, "the device to learn it was made a relay", func() bool {
		s, _ := unwilling.Status()
		return s.Relay != nil && s.Relay.Signed && !s.Relay.On
	})
	stays("a device that did not agree")
	if s, _ := unwilling.Status(); s.Relay.Packets != 0 {
		t.Fatalf("it carried: %+v", s.Relay)
	}

	n.relay(willing, true)
	eventually(t, "a path through the relay", func() bool { ping(a, b, time.Second); return a.peer("b").Through == "willing" })
	// Taken away, it is used no longer, and nothing is lost on the way back.
	n.relay(willing, false)
	eventually(t, "the path to leave the relay", func() bool { return a.peer("b").Through == "" })
	stays("a device that is a relay no longer")
	if s, _ := willing.Status(); s.Relay != nil && s.Relay.Signed {
		t.Fatalf("it still says: %+v", s.Relay)
	}

	// Removed from the network altogether, the same.
	n.relay(willing, true)
	eventually(t, "a path through the relay again", func() bool { ping(a, b, time.Second); return a.peer("b").Through == "willing" })
	n.refresh()
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, willing.id.ID()) })
	eventually(t, "the path to leave the removed device", func() bool { return a.peer("b").Through == "" })
	stays("a device that was removed")
}

// A relay that stops is given up, and the servers carry again.
func TestWhenARelayStopsTheServersCarry(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	a, b := n.pair()
	r := n.with(n.join("r"), func(o *Options) { o.Relay = true })
	n.relay(r, true)
	eventually(t, "a path through the relay", func() bool { ping(a, b, time.Second); return a.peer("b").Through == "r" })
	started := a.peer("b").Handshake
	r.stop()
	began := time.Now()
	if !ping(a, b, 8*time.Second) {
		t.Fatal("no recovery after the relay stopped")
	}
	t.Logf("recovered in %v", time.Since(began).Round(100*time.Millisecond))
	eventually(t, "the path to go back to the servers", func() bool { ping(a, b, time.Second); return a.pathTo("b") == "relay" })
	if !a.peer("b").Handshake.Equal(started) {
		t.Fatal("changing path restarted the session")
	}
}
