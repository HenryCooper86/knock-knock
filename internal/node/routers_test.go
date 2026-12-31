package node

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/path"
	"github.com/HenryCooper86/knock-knock/internal/stream"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func TestChoose(t *testing.T) {
	a, b, c := trust.Key{1}, trust.Key{2}, trust.Key{3}
	now := time.Now()
	long, some, short := now.Add(-time.Minute), now.Add(-5*time.Second), now.Add(-time.Second)
	up := func(since time.Time) standing { return standing{up: true, since: since} }
	down := func(since time.Time) standing { return standing{since: since} }
	fresh := standing{since: short} // watched for a second, nothing heard yet
	for _, x := range []struct {
		what    string
		routers []trust.Key
		current trust.Key
		of      map[trust.Key]standing
		want    trust.Key
	}{
		{"no device leads there", nil, a, nil, trust.Key{}},
		{"nothing is known yet: the first", []trust.Key{a, b}, trust.Key{}, nil, a},
		{"the first is waited for at the start", []trust.Key{a, b}, a, map[trust.Key]standing{a: fresh, b: up(short)}, a},
		{"and not for long", []trust.Key{a, b}, a, map[trust.Key]standing{a: {since: some}, b: up(some)}, b},
		{"the second answered first, the first a moment later", []trust.Key{a, b}, a, map[trust.Key]standing{a: up(now), b: up(short)}, a},
		{"the first while it answers", []trust.Key{a, b}, a, map[trust.Key]standing{a: up(long), b: up(long)}, a},
		{"the next when it stops", []trust.Key{a, b}, a, map[trust.Key]standing{a: down(now), b: up(long)}, b},
		{"the next but one when both stop", []trust.Key{a, b, c}, a, map[trust.Key]standing{a: down(now), b: down(long), c: up(long)}, c},
		{"not back at once", []trust.Key{a, b}, b, map[trust.Key]standing{a: up(short), b: up(long)}, b},
		{"back when it has stayed", []trust.Key{a, b}, b, map[trust.Key]standing{a: up(long), b: up(long)}, a},
		{"back soon when the other is gone too", []trust.Key{a, b}, b, map[trust.Key]standing{a: up(some), b: down(now)}, a},
		{"but not on its first answer", []trust.Key{a, b}, b, map[trust.Key]standing{a: up(short), b: down(now)}, b},
		{"cut off from all, the second is back first: wait a moment", []trust.Key{a, b}, a, map[trust.Key]standing{a: down(long), b: up(short)}, a},
		{"the one in use says it stops: the next at once", []trust.Key{a, b}, a, map[trust.Key]standing{a: {since: now, answer: path.Left}, b: up(short)}, b},
		{"the first does not forward: the next at once", []trust.Key{a, b}, trust.Key{}, map[trust.Key]standing{a: {since: short, answer: path.Idle}, b: up(now)}, b},
		{"it stops, but one before the next may still answer", []trust.Key{a, b, c}, b, map[trust.Key]standing{a: fresh, b: {since: now, answer: path.Left}, c: up(short)}, b},
		{"it is only silent, and the next has just answered", []trust.Key{a, b}, a, map[trust.Key]standing{a: down(now), b: up(short)}, a},
		{"nobody answers: stay", []trust.Key{a, b}, b, map[trust.Key]standing{a: down(long), b: down(now)}, b},
		{"the one in use was removed", []trust.Key{a, b}, c, map[trust.Key]standing{a: down(long), b: up(some)}, b},
		{"the one in use was removed, nobody answers", []trust.Key{a, b}, c, nil, a},
	} {
		if got := choose(x.routers, x.current, func(k trust.Key) standing { return x.of[k] }, now); got != x.want {
			t.Errorf("%s: chose %v, want %v", x.what, got[0], x.want[0])
		}
	}
}

// quick is how soon a network has moved when its router said that it
// stops. Silence takes seven seconds to tell, so this still shows that it
// was the word and not the silence, also on a slow machine.
const quick = 5 * time.Second

// routes signs a network that several devices lead to, in this order.
func (n *network) routes(name, prefix string, through ...*running) {
	n.Helper()
	n.refresh()
	r := trust.Route{Name: name, Prefix: netip.MustParsePrefix(prefix), Via: through[0].self.Identity}
	for _, x := range through[1:] {
		r.Also = append(r.Also, x.self.Identity)
	}
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSetRoute(n.admin, r) })
}

// office returns how a device sees the network named office.
func office(t *testing.T, a *running) RouteStatus {
	t.Helper()
	s, err := a.Status()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Routes {
		if r.Name == "office" {
			return r
		}
	}
	return RouteStatus{}
}

func states(r RouteStatus) string {
	var out []string
	for _, x := range r.Routers {
		out = append(out, x.Name+": "+x.State)
	}
	return strings.Join(out, ", ")
}

// Two devices lead to one network. A device that uses it sends through the
// first, moves to the second when the first stops, and moves back when the
// first has returned and stayed.
func TestANetworkMovesToTheNextDevice(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	router := func(o *Options) { o.System, o.Router = &fakeSystem{}, true }
	laptop := n.with(n.join("laptop"), func(o *Options) { o.System = &fakeSystem{} })
	nasDir := n.join("nas")
	nas := n.with(nasDir, router)
	bak := n.with(n.join("bak"), router)
	n.routes("office", "203.0.113.0/24", nas, bak)
	n.policy("allow laptop -> office: icmp")

	eventually(t, "a ping through the first", func() bool { return carry(laptop, nas, "100.80.0.1", "203.0.113.5") })
	eventually(t, "both to be ready", func() bool { return states(office(t, laptop)) == "nas: in use, bak: ready" })
	if r := office(t, laptop); r.Via != "nas" || r.Problem != "" {
		t.Fatalf("status: %+v", r)
	}
	if carry(laptop, bak, "100.80.0.1", "203.0.113.5") {
		t.Fatal("the network is sent to both")
	}
	// The devices that lead there say so, and do not ask each other.
	if r := office(t, bak); !r.Serve || states(r) != "nas: , bak: this device" {
		t.Fatalf("the second router's status: %+v", r)
	}
	var w watcher
	look := func() []stream.Event {
		s, err := laptop.Status()
		n.ok(err)
		return w.observe(s, time.Now())
	}
	look()

	// The first falls silent, as after a crash: nothing says that it is gone.
	began := time.Now()
	nas.bind.RemovePeer(laptop.self.Identity)
	eventually(t, "the network to move", func() bool { return office(t, laptop).Via == "bak" })
	if took := time.Since(began); took > 12*time.Second || took < 4*time.Second {
		t.Errorf("moving after a crash took %s", took.Round(time.Millisecond))
	}
	eventually(t, "a ping through the second", func() bool { return carry(laptop, bak, "100.80.0.1", "203.0.113.5") })
	if got := states(office(t, laptop)); got != "nas: it does not answer, bak: in use" {
		t.Fatalf("after the move: %s", got)
	}
	moved := look()
	if len(moved) == 0 || moved[len(moved)-1].Action != "network_moved" || moved[len(moved)-1].Route != "office" || moved[len(moved)-1].Peer != "bak" ||
		!strings.Contains(moved[len(moved)-1].Text, "now reached through bak. Before it was nas: does not answer.") {
		t.Fatalf("no event for the move: %+v", moved)
	}

	// The first comes back. Nothing moves until it has stayed a while.
	nas.stop()
	back := time.Now()
	nas = n.with(nasDir, router)
	eventually(t, "the first to answer again", func() bool { return states(office(t, laptop)) == "nas: ready, bak: in use" })
	eventually(t, "the network to move back", func() bool { return office(t, laptop).Via == "nas" })
	if stayed := time.Since(back); stayed < steadyFor {
		t.Errorf("moved back after only %s", stayed.Round(time.Millisecond))
	}
	eventually(t, "a ping through the first again", func() bool { return carry(laptop, nas, "100.80.0.1", "203.0.113.5") })
	if carry(laptop, bak, "100.80.0.1", "203.0.113.5") {
		t.Fatal("the network is still sent to the second")
	}
	if moved := look(); len(moved) == 0 || !strings.Contains(moved[len(moved)-1].Text, "now reached through nas. Before it was bak: comes after it in the order.") {
		t.Fatalf("no event for the move back: %+v", moved)
	}

	// Stopped in the ordinary way it says so, and is not waited for.
	began = time.Now()
	nas.stop()
	eventually(t, "the network to move again", func() bool { return office(t, laptop).Via == "bak" })
	if took := time.Since(began); took > quick {
		t.Errorf("moving after an ordinary stop took %s", took.Round(time.Millisecond))
	}
	if got := states(office(t, laptop)); got != "nas: it was stopped, bak: in use" {
		t.Fatalf("after the stop: %s", got)
	}
	if moved := look(); len(moved) == 0 || !strings.Contains(moved[len(moved)-1].Text, "Before it was nas: was stopped.") {
		t.Fatalf("no event for the second move: %+v", moved)
	}

	// With both gone the device says so, and stays where it is.
	bak.stop()
	eventually(t, "the problem to show", func() bool {
		return strings.Contains(office(t, laptop).Problem, "none of the devices that lead here can be reached")
	})
}

// With no direct path at all, a router that is stopped still says so: the
// relay carries its last word.
func TestAStoppedRouterSaysSoThroughTheRelay(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	laptop := n.with(n.join("laptop"), func(o *Options) { o.System, o.noUDP = &fakeSystem{}, true })
	router := func(o *Options) { o.System, o.Router, o.noUDP = &fakeSystem{}, true, true }
	nas, bak := n.with(n.join("nas"), router), n.with(n.join("bak"), router)
	n.routes("office", "203.0.113.0/24", nas, bak)
	n.policy("allow laptop -> office: icmp")
	eventually(t, "a ping through the first", func() bool { return carry(laptop, nas, "100.80.0.1", "203.0.113.5") })
	eventually(t, "both to be ready", func() bool { return states(office(t, laptop)) == "nas: in use, bak: ready" })
	if s, _ := laptop.Status(); len(s.Peers) == 0 || s.Peers[0].Path != "relay" {
		t.Fatalf("not through the relay: %+v", s.Peers)
	}
	began := time.Now()
	nas.stop()
	eventually(t, "the network to move", func() bool { return office(t, laptop).Via == "bak" })
	if took := time.Since(began); took > quick {
		t.Errorf("moving took %s", took.Round(time.Millisecond))
	}
	if got := states(office(t, laptop)); got != "nas: it was stopped, bak: in use" {
		t.Fatalf("after the stop: %s", got)
	}
	eventually(t, "a ping through the second", func() bool { return carry(laptop, bak, "100.80.0.1", "203.0.113.5") })
}

// A device that an admin named but that was not started as a router answers,
// and says it does not forward. Nothing is sent to it.
func TestADeviceThatDoesNotForwardIsPassedOver(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	laptop := n.with(n.join("laptop"), func(o *Options) { o.System = &fakeSystem{} })
	nas := n.with(n.join("nas"), func(o *Options) { o.System = &fakeSystem{} }) // no --router
	bak := n.with(n.join("bak"), func(o *Options) { o.System, o.Router = &fakeSystem{}, true })
	n.routes("office", "203.0.113.0/24", nas, bak)
	n.policy("allow laptop -> office: icmp")
	eventually(t, "the second to be used", func() bool {
		return states(office(t, laptop)) == "nas: it is on, but not forwarding, bak: in use"
	})
	eventually(t, "a ping through the second", func() bool { return carry(laptop, bak, "100.80.0.1", "203.0.113.5") })
	if laptop.bind.Asked(nas.self.Identity) != path.Idle {
		t.Fatal("the first did not say that it does not forward")
	}
}

// A device with a knock from before the question cannot answer it. It counts
// as there while WireGuard has a session with it.
func TestAnOlderRouterGoesByItsSession(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	old := trust.Report{System: "linux", Knock: "0.2.0"}
	laptop := n.with(n.join("laptop"), func(o *Options) { o.System = &fakeSystem{} })
	nas := n.with(n.join("nas"), func(o *Options) { o.System, o.Router, o.report, o.mute = &fakeSystem{}, true, &old, true })
	bak := n.with(n.join("bak"), func(o *Options) { o.System, o.Router = &fakeSystem{}, true })
	n.routes("office", "203.0.113.0/24", nas, bak)
	n.policy("allow laptop -> office: icmp")
	eventually(t, "the older router to be used", func() bool {
		laptop.mu.Lock()
		p := laptop.peers[nas.self.Identity]
		isOld := p != nil && p.watched && p.lead.old && p.lead.up
		laptop.mu.Unlock()
		return isOld && office(t, laptop).Via == "nas"
	})
	eventually(t, "a ping through it", func() bool { return carry(laptop, nas, "100.80.0.1", "203.0.113.5") })
	_ = bak
}

// Changing the order moves the network without a gap in who may use it.
func TestTheOrderCanBeChanged(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	router := func(o *Options) { o.System, o.Router = &fakeSystem{}, true }
	laptop := n.with(n.join("laptop"), func(o *Options) { o.System = &fakeSystem{} })
	nas, bak := n.with(n.join("nas"), router), n.with(n.join("bak"), router)
	n.route("office", "203.0.113.0/24", nas)
	n.policy("allow laptop -> office: icmp")
	eventually(t, "a ping through the only router", func() bool { return carry(laptop, nas, "100.80.0.1", "203.0.113.5") })
	if r := office(t, laptop); r.Via != "nas" || len(r.Routers) != 0 {
		t.Fatalf("one router: %+v", r)
	}
	// A second is added, in front.
	n.routes("office", "203.0.113.0/24", bak, nas)
	eventually(t, "the network to move to the new first", func() bool { return states(office(t, laptop)) == "bak: in use, nas: ready" })
	eventually(t, "a ping through it", func() bool { return carry(laptop, bak, "100.80.0.1", "203.0.113.5") })
	// The first is removed from the network altogether: the other is left.
	n.refresh()
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(n.admin, bak.self.Identity) })
	eventually(t, "the network to be led to by one", func() bool {
		r := office(t, laptop)
		return r.Via == "nas" && len(r.Routers) == 0
	})
	eventually(t, "a ping through the one that is left", func() bool { return carry(laptop, nas, "100.80.0.1", "203.0.113.5") })
}
