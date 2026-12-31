package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

var (
	me    = netip.MustParseAddr("100.80.0.1")
	nas   = netip.MustParseAddr("100.80.0.2")
	other = netip.MustParseAddr("100.80.0.3")
	t0    = time.Unix(1e9, 0)
)

func set(t testing.TB, services string) policy.Set {
	a, b := trust.Device{Name: "a", Identity: trust.Key{1}}, trust.Device{Name: "b", Identity: trust.Key{2}}
	if services == "" {
		return policy.Set{}
	}
	p, _, err := policy.Parse("allow a -> b: "+services, []trust.Device{a, b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return policy.Between(&p, a, b)
}

func newFilter(t testing.TB, in, out string) *Filter {
	f := New(nil, me)
	f.Set(Rules{Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, Name: "nas", In: set(t, in), Out: set(t, out)}}})
	return f
}

func ip(src, dst netip.Addr, proto byte, body []byte) []byte {
	b := make([]byte, 20+len(body))
	b[0], b[9] = 0x45, proto
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:], src.AsSlice())
	copy(b[16:], dst.AsSlice())
	copy(b[20:], body)
	return b
}

func l4(size int, sport, dport uint16) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint16(b, sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	return b
}

const syn, ack, synack, fin = 0x02, 0x10, 0x12, 0x01

func tcp(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	b := l4(24, sport, dport)
	b[13] = flags
	return ip(src, dst, protoTCP, b)
}

func udp(src, dst netip.Addr, sport, dport uint16) []byte {
	return ip(src, dst, protoUDP, l4(30, sport, dport))
}

func icmp(src, dst netip.Addr, typ byte, id uint16) []byte {
	b := make([]byte, 16)
	b[0] = typ
	binary.BigEndian.PutUint16(b[4:], id)
	return ip(src, dst, protoICMP, b)
}

// quoting builds an ICMP error from nas about a packet from src to dst.
func quoting(src, dst netip.Addr) []byte {
	return ip(nas, me, protoICMP, append([]byte{3, 4, 0, 0, 0, 0, 0, 0}, tcp(src, dst, 1, 2, ack)...))
}

func fragmented(pkt []byte, id uint16, offset int, more bool) []byte {
	b := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint16(b[4:], id)
	v := uint16(offset / 8)
	if more {
		v |= 0x2000
	}
	binary.BigEndian.PutUint16(b[6:], v)
	return b
}

type step struct {
	name string
	pkt  []byte
	in   bool
	want bool
}

func run(t *testing.T, f *Filter, now time.Time, steps []step) {
	t.Helper()
	for _, s := range steps {
		if got := f.allow(s.pkt, s.in, now); got != s.want {
			t.Errorf("%s: allowed=%v, want %v", s.name, got, s.want)
		}
	}
}

func TestDeniesByDefault(t *testing.T) {
	f := New(nil, me)
	steps := func() []step {
		return []step{
			{"tcp in", tcp(nas, me, 5, 22, syn), true, false}, {"tcp out", tcp(me, nas, 5, 22, syn), false, false},
			{"udp in", udp(nas, me, 5, 53), true, false}, {"ping in", icmp(nas, me, 8, 1), true, false},
			{"other protocol", ip(nas, me, 132, make([]byte, 40)), true, false},
		}
	}
	run(t, f, t0, steps())
	run(t, newFilter(t, "", ""), t0, steps())
}

func TestTCP(t *testing.T) {
	f := newFilter(t, "tcp/22", "tcp/443")
	run(t, f, t0, []step{
		{"peer opens allowed port", tcp(nas, me, 5000, 22, syn), true, true},
		{"our reply", tcp(me, nas, 22, 5000, synack), false, true},
		{"peer opens other port", tcp(nas, me, 5000, 80, syn), true, false},
		{"peer opens other port from an allowed one", tcp(nas, me, 443, 80, syn), true, false},
		{"we open allowed port", tcp(me, nas, 6000, 443, syn), false, true},
		{"peer's reply", tcp(nas, me, 443, 6000, synack), true, true},
		{"peer's data, even after a restart", tcp(nas, me, 443, 6000, ack), true, true},
		{"we open a port that is not allowed", tcp(me, nas, 6000, 22, syn), false, false},
		{"unrelated ACK", tcp(nas, me, 5000, 80, ack), true, false},
		{"unrelated FIN", tcp(nas, me, 5000, 80, fin), true, false},
		{"another device", tcp(other, me, 5000, 22, syn), true, false},
		{"wrong destination", tcp(nas, other, 5000, 22, syn), true, false},
		{"forged source going out", tcp(other, nas, 5, 443, syn), false, false},
		{"truncated header", ip(nas, me, protoTCP, l4(12, 5000, 22)), true, false},
	})
}

func TestUDPRepliesNeedAFlow(t *testing.T) {
	f := newFilter(t, "", "udp/53")
	reply := udp(nas, me, 53, 6000)
	run(t, f, t0, []step{
		{"reply to nothing", reply, true, false},
		{"query", udp(me, nas, 6000, 53), false, true},
		{"reply", reply, true, true},
		{"reply to another port", udp(nas, me, 53, 6001), true, false},
		{"from another port", udp(nas, me, 54, 6000), true, false},
	})
	run(t, f, t0.Add(udpLife+time.Second), []step{{"expired", reply, true, false}})

	// The peer opens to us; our answer must get out, and nothing else.
	f = newFilter(t, "udp/53", "")
	run(t, f, t0, []step{
		{"answer to nothing", udp(me, nas, 53, 7000), false, false},
		{"query in", udp(nas, me, 7000, 53), true, true},
		{"answer", udp(me, nas, 53, 7000), false, true},
		{"we may not open", udp(me, nas, 7000, 53), false, false},
	})
}

func TestPing(t *testing.T) {
	f := newFilter(t, "", "icmp")
	run(t, f, t0, []step{
		{"unasked reply", icmp(nas, me, 0, 7), true, false},
		{"ping", icmp(me, nas, 8, 7), false, true},
		{"reply", icmp(nas, me, 0, 7), true, true},
		{"other reply", icmp(nas, me, 0, 8), true, false},
		{"peer may not ping", icmp(nas, me, 8, 7), true, false},
		{"path MTU error", quoting(me, nas), true, true},
		{"error about traffic to another device", quoting(me, other), true, false},
		{"error quoting nothing", icmp(nas, me, 3, 0), true, false},
		{"redirect", icmp(nas, me, 5, 0), true, false},
	})
}

func TestAnyIsOneWay(t *testing.T) {
	f := newFilter(t, "", "any")
	sctp := func(a, b netip.Addr) []byte { return ip(a, b, 132, make([]byte, 40)) }
	run(t, f, t0, []step{
		{"out", sctp(me, nas), false, true}, {"in", sctp(nas, me), true, false},
		{"tcp in", tcp(nas, me, 1, 2, syn), true, false}, {"udp in", udp(nas, me, 1, 2), true, false},
	})
}

func TestWithdrawnAccessEndsOpenConnections(t *testing.T) {
	f := newFilter(t, "tcp/22", "udp/53")
	run(t, f, t0, []step{{"query", udp(me, nas, 6000, 53), false, true}, {"ssh", tcp(nas, me, 5, 22, ack), true, true}})
	f.Set(Rules{Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, Name: "nas", In: set(t, "icmp"), Out: set(t, "icmp")}}})
	run(t, f, t0, []step{
		{"reply after withdrawal", udp(nas, me, 53, 6000), true, false},
		{"ssh data", tcp(nas, me, 5, 22, ack), true, false},
		{"our ssh data", tcp(me, nas, 22, 5, ack), false, false},
	})
	// An unrelated change must not break what is still allowed.
	f = newFilter(t, "", "udp/53")
	f.allow(udp(me, nas, 6000, 53), false, t0)
	f.Set(Rules{Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, Name: "nas", Out: set(t, "udp/53, tcp/1")}}})
	run(t, f, t0, []step{{"reply", udp(nas, me, 53, 6000), true, true}})
}

func TestFragments(t *testing.T) {
	f := newFilter(t, "udp/53", "")
	good, bad := udp(nas, me, 9, 53), udp(nas, me, 9, 54)
	run(t, f, t0, []step{
		{"later fragment alone", fragmented(good, 1, 1000, true), true, false},
		{"first", fragmented(good, 1, 0, true), true, true},
		{"later", fragmented(good, 1, 1000, false), true, true},
		{"overlapping the header", fragmented(good, 1, 8, false), true, false},
		{"other packet", fragmented(good, 2, 1000, false), true, false},
		{"denied first", fragmented(bad, 3, 0, true), true, false},
		{"its later part", fragmented(bad, 3, 1000, false), true, false},
		{"tiny first", fragmented(ip(nas, me, protoUDP, l4(8, 9, 53)), 4, 0, true), true, false},
	})
}

func TestMalformed(t *testing.T) {
	f := newFilter(t, "any", "any")
	long := tcp(nas, me, 1, 2, syn)
	binary.BigEndian.PutUint16(long[2:], 999)
	short := tcp(nas, me, 1, 2, syn)
	short[0] = 0x44
	v6 := make([]byte, 60)
	v6[0] = 0x60
	for name, b := range map[string][]byte{"empty": {}, "length too long": long, "header too short": short, "IPv6": v6} {
		if f.allow(b, true, t0) {
			t.Errorf("%s was allowed", name)
		}
	}
}

func TestFloodIsBounded(t *testing.T) {
	f := newFilter(t, "udp", "")
	for i := range 4 * maxFlows {
		f.allow(udp(nas, me, uint16(i), uint16(i>>8)+1), true, t0)
		f.allow(udp(other, me, uint16(i), 1), true, t0)
	}
	p := f.rules.Load().peers[nas]
	if n := len(p.flows.items); n > maxFlows || n != p.flows.order.Len() {
		t.Fatalf("%d flows", n)
	}
	// A full table must not get in the way of new connections.
	run(t, f, t0, []step{{"query", udp(nas, me, 9999, 7777), true, true}, {"answer", udp(me, nas, 7777, 9999), false, true}})
	f = newFilter(t, "", "")
	for i := range 1000 {
		f.allow(udp(nas, me, 1, uint16(i)), true, t0.Add(time.Duration(i)))
	}
	if b := f.Blocks(); len(b) != maxBlocks || b[0].Service != "udp/999" || b[0].Peer != "nas" {
		t.Fatalf("%d blocks, newest %+v", len(b), b[0])
	}
}

func FuzzAllow(f *testing.F) {
	fl := newFilter(f, "udp/53, tcp/22", "icmp, udp")
	r := routeRules(f, true, "udp, icmp", "any")
	r.Peers[nas] = Peer{ID: trust.Key{2}, Name: "nas", In: set(f, "udp/53, tcp/22"), Out: set(f, "icmp, udp")}
	fl.Set(r)
	f.Add(udp(nas, desk, 1, 53), true)
	f.Add(tcp(nas, me, 1, 22, syn), true)
	f.Add(fragmented(udp(nas, me, 1, 53), 1, 0, true), true)
	f.Add(icmp(me, nas, 8, 1), false)
	f.Fuzz(func(t *testing.T, b []byte, in bool) {
		later := len(b) >= 20 && (b[6]&0x1f != 0 || b[7] != 0) // follows an approved first fragment
		if fl.allow(b, in, t0) && len(b) < 28 && !later {
			t.Fatal("allowed a packet too short to judge")
		}
	})
}

func BenchmarkTCP(b *testing.B) {
	f := newFilter(b, "tcp/22, tcp/80, tcp/443, udp/53", "")
	p := tcp(nas, me, 5, 443, ack)
	for b.Loop() {
		f.allow(p, true, t0)
	}
}

// Access is withdrawn in one direction while the other stays open widely
// enough that the old connection could pass for one opened the other way.
func TestWithdrawnOneWay(t *testing.T) {
	rules := func(in string) Rules {
		return Rules{Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, Name: "nas", In: set(t, in), Out: set(t, "any")}}}
	}
	f := New(nil, me)
	f.Set(rules("tcp/22, udp/53"))
	run(t, f, t0, []step{
		{"nas opens ssh from port 443", tcp(nas, me, 443, 22, syn), true, true},
		{"answer", tcp(me, nas, 22, 443, synack), false, true},
		{"udp in", udp(nas, me, 443, 53), true, true},
		{"udp answer", udp(me, nas, 53, 443), false, true},
		{"we open too", tcp(me, nas, 7000, 443, syn), false, true},
	})
	f.Set(rules(""))
	for _, after := range []time.Duration{0, 50 * time.Minute, 30 * time.Hour} {
		run(t, f, t0.Add(after), []step{
			{"ssh data", tcp(nas, me, 443, 22, ack), true, false},
			{"our ssh answer", tcp(me, nas, 22, 443, ack), false, false},
			{"new ssh", tcp(nas, me, 443, 22, syn), true, false},
			{"our own connection", tcp(nas, me, 443, 7000, ack), true, true},
		})
	}
	run(t, f, t0.Add(time.Second), []step{
		{"udp data", udp(nas, me, 443, 53), true, false}, {"udp answer", udp(me, nas, 53, 443), false, false},
	})
	// Later we may use the same ports for a connection of our own.
	later := t0.Add(40 * time.Hour)
	run(t, f, later, []step{
		{"we open udp", udp(me, nas, 53, 443), false, true}, {"its reply", udp(nas, me, 443, 53), true, true},
		{"we open tcp", tcp(me, nas, 22, 443, syn), false, true}, {"its reply", tcp(nas, me, 443, 22, synack), true, true},
	})
}

func TestPeerCannotHoldUDPOpen(t *testing.T) {
	f := newFilter(t, "", "udp/53")
	f.allow(udp(me, nas, 6000, 53), false, t0)
	open := 0
	for m := range 60 {
		if f.allow(udp(nas, me, 53, 6000), true, t0.Add(time.Duration(m)*time.Minute)) {
			open++
		}
	}
	if open != 3 {
		t.Fatalf("open for %d minutes after our last packet", open)
	}
}

func TestBusyPeerLosesNothing(t *testing.T) {
	f := newFilter(t, "udp", "udp/53")
	lost := 0
	for i := range 60000 { // 500 queries and fragmented datagrams per second
		now := t0.Add(time.Duration(i) * 2 * time.Millisecond)
		port := uint16(i)
		f.allow(udp(me, nas, port, 53), false, now)
		if !f.allow(udp(nas, me, 53, port), true, now.Add(time.Millisecond)) {
			lost++
		}
		big := udp(nas, me, 9, 5000)
		if !f.allow(fragmented(big, uint16(i), 0, true), true, now) || !f.allow(fragmented(big, uint16(i), 1000, false), true, now) {
			lost++
		}
	}
	if lost > 0 {
		t.Fatalf("lost %d", lost)
	}
}

func TestUnknownConnections(t *testing.T) {
	with := func(in, out, wasIn, wasOut string) *Filter {
		f := New(nil, me)
		f.Set(Rules{Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, In: set(t, in), Out: set(t, out), WasIn: set(t, wasIn), WasOut: set(t, wasOut)}}})
		return f
	}
	sshIn, sshOut := tcp(nas, me, 443, 22, ack), tcp(me, nas, 22, 443, ack)
	// nas once opened ssh from port 443. That access is gone, but we may still
	// open its port 443, so this must not be taken for our own connection.
	run(t, with("", "tcp/443", "tcp/22", "tcp/443"), t0, []step{{"withdrawn, theirs first", sshIn, true, false}, {"ours", sshOut, false, false}})
	run(t, with("", "tcp/443", "tcp/22", "tcp/443"), t0, []step{{"withdrawn, ours first", sshOut, false, false}, {"theirs", sshIn, true, false}})
	// Without such a past, a connection in progress is recognized again.
	run(t, with("", "tcp/443", "", "tcp/443"), t0, []step{{"our download", tcp(nas, me, 443, 5000, ack), true, true}, {"answer", tcp(me, nas, 5000, 443, ack), false, true}})
	run(t, with("", "tcp/443", "tcp/22", "tcp/443"), t0, []step{{"unrelated past", tcp(nas, me, 443, 5000, ack), true, true}})

	// Both sides may open broadly. Our server speaks first after a restart, and
	// then our own access is withdrawn: nas's ssh session must not be lost if
	// it was recorded, nor revived if it was not.
	f := with("tcp/22", "tcp", "tcp/22", "tcp")
	run(t, f, t0, []step{{"server speaks first", tcp(me, nas, 22, 50000, ack), false, true}, {"client", tcp(nas, me, 50000, 22, ack), true, true}})
	if n := len(f.rules.Load().peers[nas].flows.items); n != 0 {
		t.Fatal("guessed who opened an ambiguous connection")
	}
	f.allow(tcp(nas, me, 50001, 22, syn), true, t0)
	f.Set(Rules{Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, In: set(t, "tcp/22"), WasIn: set(t, "tcp/22"), WasOut: set(t, "tcp")}}})
	run(t, f, t0, []step{{"recorded session continues", tcp(me, nas, 22, 50001, ack), false, true}, {"client", tcp(nas, me, 50001, 22, ack), true, true}})
}

var (
	printer = netip.MustParseAddr("10.0.0.5")
	desk    = netip.MustParseAddr("10.0.0.9")
	outside = netip.MustParseAddr("10.0.1.1")
)

func withRoutes(t testing.TB, serve bool, office, print string) *Filter {
	f := New(nil, me)
	f.Set(routeRules(t, serve, office, print))
	return f
}

func routeRules(t testing.TB, serve bool, office, print string) Rules {
	return Rules{
		Peers: map[netip.Addr]Peer{nas: {ID: trust.Key{2}, Name: "nas"}, other: {ID: trust.Key{3}, Name: "other"}},
		Routes: []Route{
			{Name: "office", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Peer: nas, Serve: serve, Allow: set(t, office)},
			{Name: "printer", Prefix: netip.PrefixFrom(printer, 32), Peer: nas, Serve: serve, Allow: set(t, print)},
		},
	}
}

func TestUsingARoute(t *testing.T) {
	f := withRoutes(t, false, "tcp/80, udp/53, icmp", "tcp/631")
	run(t, f, t0, []step{
		{"open", tcp(me, desk, 5000, 80, syn), false, true}, {"answer", tcp(desk, me, 80, 5000, synack), true, true},
		{"another port", tcp(me, desk, 5000, 631, syn), false, false},
		{"the more specific route decides", tcp(me, printer, 5000, 631, syn), false, true},
		{"and only it", tcp(me, printer, 5000, 80, syn), false, false},
		{"outside the route", tcp(me, outside, 5000, 80, syn), false, false},
		{"host opens to us", tcp(desk, me, 5000, 22, syn), true, false},
		{"host opens to us from an allowed port", tcp(desk, me, 80, 22, syn), true, false},
		{"query", udp(me, desk, 5000, 53), false, true}, {"answer", udp(desk, me, 53, 5000), true, true},
		{"answer from another host", udp(printer, me, 53, 5000), true, false},
		{"unasked", udp(desk, me, 53, 5001), true, false},
		{"ping", icmp(me, desk, 8, 7), false, true}, {"pong", icmp(desk, me, 0, 7), true, true},
		{"pong from another host", icmp(netip.MustParseAddr("10.0.0.10"), me, 0, 7), true, false},
		{"ping us", icmp(desk, me, 8, 7), true, false},
		{"a route does not open the device itself", tcp(me, nas, 5000, 80, syn), false, false},
		{"not from our address", tcp(printer, desk, 5000, 80, syn), false, false},
	})
	run(t, f, t0, []step{{"in progress after a restart", tcp(desk, me, 80, 6000, ack), true, true}, {"answer", tcp(me, desk, 6000, 80, ack), false, true}})
	f.Set(routeRules(t, false, "udp/53", "tcp/631"))
	run(t, f, t0, []step{{"withdrawn", tcp(me, desk, 5000, 80, ack), false, false}, {"their side", tcp(desk, me, 80, 5000, ack), true, false},
		{"kept through the change", udp(desk, me, 53, 5000), true, true}})
}

func TestServingARoute(t *testing.T) {
	f := withRoutes(t, true, "tcp/80, udp/53, icmp", "")
	run(t, f, t0, []step{
		{"open", tcp(nas, desk, 5000, 80, syn), true, true}, {"answer", tcp(desk, nas, 80, 5000, synack), false, true},
		{"another port", tcp(nas, desk, 5000, 22, syn), true, false},
		{"outside the route", tcp(nas, outside, 5000, 80, syn), true, false},
		{"another device", tcp(other, desk, 5000, 80, syn), true, false},
		{"between devices", tcp(nas, other, 5000, 80, syn), true, false},
		{"host opens to the device", tcp(desk, nas, 80, 22, syn), false, false},
		{"host opens to another device", tcp(desk, other, 80, 22, syn), false, false},
		{"unasked", udp(desk, nas, 53, 5000), false, false},
		{"query", udp(nas, desk, 5000, 53), true, true}, {"answer", udp(desk, nas, 53, 5000), false, true},
		{"ping", icmp(nas, desk, 8, 7), true, true}, {"pong", icmp(desk, nas, 0, 7), false, true},
		{"a route does not open this device", tcp(nas, me, 5000, 80, syn), true, false},
		{"printer", tcp(nas, printer, 5000, 80, syn), true, false},
	})
	big := udp(nas, desk, 5000, 53)
	run(t, f, t0, []step{
		{"first fragment", fragmented(big, 9, 0, true), true, true}, {"second", fragmented(big, 9, 32, false), true, true},
		{"second to another host", fragmented(udp(nas, printer, 1, 1), 9, 32, false), true, false},
	})
	if b := f.Blocks(); b[len(b)-1].Peer != "nas" || !func() bool {
		for _, x := range b {
			if x.Inbound && x.Route == "printer" && x.Service == "tcp/80" {
				return true
			}
		}
		return false
	}() {
		t.Errorf("%+v", b)
	}
}
