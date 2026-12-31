package phone

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/netif"
)

var (
	self    = netip.MustParseAddr("100.80.0.2")
	overlay = netip.MustParsePrefix("100.80.0.0/16")
)

// fake is a tunnel device made of two channels.
type fake struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newFake() *fake {
	return &fake{in: make(chan []byte, 8), out: make(chan []byte, 8), closed: make(chan struct{})}
}

func (f *fake) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-f.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *fake) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		select {
		case f.out <- append([]byte(nil), b[offset:]...):
		case <-f.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (f *fake) File() *os.File           { return nil }
func (f *fake) MTU() (int, error)        { return netif.MTU, nil }
func (f *fake) Name() (string, error)    { return "fake", nil }
func (f *fake) Events() <-chan tun.Event { return nil }
func (f *fake) BatchSize() int           { return 1 }
func (f *fake) Close() error             { f.once.Do(func() { close(f.closed) }); return nil }

func (f *fake) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

// app builds fakes and remembers what it was asked for.
type app struct {
	mu      sync.Mutex
	configs []Config
	devices []*fake
	fail    error
}

func (a *app) Establish(c Config) (tun.Device, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return nil, a.fail
	}
	d := newFake()
	a.configs, a.devices = append(a.configs, c), append(a.devices, d)
	return d, nil
}

func (a *app) last() (Config, *fake) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.configs[len(a.configs)-1], a.devices[len(a.devices)-1]
}

// reader reads packets from the tunnel as WireGuard does.
func reader(t *Tun) <-chan []byte {
	got := make(chan []byte, 8)
	go func() {
		defer close(got)
		buf := make([]byte, 2000)
		for {
			sizes := make([]int, 1)
			if _, err := t.Read([][]byte{buf}, sizes, room); err != nil {
				return
			}
			got <- append([]byte(nil), buf[room:room+sizes[0]]...)
		}
	}()
	return got
}

func wait[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func question(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 99, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// checked verifies both checksums of a packet and returns its UDP payload.
func checked(t *testing.T, pkt []byte) []byte {
	t.Helper()
	if len(pkt) < ipv4UDP || sum(0, pkt[:20]) != 0xffff {
		t.Fatalf("bad IPv4 header: %x", pkt)
	}
	udp := pkt[20:]
	if got := sum(uint32(sum(0, pkt[12:20]))+17+uint32(len(udp)), udp); got != 0xffff {
		t.Fatalf("bad UDP checksum: %#x", got)
	}
	if int(binary.BigEndian.Uint16(pkt[2:])) != len(pkt) || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) {
		t.Fatalf("wrong lengths in %x", pkt)
	}
	return udp[8:]
}

func TestTunnelIsBuiltAndRebuilt(t *testing.T) {
	a := &app{}
	sys, tn := New(a, self, overlay, "home")
	defer tn.Close()
	got := reader(tn)

	// Nothing is read, and nothing fails, before the app has built a tunnel.
	select {
	case <-got:
		t.Fatal("read from a tunnel that does not exist")
	case <-time.After(50 * time.Millisecond):
	}
	if n, err := tn.Write([][]byte{make([]byte, room+20)}, room); n != 1 || err != nil {
		t.Fatalf("writing before the tunnel exists: %d, %v", n, err)
	}
	if err := sys.Start(); err != nil {
		t.Fatal(err)
	}
	c, first := a.last()
	want := []netip.Prefix{overlay, netip.MustParsePrefix("198.18.53.53/32")}
	if c.Address != self || c.Search != "home.internal" || c.MTU != netif.MTU || c.DNS != want[1].Addr() || len(c.Routes) != 2 || c.Routes[0] != want[0] || c.Routes[1] != want[1] {
		t.Fatalf("first tunnel: %+v", c)
	}
	pkt := datagram(self, netip.MustParseAddr("100.80.0.3"), 4000, 80, []byte("hello"))[room:]
	first.in <- pkt
	if string(wait(t, got, "a packet")) != string(pkt) {
		t.Fatal("the packet changed on the way")
	}

	// A network behind a device needs a new tunnel. The old one is closed,
	// and reading goes on with the new one.
	office := netip.MustParsePrefix("192.168.1.0/24")
	if o, _ := sys.RouteOwner(office); o != netif.Nobody {
		t.Fatalf("owner before: %v", o)
	}
	if err := sys.AddRoute(office); err != nil {
		t.Fatal(err)
	}
	c, second := a.last()
	if len(c.Routes) != 3 || c.Routes[2] != office || !first.isClosed() || second.isClosed() {
		t.Fatalf("after adding a route: %+v, old closed %v", c, first.isClosed())
	}
	if o, _ := sys.RouteOwner(office); o != netif.Ours {
		t.Fatalf("owner after: %v", o)
	}
	second.in <- pkt
	wait(t, got, "a packet from the new tunnel")
	tn.Write([][]byte{append(make([]byte, room), pkt...)}, room)
	if string(wait(t, second.out, "a packet to the system")) != string(pkt) {
		t.Fatal("wrote something else")
	}

	// If the app cannot build it, the route is not in use and the tunnel stays.
	a.fail = errors.New("no permission")
	lab := netip.MustParsePrefix("10.9.0.0/16")
	if err := sys.AddRoute(lab); err == nil {
		t.Fatal("a route was added without a tunnel for it")
	}
	if o, _ := sys.RouteOwner(lab); o != netif.Nobody || second.isClosed() {
		t.Fatalf("after a failure: owner %v, tunnel closed %v", o, second.isClosed())
	}
	if err := sys.RemoveRoute(office); err == nil {
		t.Fatal("a route was removed without a new tunnel")
	}
	a.fail = nil
	if err := sys.RemoveRoute(office); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.last(); len(c.Routes) != 2 {
		t.Fatalf("after removing the route: %+v", c)
	}
	if sys.Forward([]netip.Prefix{office}) == nil || sys.UseExit(true) == nil || sys.Forward(nil) != nil || sys.UseExit(false) != nil {
		t.Fatal("a phone took a job it cannot do, or refused to do nothing")
	}

	_, third := a.last()
	tn.Close()
	if _, open := <-got; open {
		t.Fatal("reading went on after the tunnel was closed")
	}
	if !third.isClosed() {
		t.Fatal("the last device was left open")
	}
	// A tunnel the app builds too late is closed and not used.
	late := newFake()
	tn.Swap(late)
	if !late.isClosed() {
		t.Fatal("a device given to a closed tunnel was left open")
	}
}

func TestNamesAreAnsweredInTheTunnel(t *testing.T) {
	a := &app{}
	sys, tn := New(a, self, overlay, "home")
	defer tn.Close()
	if err := sys.Start(); err != nil {
		t.Fatal(err)
	}
	c, dev := a.last()
	got := reader(tn)
	nas := netip.MustParseAddr("100.80.0.3")
	if err := sys.SetNames([]netif.Name{{IP: nas, Full: "nas.home.internal", Short: "nas"}}); err != nil {
		t.Fatal(err)
	}

	dev.in <- datagram(self, c.DNS, 40123, 53, question(t, "nas.home.internal."))[room:]
	reply := wait(t, dev.out, "an answer")
	if netip.AddrFrom4([4]byte(reply[12:16])) != c.DNS || netip.AddrFrom4([4]byte(reply[16:20])) != self {
		t.Fatalf("answer between the wrong addresses: %x", reply[:20])
	}
	if binary.BigEndian.Uint16(reply[20:]) != 53 || binary.BigEndian.Uint16(reply[22:]) != 40123 {
		t.Fatalf("answer between the wrong ports: %x", reply[20:28])
	}
	var p dnsmessage.Parser
	h, err := p.Start(checked(t, reply))
	if err != nil || h.ID != 99 || !h.Response {
		t.Fatalf("answer: %+v, %v", h, err)
	}
	p.SkipAllQuestions()
	if _, err := p.AnswerHeader(); err != nil {
		t.Fatalf("no answer in it: %v", err)
	}
	r, err := p.AResource()
	if err != nil || netip.AddrFrom4(r.A) != nas {
		t.Fatalf("answer names %v, %v", r.A, err)
	}

	// The question never reaches WireGuard. Neither does anything else sent
	// to that address, and nothing answers a question from another device.
	dev.in <- datagram(netip.MustParseAddr("100.80.0.9"), c.DNS, 40123, 53, question(t, "nas.home.internal."))[room:]
	dev.in <- datagram(self, c.DNS, 40123, 5353, []byte("x"))[room:]
	other := datagram(self, nas, 40123, 53, question(t, "nas.home.internal."))[room:]
	dev.in <- other
	if string(wait(t, got, "the packet for a peer")) != string(other) {
		t.Fatal("a packet for the DNS address was passed on")
	}
	select {
	case p := <-dev.out:
		t.Fatalf("answered what was not this device's question: %x", p)
	case <-time.After(100 * time.Millisecond):
	}

	// Servers inside the tunnel are not asked for other names: the question
	// would come back here.
	sys.SetResolvers([]netip.Addr{c.DNS, nas, netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:db8::1")})
	if was, _ := sys.SetDNS(netip.Addr{}, nil); len(was) != 1 || was[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("resolvers: %v", was)
	}
}

func TestLongAnswersAreCutShort(t *testing.T) {
	msg := truncated(question(t, "big.example."))
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Truncated || !h.Response || h.ID != 99 {
		t.Fatalf("got %+v, %v", h, err)
	}
	if truncated([]byte{1, 2}) != nil {
		t.Fatal("made an answer from nothing")
	}
}

func TestDNSAddressAvoidsTheNetwork(t *testing.T) {
	_, tn := New(&app{}, netip.MustParseAddr("198.18.0.2"), netip.MustParsePrefix("198.18.0.0/15"), "lab")
	defer tn.Close()
	if tn.dns != netip.MustParseAddr("192.0.2.53") {
		t.Fatalf("DNS address %v is inside the network", tn.dns)
	}
}

func TestDomainsWhereOnlyTheirQuestionsCome(t *testing.T) {
	host := &app{}
	sys, tn := New(host, netip.MustParseAddr("100.80.0.2"), netip.MustParsePrefix("100.80.0.0/16"), "home")
	defer tn.Close()
	corp := []netif.Zone{{Domain: "corp.example", Servers: []netip.Addr{netip.MustParseAddr("100.80.0.9")}}}

	// Signed domains that arrive before the tunnel is built are in the first one.
	sys.PerDomain = true
	if _, err := sys.SetDNS(netip.Addr{}, corp); err != nil || len(host.configs) != 0 {
		t.Fatalf("built %d tunnels before Start: %v", len(host.configs), err)
	}
	if err := sys.Start(); err != nil {
		t.Fatal(err)
	}
	if c, _ := host.last(); !slices.Equal(c.Domains, []string{"home.internal", "corp.example"}) {
		t.Fatalf("domains: %v", c.Domains)
	}
	// The same again builds nothing; a change does; every name is one entry.
	sys.SetDNS(netip.Addr{}, corp)
	if len(host.configs) != 1 {
		t.Fatalf("built %d tunnels for no change", len(host.configs))
	}
	all := append([]netif.Zone{{Domain: ".", Servers: corp[0].Servers}}, corp...)
	if _, err := sys.SetDNS(netip.Addr{}, all); err != nil {
		t.Fatal(err)
	}
	if c, _ := host.last(); len(host.configs) != 2 || !slices.Equal(c.Domains, []string{"."}) {
		t.Fatalf("%d tunnels, domains %v", len(host.configs), c.Domains)
	}

	// A system that sends every question is told no domains and is left alone.
	other := &app{}
	sys2, tn2 := New(other, netip.MustParseAddr("100.80.0.2"), netip.MustParsePrefix("100.80.0.0/16"), "home")
	defer tn2.Close()
	sys2.Start()
	sys2.SetDNS(netip.Addr{}, corp)
	if c, _ := other.last(); len(other.configs) != 1 || c.Domains != nil {
		t.Fatalf("%d tunnels, domains %v", len(other.configs), c.Domains)
	}
}

// An iPhone keeps the sockets of the program that runs a tunnel out of that
// tunnel. A question for a server that is reached through the tunnel is tied
// to it; one for any other server is left alone, and so is every question on
// a system that needs none of this.
func TestQuestionsForADeviceGoThroughTheTunnel(t *testing.T) {
	host := &app{}
	sys, tn := New(host, netip.MustParseAddr("100.80.0.2"), netip.MustParsePrefix("100.80.0.0/16"), "home")
	defer tn.Close()
	device, behind, outside := netip.MustParseAddr("100.80.0.9"), netip.MustParseAddr("192.168.20.53"), netip.MustParseAddr("9.9.9.9")
	for _, ip := range []netip.Addr{device, behind, outside} {
		if sys.control(ip) != nil {
			t.Fatalf("a socket for %v is touched where nothing asked for it", ip)
		}
	}
	bound := 0
	sys.Bind = func(syscall.RawConn) error { bound++; return nil }
	if err := sys.Start(); err != nil {
		t.Fatal(err)
	}
	if sys.control(device) == nil || sys.control(behind) != nil || sys.control(outside) != nil {
		t.Fatal("only a device of the network is in the tunnel so far")
	}
	if err := sys.AddRoute(netip.MustParsePrefix("192.168.20.0/24")); err != nil {
		t.Fatal(err)
	}
	if sys.control(behind) == nil || sys.control(outside) != nil {
		t.Fatal("a server behind a device is reached through the tunnel, one outside is not")
	}
	if err := sys.control(device)("udp4", "100.80.0.9:53", nil); err != nil || bound != 1 {
		t.Fatalf("bound %d sockets: %v", bound, err)
	}
	if err := sys.RemoveRoute(netip.MustParsePrefix("192.168.20.0/24")); err != nil || sys.control(behind) != nil {
		t.Fatalf("a route that is gone still counts: %v", err)
	}
}

// When the connection is turned off, the signed servers are dropped on the
// way out. That is no reason to build a tunnel that is about to go.
func TestNothingIsBuiltOnTheWayOut(t *testing.T) {
	host := &app{}
	sys, tn := New(host, netip.MustParseAddr("100.80.0.2"), netip.MustParsePrefix("100.80.0.0/16"), "home")
	defer tn.Close()
	sys.PerDomain = true
	corp := []netif.Zone{{Domain: "corp.example", Servers: []netip.Addr{netip.MustParseAddr("100.80.0.9")}}}
	sys.SetDNS(netip.Addr{}, corp)
	if err := sys.Start(); err != nil {
		t.Fatal(err)
	}
	sys.Stopping()
	if _, err := sys.SetDNS(netip.Addr{}, nil); err != nil || len(host.configs) != 1 {
		t.Fatalf("built %d tunnels, the last while stopping: %v", len(host.configs), err)
	}
}

// If the system does not take the new domains, it still has the old ones,
// and the same change is tried again the next time.
func TestDomainsThatWereNotTakenAreTriedAgain(t *testing.T) {
	host := &app{}
	sys, tn := New(host, netip.MustParseAddr("100.80.0.2"), netip.MustParsePrefix("100.80.0.0/16"), "home")
	defer tn.Close()
	sys.PerDomain = true
	if err := sys.Start(); err != nil {
		t.Fatal(err)
	}
	corp := []netif.Zone{{Domain: "corp.example", Servers: []netip.Addr{netip.MustParseAddr("100.80.0.9")}}}
	host.mu.Lock()
	host.fail = errors.New("not now")
	host.mu.Unlock()
	if _, err := sys.SetDNS(netip.Addr{}, corp); err == nil {
		t.Fatal("a tunnel that was not built counts as built")
	}
	host.mu.Lock()
	host.fail = nil
	host.mu.Unlock()
	if _, err := sys.SetDNS(netip.Addr{}, corp); err != nil {
		t.Fatal(err)
	}
	if c, _ := host.last(); len(host.configs) != 2 || !slices.Equal(c.Domains, []string{"home.internal", "corp.example"}) {
		t.Fatalf("%d tunnels, domains %v", len(host.configs), c.Domains)
	}
}
