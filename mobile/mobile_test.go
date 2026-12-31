package mobile

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/oidc"
	"github.com/HenryCooper86/knock-knock/internal/oidc/oidctest"
	"github.com/HenryCooper86/knock-knock/internal/phone"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/server"
	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// network is a server and an admin, with rules that allow everything.
type network struct {
	*testing.T
	server trust.Server
	admin  ed25519.PrivateKey
	client *api.Client
	log    *trust.Log
}

func (n *network) ok(err error) {
	n.Helper()
	if err != nil {
		n.Fatal(err)
	}
}

func newNetwork(t *testing.T) *network {
	n := &network{T: t, admin: trust.NewSigningKey()}
	key := trust.NewSigningKey()
	srv, err := server.Open(server.Config{Path: filepath.Join(t.TempDir(), "s.db"), Heartbeat: 50 * time.Millisecond})
	n.ok(err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	n.ok(err)
	cfg, err := transport.ServerConfig(key)
	n.ok(err)
	front := &http.Server{TLSConfig: cfg, TLSNextProto: srv.NextProtos(), Handler: srv.Handler()}
	go front.ServeTLS(ln, "", "")
	t.Cleanup(func() { front.Close(); srv.Close() })
	n.server = trust.Server{Addr: ln.Addr().String(), Key: trust.PublicKey(key)}

	n.log, err = trust.Create(n.admin, "home", netip.MustParsePrefix("100.80.0.0/16"))
	n.ok(err)
	n.client, err = api.NewClient(n.admin, n.server)
	n.ok(err)
	code, _ := srv.ClaimCode()
	n.ok(n.client.Claim(t.Context(), code, n.log.Since(0)[0]))
	p, _, err := policy.Parse("allow * -> *: any", n.log.Devices(), n.log.Routes())
	n.ok(err)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignPolicy(n.admin, p) })
	return n
}

func (n *network) submit(sign func(*trust.Log) (trust.Signed, error)) {
	n.Helper()
	n.ok(node.Submit(n.Context(), n.client, n.log.ID(), n.log, sign))
}

// invite returns a link that lets one device in without approval.
func (n *network) invite() link.Link {
	n.Helper()
	k := trust.NewSigningKey()
	n.submit(func(g *trust.Log) (trust.Signed, error) {
		return g.SignInvite(n.admin, trust.Invite{Key: trust.PublicKey(k), Uses: 1, Expires: time.Now().Unix() + 3600})
	})
	return link.Link{Kind: link.Invite, Servers: []trust.Server{n.server}, Network: n.log.ID(), Secret: trust.Key(k.Seed())}
}

// computer runs a device as a computer does, on a tunnel made of channels,
// and returns its address and the packets that reach it.
func (n *network) computer(name string) (netip.Addr, <-chan []byte) {
	n.Helper()
	dir := node.Dir(n.TempDir())
	d, err := node.Join(n.Context(), dir, n.invite(), name, -1, nil, nil)
	n.ok(err)
	ch := tuntest.NewChannelTUN()
	got := make(chan []byte, 64)
	go drain(n.Context(), ch, got)
	a, err := node.NewAgent(node.Options{Dir: dir, Tun: ch.TUN()})
	n.ok(err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	n.Cleanup(func() { cancel(); <-done; a.Close() })
	return d.IP, got
}

// drain reads what WireGuard hands to the system. The fake tunnel blocks
// WireGuard until someone does.
func drain(ctx context.Context, ch *tuntest.ChannelTUN, got chan<- []byte) {
	for {
		select {
		case p := <-ch.Inbound:
			select {
			case got <- p:
			default:
			}
		case <-ctx.Done():
			return
		}
	}
}

// app is the phone app: it builds tunnels made of channels.
type app struct {
	ctx context.Context
	got chan []byte

	mu      sync.Mutex
	configs []phone.Config
	tunnels []*tuntest.ChannelTUN
	fail    error
}

func (a *app) Establish(config string) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return 0, a.fail
	}
	var c phone.Config
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return 0, err
	}
	ch := tuntest.NewChannelTUN()
	go drain(a.ctx, ch, a.got)
	a.configs, a.tunnels = append(a.configs, c), append(a.tunnels, ch)
	return len(a.tunnels) - 1, nil
}

func (a *app) last() (phone.Config, *tuntest.ChannelTUN) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.configs[len(a.configs)-1], a.tunnels[len(a.tunnels)-1]
}

// deliver sends msg into a tunnel until want comes out of got.
func deliver(t *testing.T, into chan<- []byte, msg []byte, got <-chan []byte, want func([]byte) bool, what string) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case into <- msg:
		case <-deadline:
			t.Fatalf("timed out sending %s", what)
		}
		select {
		case p := <-got:
			if want(p) {
				return
			}
		case <-tick.C:
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// udp builds an IPv4 UDP packet without checksums, which IPv4 allows for UDP
// and which nothing here verifies in the header.
func udp(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

func TestPhone(t *testing.T) {
	n := newNetwork(t)
	nas, atNAS := n.computer("nas")

	a := &app{ctx: t.Context(), got: make(chan []byte, 64)}
	real := open
	open = func(fd int) (tun.Device, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.tunnels[fd].TUN(), nil
	}
	t.Cleanup(func() { open = real })

	dir := filepath.Join(t.TempDir(), "knock")
	if Enrolled(dir) != "" {
		t.Fatal("enrolled before joining")
	}
	if _, err := Start(dir, a, "android", "16", "", ""); err == nil {
		t.Fatal("started without having joined")
	}
	if _, err := Join(dir, "knock://nonsense", "pixel", nil); err == nil {
		t.Fatal("joined with a link that is none")
	}
	if _, err := Join(dir, n.invite().String(), "My Phone", nil); err == nil {
		t.Fatal("joined under a name no device may have")
	}
	recover := link.Link{Kind: link.Recover, Servers: []trust.Server{n.server}, Network: n.log.ID(), Secret: trust.Key(trust.NewSigningKey().Seed())}
	if _, err := Join(dir, recover.String(), "pixel", nil); err == nil {
		t.Fatal("a phone took a link that holds an owner's key")
	}
	if info, err := LinkInfo(n.invite().String()); err != nil || !strings.Contains(info, `"kind":"invite"`) || !strings.Contains(info, n.server.Addr) {
		t.Fatalf("LinkInfo: %s, %v", info, err)
	}
	out, err := Join(dir, "  "+n.invite().String()+"\n", "pixel", nil)
	n.ok(err)
	var me enrolled
	n.ok(json.Unmarshal([]byte(out), &me))
	if me.Name != "pixel" || me.Network != "home" || !me.IP.IsValid() || Enrolled(dir) != out {
		t.Fatalf("joined as %s; Enrolled says %s", out, Enrolled(dir))
	}

	a.fail = errors.New("the person said no")
	if _, err := Start(dir, a, "android", "16", "", ""); err == nil || !strings.Contains(err.Error(), "the person said no") {
		t.Fatalf("started without a tunnel: %v", err)
	}
	a.fail = nil
	s, err := Start(dir, a, "android", "16 (beta)", "192.168.1.7/24, fe80::1/64 nonsense", "192.168.1.1,2001:db8::1")
	n.ok(err)
	defer s.Stop()
	if _, err := Start(dir, a, "android", "16", "", ""); err == nil {
		t.Fatal("the same device was started twice")
	}
	if Forget(dir) == nil {
		t.Fatal("forgot a device that is running")
	}
	c, phoneTun := a.last()
	if c.Address != me.IP || c.Search != "home.internal" || len(c.Routes) != 2 || c.Routes[0] != netip.MustParsePrefix("100.80.0.0/16") || c.Routes[1].Addr() != c.DNS {
		t.Fatalf("tunnel: %+v", c)
	}

	// The phone reaches a computer, and the computer the phone.
	ping := tuntest.Ping(nas, me.IP)
	deliver(t, phoneTun.Outbound, ping, atNAS, func(p []byte) bool { return string(p) == string(ping) }, "a ping at the nas")

	// It says what it runs, with only what an announcement may carry.
	var st node.Status
	n.ok(json.Unmarshal([]byte(s.Status()), &st))
	if st.Name != "pixel" || st.Report.System != "android" || st.Report.Release != "16" || st.Report.Knock == "" {
		t.Fatalf("status: %+v", st)
	}
	if len(st.Peers) != 1 || st.Peers[0].Name != "nas" || !st.Peers[0].Connected {
		t.Fatalf("peers: %+v", st.Peers)
	}

	// The other device's name is answered inside the tunnel, once the
	// device has told its system about it.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 5, RecursionDesired: true})
	b.StartQuestions()
	n.ok(b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("nas.home.internal."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	q, err := b.Finish()
	n.ok(err)
	deliver(t, phoneTun.Outbound, udp(me.IP, c.DNS, 40000, 53, q), a.got, func(p []byte) bool {
		if len(p) < 28 || netip.AddrFrom4([4]byte(p[12:16])) != c.DNS {
			return false
		}
		var parser dnsmessage.Parser
		if h, err := parser.Start(p[28:]); err != nil || h.ID != 5 || h.RCode != dnsmessage.RCodeSuccess {
			return false
		}
		parser.SkipAllQuestions()
		if _, err := parser.AnswerHeader(); err != nil {
			return false
		}
		r, err := parser.AResource()
		return err == nil && netip.AddrFrom4(r.A) == nas
	}, "the address of nas.home.internal")

	s.Stop()
	if why := s.Ended(); why != "" {
		t.Fatalf("a session that was stopped says it ended because: %s", why)
	}
	n.ok(Forget(dir))
	if Enrolled(dir) != "" {
		t.Fatal("still enrolled after forgetting")
	}
	n.ok(Forget(dir))
}

func TestDeviceName(t *testing.T) {
	for in, want := range map[string]string{
		"Pixel 9 Pro": "pixel-9-pro", "  SM-G991B ": "sm-g991b", "": "phone", "!!!": "phone", "Ana's iPhone": "ana-s-iphone",
		strings.Repeat("a", 80): strings.Repeat("a", 63),
	} {
		if got := DeviceName(in); got != want {
			t.Errorf("DeviceName(%q) = %q, want %q", in, got, want)
		}
	}
}

type stopsAtTheCode struct {
	silent
	code chan string
}

func (s stopsAtTheCode) Code(code string) {
	s.code <- code
	CancelJoin()
}

// silent is an app that has nothing to do with signing in.
type silent struct{}

func (silent) Offer(string)       {}
func (silent) Open(string)        {}
func (silent) Close()             {}
func (silent) SignedIn(string)    {}
func (silent) NotSignedIn(string) {}

// screen is an app that notes what it is told.
type screen struct{ code, offer, open, signed, failed, closed chan string }

func newScreen() screen {
	c := func() chan string { return make(chan string, 8) }
	return screen{c(), c(), c(), c(), c(), c()}
}

func (s screen) Code(code string)       { s.code <- code }
func (s screen) Offer(at string)        { s.offer <- at }
func (s screen) Open(url string)        { s.open <- url }
func (s screen) Close()                 { s.closed <- "" }
func (s screen) SignedIn(email string)  { s.signed <- email }
func (s screen) NotSignedIn(why string) { s.failed <- why }

// A person signs in on a phone while it waits to be let in, and the admin
// sees who is asking. They may close the browser, and be refused, and try
// again; and a wait that was cut off carries on without asking them twice.
func TestSignInOnAPhone(t *testing.T) {
	n := newNetwork(t)
	p := oidctest.New(t)
	n.submit(func(l *trust.Log) (trust.Signed, error) { return l.SignSignIn(n.admin, p.Config) })
	_, entry := n.log.SignIn()
	ask := link.Link{Kind: link.Join, Servers: []trust.Server{n.server}, Network: n.log.ID(), SignIn: trust.EntryHash(entry)}
	if info, err := LinkInfo(ask.String()); err != nil || !strings.Contains(info, `"sign_in":true`) {
		t.Fatalf("the link says %s %v", info, err)
	}
	if info, _ := LinkInfo(n.invite().String()); !strings.Contains(info, `"sign_in":false`) {
		t.Fatalf("an invite says %s", info)
	}
	dir := filepath.Join(t.TempDir(), "knock")
	type result struct {
		out string
		err error
	}
	join := func(app Asker) <-chan result {
		done := make(chan result, 1)
		go func() { out, err := Join(dir, ask.String(), "pixel", app); done <- result{out, err} }()
		return done
	}
	get := func(c <-chan string, what string) string {
		t.Helper()
		select {
		case s := <-c:
			return s
		case <-time.After(20 * time.Second):
			t.Fatalf("the app was not told %s", what)
			return ""
		}
	}
	app := newScreen()
	SignIn() // nothing is waiting for it yet
	done := join(app)
	code := get(app.code, "the code")
	if at := get(app.offer, "that it can sign in"); "http://"+at != p.Config.Issuer {
		t.Fatalf("offered to sign in at %q", at)
	}
	// Nothing opens until the person asks for it.
	select {
	case u := <-app.open:
		t.Fatalf("opened %s unasked", u)
	case <-time.After(300 * time.Millisecond):
	}

	// They open the browser and close it again.
	SignIn()
	first := get(app.open, "the page to open")
	BrowserClosed()
	if why := get(app.failed, "that nobody signed in"); why != "" {
		t.Fatalf("closing the browser was called a failure: %q", why)
	}
	get(app.closed, "to close the browser")

	// The provider refuses them.
	p.Refuse.Store(true)
	SignIn()
	u := get(app.open, "the page to open")
	if u == first {
		t.Fatal("the second try used the first try's page")
	}
	go http.Get(u)
	if why := get(app.failed, "that the provider refused"); !strings.Contains(why, "access_denied") {
		t.Fatalf("a refusal was reported as %q", why)
	}
	// The browser is said to be done with when the answer comes, and again
	// when the try has ended.
	get(app.closed, "to close the browser")
	get(app.closed, "to close the browser")

	// They sign in. Closing the browser after the answer undoes nothing.
	p.Refuse.Store(false)
	hold := make(chan struct{})
	p.Hold.Store(&hold)
	SignIn()
	go http.Get(get(app.open, "the page to open"))
	get(app.closed, "to close the browser")
	BrowserClosed()
	close(hold)
	if who := get(app.signed, "who signed in"); who != p.Email {
		t.Fatalf("signed in as %q", who)
	}
	waiting := func() api.JoinBody {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			list, err := n.client.Pending(t.Context())
			n.ok(err)
			if len(list) == 1 && list[0].IDToken != "" {
				return list[0]
			}
		}
		t.Fatal("the admin was not shown who is asking")
		return api.JoinBody{}
	}
	b := waiting()
	if trust.JoinFingerprint(b.Entry) != code {
		t.Fatalf("the request is not the one with code %s", code)
	}
	if who, err := oidc.NewVerifier(p.Config).Verify(t.Context(), b.IDToken, trust.JoinNonce(b.Entry)); err != nil || who.Email != p.Email {
		t.Fatalf("the admin's computer reads %+v %v", who, err)
	}

	// The phone puts the app aside and the wait is cut off. It carries on
	// with the same person, who is not asked again.
	CancelJoin()
	if r := <-done; r.err == nil || r.err.Error() != "stopped waiting" {
		t.Fatalf("the wait did not stop: %v", r.err)
	}
	again := newScreen()
	done = join(again)
	if get(again.code, "the code") != code || get(again.signed, "who signed in") != p.Email {
		t.Fatal("the wait that carried on is another one")
	}
	select {
	case at := <-again.offer:
		t.Fatalf("offered to sign in at %s again", at)
	default:
	}
	b = waiting()
	n.submit(func(l *trust.Log) (trust.Signed, error) {
		return l.SignOwnedDevice(n.admin, b.Entry, p.Email, time.Time{})
	})
	r := <-done
	n.ok(r.err)
	if !strings.Contains(r.out, `"name":"pixel"`) {
		t.Fatalf("joined as %s", r.out)
	}
	for _, d := range n.log.Devices() {
		if d.Name == "pixel" && d.Owner != p.Email {
			t.Fatalf("the device's owner is %q", d.Owner)
		}
	}
	SignIn() // and nothing waits for it any more
	BrowserClosed()
}

// Someone starts to join one network, gives up while waiting to be let in,
// and then uses a link to another. What the first try left behind does not
// stand in the way: on a phone nobody could clear it away.
func TestAJoinThatWasGivenUpDoesNotStandInTheWay(t *testing.T) {
	first, second := newNetwork(t), newNetwork(t)
	dir := filepath.Join(t.TempDir(), "knock")
	ask := link.Link{Kind: link.Join, Servers: []trust.Server{first.server}, Network: first.log.ID()}
	asker := stopsAtTheCode{code: make(chan string, 1)}
	if _, err := Join(dir, ask.String(), "pixel", asker); err == nil || err.Error() != "stopped waiting" {
		t.Fatalf("the wait did not stop: %v", err)
	}
	code := <-asker.code
	// The same network again carries on: it is the same device, so the same code.
	if _, err := Join(dir, ask.String(), "pixel", asker); err == nil || <-asker.code != code {
		t.Fatalf("a second try for the same network began anew: %v", err)
	}
	out, err := Join(dir, second.invite().String(), "pixel", nil)
	second.ok(err)
	if !strings.Contains(out, `"name":"pixel"`) || Enrolled(dir) == "" {
		t.Fatalf("joined as %s", out)
	}
	// A device that is in a network is not taken out of it by a link.
	if _, err := Join(dir, ask.String(), "pixel", nil); err == nil || Enrolled(dir) == "" {
		t.Fatalf("a link to another network undid this one: %v", err)
	}
}
