package dns

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/HenryCooper86/knock-knock/internal/netif"
)

func query(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77, RecursionDesired: true})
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

func TestWhoAnswers(t *testing.T) {
	ip := netip.MustParseAddr
	f := &Forwarder{}
	f.Set([]netif.Zone{{Domain: "corp.example", Servers: []netip.Addr{ip("10.0.0.1")}}, {Domain: "lab.corp.example", Servers: []netip.Addr{ip("10.0.0.2")}}}, []netip.Addr{ip("192.168.1.1")}, nil)
	for name, want := range map[string]string{
		"corp.example.": "10.0.0.1", "WWW.Corp.Example.": "10.0.0.1", "x.lab.corp.example.": "10.0.0.2",
		"notcorp.example.": "192.168.1.1", "example.": "192.168.1.1", "corp.example.org.": "192.168.1.1",
	} {
		if got := f.servers(name); len(got) != 1 || got[0] != ip(want) {
			t.Errorf("%s is answered by %v, want %s", name, got, want)
		}
	}
	f.Set([]netif.Zone{{Domain: ".", Servers: []netip.Addr{ip("9.9.9.9")}}, {Domain: "corp.example", Servers: []netip.Addr{ip("10.0.0.1")}}}, []netip.Addr{ip("192.168.1.1")}, map[string]bool{"knock.corp.example": true})
	if got := f.servers("knock.corp.example."); got[0] != ip("192.168.1.1") {
		t.Errorf("the network's own server is looked up through the overlay: %v", got)
	}
	if got := f.servers("example.org."); got[0] != ip("9.9.9.9") {
		t.Errorf("the entry for every other name is not used: %v", got)
	}
	if got := f.servers("a.corp.example."); got[0] != ip("10.0.0.1") {
		t.Errorf("the entry for every other name won: %v", got)
	}
}

func TestQuestionAndFailure(t *testing.T) {
	msg := query(t, "printer.corp.example.")
	if name, ok := question(msg); !ok || name != "printer.corp.example." {
		t.Fatalf("%q %v", name, ok)
	}
	out := failure(msg)
	var p dnsmessage.Parser
	h, err := p.Start(out)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeServerFailure || h.ID != 77 {
		t.Fatalf("%+v %v", h, err)
	}
	if !answers(out, msg) {
		t.Error("a failure is not taken for an answer")
	}
	if _, ok := question(out); ok {
		t.Error("a response was taken for a question")
	}
	if _, ok := question([]byte("not a question")); ok {
		t.Error("nonsense was taken for a question")
	}
	other := query(t, "printer.corp.example.")
	other[1]++
	other[2] |= 0x80
	if answers(other, msg) {
		t.Error("an answer to another question was accepted")
	}
}

// The forwarder passes a question to the zone's server and refuses askers
// that are not this device.
func TestForward(t *testing.T) {
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := up.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			buf[2] |= 0x80
			up.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	msg := query(t, "a.corp.example.")
	if out := exchange("udp4", up.LocalAddr().(*net.UDPAddr).AddrPort(), msg, nil); !answers(out, msg) {
		t.Fatalf("no answer: %x", out)
	}
	f := &Forwarder{self: netip.MustParseAddr("100.80.0.2")}
	if f.own(netip.MustParseAddr("100.80.0.3")) || !f.own(netip.MustParseAddr("100.80.0.2")) || !f.own(netip.MustParseAddr("::ffff:100.80.0.2")) {
		t.Error("wrong idea of who this device is")
	}
}
