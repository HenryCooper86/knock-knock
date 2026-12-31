package dns

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/HenryCooper86/knock-knock/internal/netif"
)

func ask(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func read(t *testing.T, msg []byte) (dnsmessage.Header, []netip.Addr) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		t.Fatalf("not a DNS message: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	var ips []netip.Addr
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if rh.Type != dnsmessage.TypeA {
			t.Fatalf("answer of type %v", rh.Type)
		}
		a, err := p.AResource()
		if err != nil {
			t.Fatal(err)
		}
		ips = append(ips, netip.AddrFrom4(a.A))
	}
	return h, ips
}

func TestResolverKnowsDevices(t *testing.T) {
	nas := netip.MustParseAddr("100.80.0.3")
	r := &Resolver{}
	r.SetNames(".home.internal", []netif.Name{{IP: nas, Full: "nas.home.internal", Short: "nas"}, {IP: netip.MustParseAddr("100.80.0.4"), Full: "vpn.home.internal"}})

	for _, name := range []string{"nas.home.internal.", "NAS.Home.Internal.", "nas."} {
		h, ips := read(t, r.Answer(ask(t, name, dnsmessage.TypeA)))
		if !h.Response || h.ID != 7 || h.RCode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0] != nas {
			t.Errorf("%s: got %+v %v", name, h, ips)
		}
	}
	// Another kind of record for a device that exists: no error, no answer.
	if h, ips := read(t, r.Answer(ask(t, "nas.home.internal.", dnsmessage.TypeAAAA))); h.RCode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Errorf("AAAA: got %+v %v", h, ips)
	}
	// A name of this network that no device has does not exist, and no
	// other server is asked about it.
	if h, _ := read(t, r.Answer(ask(t, "printer.home.internal.", dnsmessage.TypeA))); h.RCode != dnsmessage.RCodeNameError {
		t.Errorf("unknown device: got %v", h.RCode)
	}
	// A short name is known only if SetNames was given one.
	if h, _ := read(t, r.Answer(ask(t, "vpn.", dnsmessage.TypeA))); h.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("a short name that was left out: got %v", h.RCode)
	}
}

func TestResolverOtherNames(t *testing.T) {
	r := &Resolver{}
	r.SetNames(".home.internal", nil)
	// With no server to ask, the answer is a failure and not silence.
	h, _ := read(t, r.Answer(ask(t, "example.com.", dnsmessage.TypeA)))
	if !h.Response || h.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("got %+v", h)
	}
	if r.Answer([]byte{1, 2, 3}) != nil {
		t.Error("answered something that is no question")
	}
	answer := r.Answer(ask(t, "example.com.", dnsmessage.TypeA))
	if r.Answer(answer) != nil {
		t.Error("answered an answer")
	}
}
