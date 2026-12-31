package dns

import (
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/HenryCooper86/knock-knock/internal/netif"
)

// nameTTL is short, because a device's address is gone when it is removed.
const nameTTL = 30

// Resolver answers DNS questions that reach it as messages, without a socket
// of its own. It is for systems that have no hosts file to write and cannot
// be told to ask different servers for different names: there every question
// of the device comes here.
//
// It knows the devices' names itself. Other names go to the signed servers of
// the zone they are in, and the rest to the servers the device would ask
// without this program.
type Resolver struct {
	// Control, if set, is asked before a question is sent on to a server,
	// and may return what is done to the socket first. A phone uses it
	// where a program's sockets stay out of its own tunnel. Set it before
	// the first question.
	Control func(server netip.Addr) func(network, address string, c syscall.RawConn) error

	mu     sync.Mutex
	names  map[string]netip.Addr
	domain string // names under it are this network's, so no other server is asked
	zones  []netif.Zone
	other  []netip.Addr
}

// SetNames replaces the names of devices. domain is what they all end in,
// with its leading dot.
func (r *Resolver) SetNames(domain string, names []netif.Name) {
	m := map[string]netip.Addr{}
	for _, n := range names {
		if !n.IP.Is4() {
			continue
		}
		m[strings.ToLower(n.Full)] = n.IP
		if n.Short != "" {
			m[strings.ToLower(n.Short)] = n.IP
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names, r.domain = m, strings.ToLower(domain)
}

// SetZones replaces the signed servers.
func (r *Resolver) SetZones(zones []netif.Zone) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zones = zones
}

// SetOther replaces the servers for every other name.
func (r *Resolver) SetOther(servers []netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.other = servers
}

// Other returns the servers for every other name.
func (r *Resolver) Other() []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.other
}

// Answer returns the response to one question, or nil if msg is not a
// question. It waits for other servers, so call it once per question.
func (r *Resolver) Answer(msg []byte) []byte {
	if len(msg) < 12 {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	r.mu.Lock()
	ip, known := r.names[name]
	ours := known || (r.domain != "" && strings.HasSuffix(name, r.domain))
	servers := choose(name, r.zones, r.other, nil)
	r.mu.Unlock()
	if ours && q.Class == dnsmessage.ClassINET {
		return local(h, q, ip, known)
	}
	for _, s := range servers {
		var control func(string, string, syscall.RawConn) error
		if r.Control != nil {
			control = r.Control(s)
		}
		if out := exchange("udp4", netip.AddrPortFrom(s, 53), msg, control); out != nil {
			return out
		}
	}
	return failure(msg)
}

// local answers for one of this network's names: its address, nothing for
// another kind of record, or that there is no such name.
func local(h dnsmessage.Header, q dnsmessage.Question, ip netip.Addr, known bool) []byte {
	out := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	if !known {
		out.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, out)
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q) != nil {
		return nil
	}
	if known && q.Type == dnsmessage.TypeA {
		if b.StartAnswers() != nil || b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: nameTTL}, dnsmessage.AResource{A: ip.As4()}) != nil {
			return nil
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil
	}
	return msg
}

// choose returns who answers for name, which is in lower case and has no
// final dot: the servers of the zone with the longest match, or other. The
// names in usual always go to other.
func choose(name string, zones []netif.Zone, other []netip.Addr, usual map[string]bool) []netip.Addr {
	best, out := -1, other
	if usual[name] {
		return out
	}
	for _, z := range zones {
		n := len(z.Domain)
		if z.Domain == "." {
			n = 0
		} else if name != z.Domain && !strings.HasSuffix(name, "."+z.Domain) {
			continue
		}
		if n > best {
			best, out = n, z.Servers
		}
	}
	return out
}
