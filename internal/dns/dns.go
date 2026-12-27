// Package dns answers this device's own DNS questions by passing each one to
// the servers that the network's signed log names for it.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"knock-knock/internal/netif"
)

const (
	patience = 2 * time.Second // per server
	maxBusy  = 256
)

// Forwarder listens on one of this device's own addresses.
type Forwarder struct {
	self netip.Addr
	udp  *net.UDPConn
	tcp  *net.TCPListener
	busy chan struct{}

	mu    sync.Mutex
	zones []netif.Zone
	other []netip.Addr // for names outside every zone
	usual map[string]bool
}

// Listen starts answering at self, port 53. Until Set is called every
// question fails.
func Listen(self netip.Addr) (*Forwarder, error) {
	at := netip.AddrPortFrom(self, 53)
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(at))
	if err != nil {
		return nil, err
	}
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(at))
	if err != nil {
		udp.Close()
		return nil, err
	}
	f := &Forwarder{self: self, udp: udp, tcp: tcp, busy: make(chan struct{}, maxBusy)}
	go f.serveUDP()
	go f.serveTCP()
	return f, nil
}

// Set replaces who answers what. A zone for "." answers every name that no
// other zone covers; without one, other does. The names in usual always go to
// other: they are the network's own servers, which this device has to find
// whatever state the overlay is in, and which it does not reach through it.
func (f *Forwarder) Set(zones []netif.Zone, other []netip.Addr, usual map[string]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.zones, f.other, f.usual = zones, other, usual
}

func (f *Forwarder) Close() {
	f.udp.Close()
	f.tcp.Close()
}

// servers returns who answers for name: the zone with the longest match.
func (f *Forwarder) servers(name string) []netip.Addr {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	f.mu.Lock()
	defer f.mu.Unlock()
	best, out := -1, f.other
	if f.usual[name] {
		return out
	}
	for _, z := range f.zones {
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

// own reports whether a question comes from this device. Other devices must
// not get to use it as a way to the servers it may reach.
func (f *Forwarder) own(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip == f.self || ip.IsLoopback()
}

func question(msg []byte) (string, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return "", false
	}
	q, err := p.Question()
	if err != nil {
		return "", false
	}
	return q.Name.String(), true
}

// failure is an answer that says the question could not be answered.
func failure(msg []byte) []byte {
	out := make([]byte, len(msg))
	copy(out, msg)
	out[2] |= 0x80                         // a response
	out[3] = out[3]&^0x0f | 0x02           // server failure
	out[3] |= 0x80                         // recursion available
	binary.BigEndian.PutUint16(out[6:], 0) // only the question follows
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

func (f *Forwarder) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, from, err := f.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n < 12 || !f.own(from.Addr()) {
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		select {
		case f.busy <- struct{}{}:
		default:
			continue // the asker tries again
		}
		go func() {
			defer func() { <-f.busy }()
			name, ok := question(msg)
			if !ok {
				return
			}
			out := f.ask("udp4", name, msg)
			if out == nil {
				out = failure(msg)
			}
			f.udp.WriteToUDPAddrPort(out, from)
		}()
	}
}

func (f *Forwarder) serveTCP() {
	for {
		c, err := f.tcp.AcceptTCP()
		if err != nil {
			return
		}
		if from := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(); !f.own(from) {
			c.Close()
			continue
		}
		select {
		case f.busy <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-f.busy }()
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				msg, err := readFramed(c)
				if err != nil || len(msg) < 12 {
					return
				}
				name, ok := question(msg)
				if !ok {
					return
				}
				out := f.ask("tcp4", name, msg)
				if out == nil {
					out = failure(msg)
				}
				if writeFramed(c, out) != nil {
					return
				}
			}
		}()
	}
}

func readFramed(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeFramed(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("too long")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}

// ask passes a question to each server in turn and returns the first answer.
// Each attempt uses a new socket, so the port cannot be guessed, and only the
// server that was asked can answer.
func (f *Forwarder) ask(network, name string, msg []byte) []byte {
	for _, ip := range f.servers(name) {
		if ip == f.self {
			continue
		}
		if out := exchange(network, netip.AddrPortFrom(ip, 53), msg); out != nil {
			return out
		}
	}
	return nil
}

func exchange(network string, to netip.AddrPort, msg []byte) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, network, to.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(patience))
	if network == "tcp4" {
		if writeFramed(c, msg) != nil {
			return nil
		}
		out, err := readFramed(c)
		if err != nil || !answers(out, msg) {
			return nil
		}
		return out
	}
	if _, err := c.Write(msg); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		if answers(buf[:n], msg) {
			return buf[:n]
		}
	}
}

// answers reports whether out is a response to the question in msg.
func answers(out, msg []byte) bool {
	return len(out) >= 12 && out[0] == msg[0] && out[1] == msg[1] && out[2]&0x80 != 0
}
