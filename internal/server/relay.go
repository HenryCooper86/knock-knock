package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/relay"
	"github.com/HenryCooper86/knock-knock/internal/stun"
	"github.com/HenryCooper86/knock-knock/internal/transport"
)

type relayConn struct {
	queue *relay.Queue
	stop  context.CancelFunc
}

// NextProtos adds the relay and Raft to an HTTP server on the same port.
func (s *Server) NextProtos() map[string]func(*http.Server, *tls.Conn, http.Handler) {
	return map[string]func(*http.Server, *tls.Conn, http.Handler){
		transport.RelayProtocol:    func(_ *http.Server, c *tls.Conn, _ http.Handler) { s.serveRelay(c, false) },
		transport.RelayForProtocol: func(_ *http.Server, c *tls.Conn, _ http.Handler) { s.serveRelay(c, true) },
		transport.RaftProtocol:     func(_ *http.Server, c *tls.Conn, _ http.Handler) { s.serveRaft(c) },
	}
}

// serveRelay handles a device's connection, or one that another server passes on.
func (s *Server) serveRelay(c *tls.Conn, passedOn bool) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cs := c.ConnectionState()
	who, err := transport.PeerKey(&cs)
	if err != nil {
		return
	}
	var conn net.Conn = c
	if passedOn {
		if !s.isPeer(who) {
			return
		}
		conn = peerConn{c, s, who, nil}
		if _, err := io.ReadFull(c, who[:]); err != nil {
			return
		}
	}
	c.SetDeadline(time.Time{})
	l, err := s.turn(s.ctx, passedOn)
	if err != nil {
		return
	}
	ctx, stop := context.WithCancel(s.ctx)
	defer stop()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	me := &relayConn{queue: relay.NewQueue(), stop: stop}

	// s.mu makes the check and registration atomic with revocation.
	s.mu.Lock()
	if err := s.require(who, device); err != nil || l == nil && !s.active {
		s.mu.Unlock()
		return
	}
	if l != nil {
		s.mu.Unlock()
		s.passRelay(l, who, c)
		return
	}
	s.relayMu.Lock()
	if old := s.relays[who]; old != nil {
		old.stop()
	}
	s.relays[who] = me
	s.relayMu.Unlock()
	s.mu.Unlock()
	defer func() {
		s.relayMu.Lock()
		if s.relays[who] == me {
			delete(s.relays, who)
		}
		s.relayMu.Unlock()
	}()

	go func() {
		defer stop()
		relay.WriteLoop(ctx, c, me.queue)
	}()
	r := bufio.NewReaderSize(conn, 64<<10)
	for {
		c.SetReadDeadline(time.Now().Add(relay.ReadTimeout))
		f, err := relay.Read(r)
		if err != nil {
			return
		}
		to := me
		if !f.Key.IsZero() {
			s.relayMu.RLock()
			to = s.relays[f.Key]
			s.relayMu.RUnlock()
			f.Key = who // receivers see the authenticated sender
		} else {
			f.Packet = nil
		}
		if to != nil {
			to.queue.Push(f.Key, f)
		}
	}
}

// dropRelays disconnects devices that are no longer enrolled. Callers hold s.mu.
func (s *Server) dropRelays() {
	s.relayMu.RLock()
	defer s.relayMu.RUnlock()
	for id, c := range s.relays {
		if _, ok := s.log.Device(id); !ok {
			c.stop()
		}
	}
}

// ServeSTUN tells devices their public address. Replies are never more than
// about twice the size of a request, so it is a poor traffic amplifier.
func ServeSTUN(ctx context.Context, pc *net.UDPConn) {
	defer context.AfterFunc(ctx, func() { pc.Close() })()
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Debug("stun", "err", err)
			time.Sleep(10 * time.Millisecond) // never spin on a persistent error
			continue
		}
		if r := stun.Respond(buf[:n], netip.AddrPortFrom(from.Addr().Unmap(), from.Port())); r != nil {
			pc.WriteToUDPAddrPort(r, from)
		}
	}
}
