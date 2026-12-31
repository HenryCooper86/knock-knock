// Package relay carries WireGuard packets over the control server's TLS port
// for devices that cannot reach each other directly. The packets are already
// encrypted between the devices, so the relay cannot read or alter them.
package relay

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const (
	// MaxPacket exceeds any packet the overlay MTU can produce.
	MaxPacket = 2048

	keepaliveEvery = 15 * time.Second
	// ReadTimeout ends a connection that has gone silent.
	ReadTimeout  = 40 * time.Second
	writeTimeout = 10 * time.Second
	checkAfter   = 3 * time.Second
	checkTimeout = 4 * time.Second
)

// A Frame is a packet plus its destination (to the relay) or source (from it).
// A zero key marks a keepalive, which the relay echoes.
type Frame struct {
	Key    trust.Key
	Packet []byte
}

// Read reads one frame. The packet is freshly allocated.
func Read(r *bufio.Reader) (f Frame, err error) {
	var h [34]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return f, err
	}
	n := binary.BigEndian.Uint16(h[:])
	if n > MaxPacket {
		return f, errors.New("relay frame is too large")
	}
	f.Key = trust.Key(h[2:])
	f.Packet = make([]byte, n)
	_, err = io.ReadFull(r, f.Packet)
	return f, err
}

// Steady allows each write its own time limit, so a busy connection is only cut
// if it stops making progress.
type Steady struct{ net.Conn }

func (s Steady) Write(b []byte) (int, error) {
	s.SetWriteDeadline(time.Now().Add(writeTimeout))
	return s.Conn.Write(b)
}

// WriteLoop sends queued frames until ctx ends, batching what is ready.
func WriteLoop(ctx context.Context, c net.Conn, q *Queue) error {
	w := bufio.NewWriterSize(Steady{c}, 32<<10)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-q.ready:
			for f, ok := q.pop(); ok; f, ok = q.pop() {
				var h [34]byte
				binary.BigEndian.PutUint16(h[:], uint16(len(f.Packet)))
				copy(h[2:], f.Key[:])
				w.Write(h[:])
				if _, err := w.Write(f.Packet); err != nil {
					return err
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
}

// Client keeps a connection to the relay.
type Client struct {
	servers   func() []trust.Server
	priv      ed25519.PrivateKey
	out       *Queue
	receive   func(Frame)
	onConnect func()
	connected atomic.Bool
	hurry     chan struct{} // skips the reconnect delay

	checkAfter, checkTimeout time.Duration

	mu       sync.Mutex
	conn     net.Conn // current connection, if any
	checking bool     // a reply is due within checkTimeout
	heard    time.Time
}

// NewClient returns a client that authenticates as priv to one of the servers
// at a time, moving on when a connection fails. receive is called for
// every packet and onConnect each time the relay becomes available.
func NewClient(servers func() []trust.Server, priv ed25519.PrivateKey, receive func(Frame), onConnect func()) *Client {
	return &Client{servers: servers, priv: priv, out: NewQueue(), hurry: make(chan struct{}, 1), receive: receive, onConnect: onConnect,
		checkAfter: checkAfter, checkTimeout: checkTimeout}
}

// Connected reports whether packets can currently be relayed.
func (c *Client) Connected() bool { return c.connected.Load() }

// Send queues a copy of packet. Like UDP, it drops when it cannot keep up.
func (c *Client) Send(to trust.Key, packet []byte) {
	if !c.Connected() || len(packet) > MaxPacket {
		return
	}
	c.out.Push(to, Frame{to, append([]byte(nil), packet...)})
}

// Reconnect replaces the connection at once, for use after a network change.
func (c *Client) Reconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.Close()
	}
	select {
	case c.hurry <- struct{}{}:
	default:
	}
}

// Hurry tries the servers again now if there is no connection, and not after
// the wait that grew while they were away. It is for the moment something
// says that a server is back, or that the relay is needed.
func (c *Client) Hurry() {
	if c.Connected() {
		return
	}
	select {
	case c.hurry <- struct{}{}:
	default:
	}
}

// Check makes sure a quiet relay still answers, and reconnects if it does not.
func (c *Client) Check() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil || c.checking || time.Since(c.heard) < c.checkAfter {
		return
	}
	c.checking = true
	c.conn.SetReadDeadline(time.Now().Add(c.checkTimeout))
	c.out.Push(trust.Key{}, Frame{})
}

// Run connects and reconnects until ctx ends.
func (c *Client) Run(ctx context.Context) {
	backoff := time.Second
	for i := 0; ctx.Err() == nil; i++ {
		start := time.Now()
		servers := c.servers()
		s := servers[i%len(servers)]
		err := c.session(ctx, s)
		c.connected.Store(false)
		if ctx.Err() != nil {
			return
		}
		slog.Debug("relay disconnected", "server", s.Addr, "err", err)
		// A relay that accepts and then drops us must not be retried in a tight loop.
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		// Try the others soon, but not every device at the same moment.
		if (i+1)%len(servers) != 0 {
			select {
			case <-ctx.Done():
			case <-time.After(rand.N(300 * time.Millisecond)):
			}
			continue
		}
		select {
		case <-ctx.Done():
		case <-c.hurry:
			backoff = time.Second
			continue
		case <-time.After(backoff/2 + rand.N(backoff/2)):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (c *Client) session(ctx context.Context, s trust.Server) error {
	conn, err := transport.Dial(ctx, c.priv, s, transport.RelayProtocol)
	if err != nil {
		return err
	}
	defer conn.Close()
	c.out.Clear() // stale packets from the previous connection
	c.setConn(conn)
	defer c.setConn(nil)
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	go func() { stop(WriteLoop(ctx, conn, c.out)) }()
	go func() {
		for t := time.NewTicker(keepaliveEvery); ; {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				c.out.Push(trust.Key{}, Frame{})
			}
		}
	}()
	c.connected.Store(true)
	c.onConnect()
	r := bufio.NewReaderSize(conn, 64<<10)
	for {
		f, err := Read(r)
		if err != nil {
			return err
		}
		c.mu.Lock()
		c.checking, c.heard = false, time.Now()
		conn.SetReadDeadline(time.Now().Add(ReadTimeout))
		c.mu.Unlock()
		if !f.Key.IsZero() {
			c.receive(f)
		}
	}
}

func (c *Client) setConn(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn, c.checking, c.heard = conn, false, time.Now()
	if conn != nil {
		conn.SetReadDeadline(time.Now().Add(ReadTimeout))
	}
}
