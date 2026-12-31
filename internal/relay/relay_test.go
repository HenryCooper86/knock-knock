package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/transport"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func TestQueueIsFair(t *testing.T) {
	q := NewQueue()
	flood, quiet := trust.Key{1}, trust.Key{2}
	for range 10000 {
		q.Push(flood, Frame{Key: flood})
	}
	for range 5 {
		q.Push(quiet, Frame{Key: quiet})
	}
	seen := 0
	for range 10 {
		if f, _ := q.pop(); f.Key == quiet {
			seen++
		}
	}
	if seen != 5 {
		t.Fatalf("the quiet sender got %d of 10 turns", seen)
	}
	n := 0
	for _, ok := q.pop(); ok; _, ok = q.pop() {
		n++
	}
	if n > perKey {
		t.Fatalf("kept %d frames from one sender", n)
	}
}

// deadlines records whether each write got a fresh time limit.
type deadlines struct {
	net.Conn
	fresh  bool
	stale  int
	writes int
	stop   func()
}

func (d *deadlines) SetWriteDeadline(time.Time) error { d.fresh = true; return nil }
func (d *deadlines) Write(b []byte) (int, error) {
	if !d.fresh {
		d.stale++
	}
	d.fresh = false
	if d.writes++; d.writes == 5 {
		d.stop()
		return 0, errors.New("done")
	}
	return len(b), nil
}

func TestBusyConnectionIsNotCut(t *testing.T) {
	q := NewQueue()
	for k := range byte(4) {
		for range perKey {
			q.Push(trust.Key{k + 1}, Frame{Key: trust.Key{9}, Packet: make([]byte, MaxPacket)})
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	d := &deadlines{stop: cancel}
	WriteLoop(ctx, d, q)
	if d.writes < 5 || d.stale > 0 {
		t.Fatalf("%d of %d writes reused an old deadline", d.stale, d.writes)
	}
}

// A relay whose first connection goes silent, as after a network change.
func TestSilentRelayIsReplaced(t *testing.T) {
	t.Parallel()
	key := trust.NewSigningKey()
	cfg, err := transport.ServerConfig(key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := conns.Add(1)
			go func() {
				defer c.Close()
				for r := bufio.NewReader(c); ; {
					if _, err := Read(r); err != nil {
						return
					}
					if n > 1 {
						c.Write(make([]byte, 34)) // keepalive reply
					}
				}
			}()
			c.(*tls.Conn).Handshake()
		}
	}()
	up := make(chan time.Time, 9)
	server := []trust.Server{{Addr: ln.Addr().String(), Key: trust.PublicKey(key)}}
	c := NewClient(func() []trust.Server { return server }, trust.NewSigningKey(), func(Frame) {}, func() { up <- time.Now() })
	c.checkAfter, c.checkTimeout = 200*time.Millisecond, 500*time.Millisecond
	go c.Run(t.Context())
	start := <-up
	for time.Since(start) < 12*time.Second && conns.Load() < 2 {
		c.Check()
		time.Sleep(20 * time.Millisecond)
	}
	if conns.Load() < 2 {
		t.Fatal("kept a dead relay connection")
	}
	<-up
	for range 100 { // several check cycles: a healthy relay must stay connected
		c.Check()
		time.Sleep(20 * time.Millisecond)
	}
	if n := conns.Load(); n != 2 || !c.Connected() {
		t.Fatalf("%d connections", n)
	}
	c.Reconnect()
	select {
	case <-up:
	case <-time.After(2 * time.Second):
		t.Fatal("Reconnect is slow")
	}
}

// While the servers are away the wait between attempts grows to half a
// minute. When something says that one is back, it is tried at once.
func TestHurrySkipsTheWait(t *testing.T) {
	t.Parallel()
	key := trust.NewSigningKey()
	cfg, err := transport.ServerConfig(key)
	if err != nil {
		t.Fatal(err)
	}
	// An address where nothing listens yet.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := hold.Addr().String()
	hold.Close()
	up := make(chan struct{}, 9)
	server := []trust.Server{{Addr: addr, Key: trust.PublicKey(key)}}
	c := NewClient(func() []trust.Server { return server }, trust.NewSigningKey(), func(Frame) {}, func() { up <- struct{}{} })
	go c.Run(t.Context())
	time.Sleep(9 * time.Second) // by now the next attempt is 4 to 8 seconds off, and then 8 to 16
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		t.Skip("the address was taken meanwhile:", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for r := bufio.NewReader(conn); ; {
					if _, err := Read(r); err != nil {
						return
					}
				}
			}()
		}
	}()
	// Whatever attempt was under way has failed by now; the wait is on.
	time.Sleep(300 * time.Millisecond)
	if c.Connected() {
		t.Skip("an attempt happened to fall into these 300 ms")
	}
	c.Hurry()
	select {
	case <-up:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("Hurry did not skip the wait")
	}
	c.Hurry() // connected: nothing to do, and nothing kept for later
	if len(c.hurry) != 0 {
		t.Fatal("a hurry was kept while connected")
	}
}
