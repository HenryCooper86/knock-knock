package mobile

import (
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNoTunnelWhereTheSystemMadeNone(t *testing.T) {
	// A test has no tunnel among its open files, so none is found, and
	// nothing else is taken for one.
	if fd := tunnelFile(-1); fd != -1 {
		t.Fatalf("took file %d for a tunnel", fd)
	}
	if _, err := open(-1); err == nil || !strings.Contains(err.Error(), "has not made the tunnel") {
		t.Fatalf("opened a tunnel that is not there: %v", err)
	}
}

func TestLocalAddresses(t *testing.T) {
	for _, f := range fields(LocalAddresses()) {
		p, err := netip.ParsePrefix(f)
		if err != nil || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() || p.Addr().Zone() != "" {
			t.Errorf("%q is not an address another device could use: %v", f, err)
		}
	}
}

// What is asked of a signed DNS server inside the network is tied to the
// tunnel's interface. Here the computer's own loopback stands in for it.
func TestASocketIsTiedToTheTunnel(t *testing.T) {
	control := func(_, _ string, c syscall.RawConn) error { return bind(c) }
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Control: control}
	if c, err := d.Dial("udp4", ln.LocalAddr().String()); err == nil {
		c.Close()
		t.Fatal("a socket was tied to a tunnel that is not there")
	}

	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("no loopback interface of that name here")
	}
	held.Lock()
	held.index = lo.Index
	held.Unlock()
	defer func() {
		held.Lock()
		held.index = 0
		held.Unlock()
	}()
	c, err := d.Dial("udp4", ln.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("who is nas?")); err != nil {
		t.Fatal(err)
	}
	ln.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if n, _, err := ln.ReadFrom(buf); err != nil || string(buf[:n]) != "who is nas?" {
		t.Fatalf("got %q: %v", buf[:n], err)
	}
}
