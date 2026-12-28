package node

import (
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// The status socket works on Windows, and a second agent cannot take it.
func TestStatusSocket(t *testing.T) {
	n := newNetwork(t)
	saved := n.join("a")
	path := filepath.Join(t.TempDir(), "s")
	ln, err := ListenStatus(path)
	n.ok(err)
	if _, err := ListenStatus(path); err == nil {
		t.Fatal("two agents share a socket")
	}
	a, err := NewAgent(Options{Dir: saved, Tun: tuntest.NewChannelTUN().TUN()})
	n.ok(err)
	defer a.Close()
	go a.ServeStatus(t.Context(), ln)
	s, err := ReadStatus(path)
	if err != nil || s.Name != "a" {
		t.Fatalf("status: %+v, %v", s, err)
	}
	ln.Close()
	// One that stopped without tidying up leaves its file, which the next
	// one takes over.
	ln, err = ListenStatus(path)
	n.ok(err)
	ln.Close()
}
