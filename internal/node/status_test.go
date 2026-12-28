package node

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// Exercises the kernel's peer credentials on this platform.
func TestStatusSocketChecksCaller(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("root is always allowed")
	}
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not say who calls; the folder of the socket decides")
	}
	n := newNetwork(t)
	saved := n.join("a")
	// Unix socket paths are limited to about 100 bytes, so avoid t.TempDir.
	dir, err := os.MkdirTemp("/tmp", "knock")
	n.ok(err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := ListenStatus(path)
	n.ok(err)
	if _, err := ListenStatus(path); err == nil {
		t.Fatal("two agents share a socket")
	}
	for _, c := range []struct {
		operator int
		allowed  bool
	}{{uid, true}, {uid + 1, false}} {
		a, err := NewAgent(Options{Dir: saved, Tun: tuntest.NewChannelTUN().TUN()})
		n.ok(err)
		a.id.Operator = c.operator
		if ln == nil {
			ln, err = ListenStatus(path)
			n.ok(err)
		}
		go a.ServeStatus(t.Context(), ln)
		if s, err := ReadStatus(path); (err == nil) != c.allowed {
			t.Fatalf("operator %d: %+v, %v", c.operator, s, err)
		}
		ln.Close()
		ln = nil
		a.Close()
	}
}
