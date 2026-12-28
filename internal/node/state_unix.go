//go:build !windows

package node

import (
	"errors"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// errLocked means that another process holds the lock.
var errLocked error = unix.EWOULDBLOCK

func lockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

// mkdir makes a directory for its owner alone.
func mkdir(dir string) error { return os.MkdirAll(dir, 0o700) }

// owned does nothing: only the administrator can make a directory where the
// state is kept.
func owned(string) error { return nil }

func replace(from, to string) error { return os.Rename(from, to) }

// syncDir makes a rename in dir durable, which it only is once the directory
// is synced.
func syncDir(dir string) error {
	h, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(h.Sync(), h.Close())
}

// openToAll lets every user connect to the socket at path.
func openToAll(path string) error { return os.Chmod(path, 0o666) }

// denied is never so here: everyone may connect, and the agent says who may
// read.
func denied(error) bool { return false }

// resolvers are the DNS servers this computer asks.
func resolvers() []netip.Addr {
	b, _ := os.ReadFile("/etc/resolv.conf")
	return nameservers(string(b))
}

// startWith is how a person starts knock on this system.
const startWith = "'sudo knock up'"
