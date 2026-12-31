package node

import (
	"errors"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/winacl"
)

// errLocked means that another process holds the lock.
var errLocked error = windows.ERROR_LOCK_VIOLATION

func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}

// mkdir makes a directory for the system and the administrators alone, and
// the user whose own folder it is in. Windows takes no mode when a directory
// is made: a new one gets the permissions of the folder around it, and in
// the folder for program data those let every user read. So it is made with
// permissions of its own, and is at no time open.
func mkdir(dir string) error { return winacl.MkdirPrivate(dir) }

// owned refuses a directory that someone else made, who could then read the
// keys in it or put their own there.
func owned(dir string) error { return winacl.Ours(dir) }

// replace renames over a file. Windows refuses while another program has the
// file open, which a reader does for a moment, so it tries for a while.
func replace(from, to string) error {
	var err error
	for range 20 {
		if err = os.Rename(from, to); err == nil || errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
	return err
}

// syncDir does nothing: Windows cannot sync a folder, and records a rename
// in its own journal.
func syncDir(string) error { return nil }

// openToAll does nothing: who may connect to the socket at path is set on
// the folder it is in.
func openToAll(string) error { return nil }

// denied says whether a connection failed because the folder of the socket
// does not let this user in.
func denied(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, windows.WSAEACCES)
}

// resolvers are the DNS servers this computer asks.
func resolvers() []netip.Addr { return netif.Resolvers() }

// startWith is how a person starts knock on this system.
const startWith = "'knk up', in a terminal opened as administrator"
