//go:build !windows

package netif

import (
	"errors"
	"os"
	"syscall"
)

// HostsFile is where the operating system looks up names before asking DNS.
const HostsFile = "/etc/hosts"

// keepOwner gives the new file the owner of the one it replaces.
func keepOwner(old os.FileInfo, f *os.File) error {
	if st, ok := old.Sys().(*syscall.Stat_t); ok {
		return f.Chown(int(st.Uid), int(st.Gid))
	}
	return nil
}

// inPlace says whether a file that could not be swapped may be rewritten
// where it is: one mounted into a container cannot be replaced.
func inPlace(err error) bool {
	return errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.EXDEV)
}
