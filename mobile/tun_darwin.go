package mobile

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// held is the tunnel in use: this program's handle to it, and which of the
// system's interfaces it is.
var held = struct {
	sync.Mutex
	fd    int
	index int
}{fd: -1}

// open makes a tunnel device of the tunnel an iPhone gives a packet tunnel
// extension. The system does not hand that tunnel over: it is one of the
// extension's open files, and it is found by asking each what it is. So the
// app passes a negative number, or the number if it knows it.
//
// The file stays the system's. What is used here is a second handle to it,
// which can be closed when the tunnel is built again.
var open = func(fd int) (tun.Device, error) {
	held.Lock()
	defer held.Unlock()
	if fd < 0 {
		if fd = tunnelFile(held.fd); fd < 0 {
			return nil, errors.New("the system has not made the tunnel")
		}
	}
	own, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(own, true); err != nil {
		unix.Close(own)
		return nil, err
	}
	// If this fails it has closed the file itself.
	d, err := tun.CreateTUNFromFile(os.NewFile(uintptr(own), "/dev/tun"), 0)
	if err != nil {
		return nil, err
	}
	held.fd, held.index = own, 0
	if name, err := d.Name(); err == nil {
		if i, err := net.InterfaceByName(name); err == nil {
			held.index = i.Index
		}
	}
	return d, nil
}

// tunnelFile is the number of the open file that is a tunnel interface, or
// -1. mine is the handle this program holds already, which is the tunnel
// from before: the system's own file is looked for first, in case the
// system made a new tunnel.
func tunnelFile(mine int) int {
	for fd := 0; fd < 1024; fd++ {
		if fd != mine && isTunnelFile(fd) {
			return fd
		}
	}
	if mine >= 0 && isTunnelFile(mine) {
		return mine
	}
	return -1
}

// Only a tunnel's control socket answers the question for its name.
func isTunnelFile(fd int) bool {
	const (
		sysprotoControl = 2 // SYSPROTO_CONTROL
		utunOptIfname   = 2 // UTUN_OPT_IFNAME
	)
	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	return err == nil && strings.HasPrefix(name, "utun")
}

// bind ties a socket to the tunnel. An iPhone sends what the extension
// itself sends past the tunnel the extension runs, so that the tunnel's own
// traffic does not go round in a circle. A question for a DNS server that is
// a device of the network has to go in, and this is how it is told to.
func bind(c syscall.RawConn) error {
	held.Lock()
	index := held.index
	held.Unlock()
	if index == 0 {
		return errors.New("there is no tunnel to send this through")
	}
	var failed error
	if err := c.Control(func(fd uintptr) {
		failed = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
	}); err != nil {
		return err
	}
	return failed
}
