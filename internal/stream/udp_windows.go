package stream

import (
	"errors"
	"net"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// examplePath is what the whole path of a file looks like here.
const examplePath = `C:\ProgramData\knock-events.json`

// replace renames over a file. Windows refuses while another program has the
// file open, which the running device does for a moment, so it tries a while.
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

// hearRefusals asks Windows to say when a UDP port this connection wrote to
// is closed. Go turns that off for every UDP connection, because a program
// that listens for many senders would stop at the first such answer. This
// one writes to a single place and wants to know.
func hearRefusals(c net.Conn) {
	u, ok := c.(*net.UDPConn)
	if !ok {
		return
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		on, got := uint32(1), uint32(0)
		windows.WSAIoctl(windows.Handle(fd), windows.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&on)), uint32(unsafe.Sizeof(on)), nil, 0, &got, nil, 0)
	})
}
