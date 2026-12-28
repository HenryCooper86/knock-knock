//go:build !darwin

package mobile

import "syscall"

// bind is only needed on an iPhone: elsewhere a program's own sockets use
// the tunnel it runs like any other.
var bind func(syscall.RawConn) error
