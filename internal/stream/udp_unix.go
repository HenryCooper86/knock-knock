//go:build !windows

package stream

import (
	"net"
	"os"
)

func replace(from, to string) error { return os.Rename(from, to) }

// hearRefusals does nothing: these systems tell a program that a UDP port it
// wrote to is closed.
func hearRefusals(net.Conn) {}
