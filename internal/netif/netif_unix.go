//go:build !windows

package netif

// Prepare gets the system ready for an interface to be made. Only Windows
// needs anything.
func Prepare() error { return nil }

// Unconfigure takes back what Configure changed outside the interface. Only
// Windows has such changes.
func Unconfigure() error { return nil }
