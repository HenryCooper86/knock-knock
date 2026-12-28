//go:build !linux

package netif

// Unchecked lists the interfaces on which a packet may arrive under an
// address that is reached another way. Only Linux can be asked; elsewhere
// the answer is unknown, and so empty.
func Unchecked() []string { return nil }
