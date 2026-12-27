package node

import "syscall"

// system names the system and its version, as in 15.3.1.
func system() (name, release string) {
	v, _ := syscall.Sysctl("kern.osproductversion")
	return "macos", v
}
