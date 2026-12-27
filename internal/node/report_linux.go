package node

import "syscall"

// system names the system and its kernel's version, as in 6.8.0-45-generic.
func system() (name, release string) {
	var u syscall.Utsname
	if syscall.Uname(&u) != nil {
		return "linux", ""
	}
	b := make([]byte, 0, len(u.Release))
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return "linux", string(b)
}
