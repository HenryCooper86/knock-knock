package node

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// system names the system and its version, as in 10.0.26100. Windows 11 is
// 10.0.22000 and later.
func system() (name, release string) {
	major, minor, build := windows.RtlGetNtVersionNumbers()
	return "windows", fmt.Sprintf("%d.%d.%d", major, minor, build)
}
