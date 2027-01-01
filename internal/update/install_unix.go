//go:build !windows

package update

import (
	"os/exec"
	"syscall"
)

// alone keeps a program from being ended with this terminal.
func alone(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
