package update

import "os/exec"

// alone does nothing: no program here ends with the terminal of another.
func alone(*exec.Cmd) {}
