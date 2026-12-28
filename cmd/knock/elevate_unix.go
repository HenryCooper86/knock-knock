//go:build !windows

package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// elevate runs this program, at self, as the administrator. The operating
// system asks for the password in a window of its own, and says why.
func elevate(ctx context.Context, why, self string, args []string) error {
	if runtime.GOOS == "darwin" {
		cmd := exec.CommandContext(ctx, "/usr/bin/osascript", append([]string{"-", why, self}, args...)...)
		cmd.Stdin = strings.NewReader(appleRoot)
		var msg bytes.Buffer
		cmd.Stderr = &msg
		if err := cmd.Run(); err != nil {
			text := msg.String()
			if strings.Contains(text, "-128") {
				return errDeclined
			}
			return said(err, []byte(appleSaid.ReplaceAllString(strings.TrimSpace(text), "$1")))
		}
		return nil
	}
	const cannot = "this computer cannot ask for the administrator's password in a window. In a terminal, run: "
	path, err := exec.LookPath("pkexec")
	if err != nil {
		return errors.New(cannot + byHand(args))
	}
	out, err := exec.CommandContext(ctx, path, append([]string{self}, args...)...).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitCode() == 126:
		return errDeclined // the window was closed, or the password was wrong
	case errors.As(err, &exit) && exit.ExitCode() == 127 && !bytes.Contains(out, []byte("knock:")):
		// pkexec itself could not go on: mostly nothing is running that
		// could show its window.
		return errors.New(cannot + byHand(args))
	}
	return said(err, out)
}

// The words of the command are quoted one by one, so that none of them can
// be read as more than one, or as something else to run.
const appleRoot = `on run argv
	set cmd to ""
	repeat with i from 2 to (count of argv)
		set cmd to cmd & quoted form of (item i of argv) & " "
	end repeat
	do shell script cmd with prompt (item 1 of argv) with administrator privileges
end run
`

var appleSaid = regexp.MustCompile(`(?s)^.*?execution error: (.*?)(?: \(-?\d+\))?$`)
