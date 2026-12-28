//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// The window is made by the operating system, not by the page. What is typed
// in it goes straight to this program, so no browser, and no extension in
// one, ever holds it. The text and the button arrive as arguments, never as
// part of the script.
const appleWindow = `on run argv
	tell current application to activate
	if (item 3 of argv) is "hidden" then
		set got to display dialog (item 1 of argv) default answer "" buttons {"Cancel", (item 2 of argv)} default button 2 cancel button 1 with title "knock" with hidden answer
	else
		set got to display dialog (item 1 of argv) default answer "" buttons {"Cancel", (item 2 of argv)} default button 2 cancel button 1 with title "knock"
	end if
	return text returned of got
end run
`

// osWindow is the command that shows the window on this system.
func osWindow(ctx context.Context, text, button string, hidden bool) (*exec.Cmd, error) {
	if runtime.GOOS == "darwin" {
		mode := "shown"
		if hidden {
			mode = "hidden"
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-", text, button, mode)
		cmd.Stdin = strings.NewReader(appleWindow)
		return cmd, nil
	}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil, errNoWindow
	}
	if path, err := exec.LookPath("zenity"); err == nil {
		args := []string{"--entry", "--title=knock", "--width=520", "--text=" + text, "--ok-label=" + button}
		if hidden {
			args = append(args, "--hide-text")
		}
		return exec.CommandContext(ctx, path, args...), nil
	}
	if path, err := exec.LookPath("kdialog"); err == nil {
		kind := "--inputbox"
		if hidden {
			kind = "--password"
		}
		return exec.CommandContext(ctx, path, "--title", "knock", kind, text), nil
	}
	return nil, errNoWindow
}
