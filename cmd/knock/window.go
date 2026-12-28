package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

// errDeclined means that someone closed a window without answering.
var errDeclined = errors.New("nothing was entered, so nothing was changed")

// errNoWindow means that this system has no way to show one.
var errNoWindow = errors.New("this computer cannot show a window to type it in")

// windows lets one window wait at a time. A second one would hide behind
// the first, and nobody would know which question they are answering.
var windows sync.Mutex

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

// askWindow shows a window with text and one field, and returns what was
// typed. With hidden, the field shows dots. Tests replace it.
var askWindow = func(ctx context.Context, text, button string, hidden bool) (string, error) {
	if !windows.TryLock() {
		return "", errors.New("a knock window is already waiting for an answer; it may be behind this one")
	}
	defer windows.Unlock()
	cmd, err := windowCommand(ctx, text, button, hidden)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// Every one of them ends this way when the window is closed.
		return "", errDeclined
	}
	answer := strings.TrimRight(out.String(), "\r\n")
	if strings.TrimSpace(answer) == "" {
		return "", errDeclined
	}
	return answer, nil
}

func windowCommand(ctx context.Context, text, button string, hidden bool) (*exec.Cmd, error) {
	// A program of the person's own choosing asks instead, as with ssh and
	// sudo: it gets the question as its argument and prints the answer.
	if ask := os.Getenv("KNOCK_ASKPASS"); ask != "" {
		return exec.CommandContext(ctx, ask, text), nil
	}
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

// instead says how to do in a terminal what a window was needed for.
func instead(err error, command string) error {
	if errors.Is(err, errNoWindow) {
		return errors.New(err.Error() + ". In a terminal, run: " + command)
	}
	return err
}
