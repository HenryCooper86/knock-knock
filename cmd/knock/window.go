package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// errDeclined means that someone closed a window without answering.
var errDeclined = errors.New("nothing was entered, so nothing was changed")

// errNoWindow means that this system has no way to show one.
var errNoWindow = errors.New("this computer cannot show a window to type it in")

// oneWindow lets one window wait at a time. A second one would hide behind
// the first, and nobody would know which question they are answering.
var oneWindow sync.Mutex

// askWindow shows a window with text and one field, and returns what was
// typed. With hidden, the field shows dots. Tests replace it.
var askWindow = func(ctx context.Context, text, button string, hidden bool) (string, error) {
	if !oneWindow.TryLock() {
		return "", errors.New("a knock window is already waiting for an answer; it may be behind this one")
	}
	defer oneWindow.Unlock()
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
	return osWindow(ctx, text, button, hidden)
}

// instead says how to do in a terminal what a window was needed for.
func instead(err error, command string) error {
	if errors.Is(err, errNoWindow) {
		return errors.New(err.Error() + ". In a terminal, run: " + command)
	}
	return err
}
