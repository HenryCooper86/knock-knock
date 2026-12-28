package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// A shortcut starts the dashboard with a double-click, so that the terminal
// is needed once at most. It runs this same program, from where it is now.

func makeShortcut(_ context.Context, _ *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	path := shortcutPath()
	if path == "" {
		return nil, errors.New("this computer has no place for a shortcut")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return nil, err
	}
	if err := writeShortcut(path, self); err != nil {
		return nil, err
	}
	return struct {
		File string `json:"file"`
	}{path}, nil
}

// The dashboard that a shortcut starts has no terminal to stop it from, so
// it stops by itself some minutes after its page was closed.
const shortcutIdle = "10m"
