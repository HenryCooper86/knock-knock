package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	if err := writeShortcut(path, lasting(self)); err != nil {
		return nil, err
	}
	return struct {
		File string `json:"file"`
	}{path}, nil
}

// lasting returns the path of this program that stays when Homebrew updates it.
// Homebrew has each version in a folder of its own, Cellar/knk/0.6.0, deletes
// that one later, and keeps opt/knk pointing at the newest.
func lasting(self string) string {
	top, rest, _ := strings.Cut(self, "/Cellar/")
	parts := strings.SplitN(rest, "/", 3) // name, version, and where it is in there
	if len(parts) != 3 {
		return self
	}
	stays := filepath.Join(top, "opt", parts[0], parts[2])
	a, err := os.Stat(stays)
	b, err2 := os.Stat(self)
	if err != nil || err2 != nil || !os.SameFile(a, b) {
		return self
	}
	return stays
}

// The dashboard that a shortcut starts has no terminal to stop it from, so
// it stops by itself some minutes after its page was closed.
const shortcutIdle = "10m"
