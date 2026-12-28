package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// A shortcut starts the dashboard with a double-click, so that the terminal
// is needed once at most. It runs this same program, from where it is now.

//go:embed shortcut/knock.icns
var macIcon []byte

//go:embed shortcut/knock.png
var linuxIcon []byte

// shortcutPath is where the shortcut goes, or nothing where there is no
// place for one. KNOCK_SHORTCUT_DIR moves it, for tests.
func shortcutPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if dir := os.Getenv("KNOCK_SHORTCUT_DIR"); dir != "" {
		home = dir
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Desktop", "Knock.app")
	}
	return filepath.Join(home, ".local", "share", "applications", "knock.desktop")
}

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

func writeShortcut(path, self string) error {
	if runtime.GOOS != "darwin" {
		icon := filepath.Join(filepath.Dir(filepath.Dir(path)), "icons", "knock-knock.png")
		if err := os.MkdirAll(filepath.Dir(icon), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(icon, linuxIcon, 0o644); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		text := fmt.Sprintf("[Desktop Entry]\nType=Application\nName=Knock\nComment=Manage your private network\nExec=%s dashboard --idle %s\nIcon=%s\nTerminal=false\nCategories=Network;\n", desktopQuote(self), shortcutIdle, icon)
		return os.WriteFile(path, []byte(text), 0o755)
	}
	// An application is a folder. Build it beside its place and move it
	// there whole, so that a half-made one never sits on the desktop.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(path), ".knock-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	app := filepath.Join(tmp, "Knock.app")
	files := map[string]struct {
		text string
		mode os.FileMode
	}{
		"Contents/Info.plist":           {macPlist, 0o644},
		"Contents/MacOS/knock-open":     {"#!/bin/sh\nexec " + shellQuote(self) + " dashboard --idle " + shortcutIdle + "\n", 0o755},
		"Contents/Resources/knock.icns": {string(macIcon), 0o644},
	}
	for name, f := range files {
		p := filepath.Join(app, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(f.text), f.mode); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return os.Rename(app, path)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// desktopQuote quotes a program's path for the Exec line of a desktop entry.
func desktopQuote(s string) string {
	if !strings.ContainsAny(s, " \t\n\"'\\$`%><~|&;*?#()") {
		return s
	}
	// Inside the quotes a backslash goes before each of these four. The
	// line is then read as a string, which takes one level of backslashes
	// away again, so each one is written twice.
	s = strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "$", `\\$`, "`", "\\\\`", "%", "%%").Replace(s)
	return `"` + s + `"`
}

// LSUIElement keeps it out of the Dock: the program has no window of its
// own, only a page in the browser, and the page has the button that stops it.
const macPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>Knock</string>
	<key>CFBundleDisplayName</key>
	<string>Knock</string>
	<key>CFBundleIdentifier</key>
	<string>net.bionicloud.knock.dashboard</string>
	<key>CFBundleExecutable</key>
	<string>knock-open</string>
	<key>CFBundleIconFile</key>
	<string>knock</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1</string>
	<key>LSUIElement</key>
	<true/>
</dict>
</plist>
`
