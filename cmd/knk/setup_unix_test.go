//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// private says whether a file with this mode is for its owner alone.
func private(mode os.FileMode) bool { return mode.Perm()&0o077 == 0 }

// noService is a computer where no knock service was installed.
func noService(t *testing.T) serviceHost {
	return serviceHost{unit: filepath.Join(t.TempDir(), "knock.service")}
}

func TestServiceFiles(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "downloaded-knock")
	if err := os.WriteFile(self, []byte("the program"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, darwin := range []bool{false, true} {
		var ran []string
		h := serviceHost{darwin: darwin, unit: filepath.Join(dir, "units", "knock.service"), bin: filepath.Join(dir, "opt", "knock dir", "knock"), log: "/var/log/knock-knock.log",
			run: func(_ context.Context, name string, args ...string) error {
				ran = append(ran, name+" "+strings.Join(args, " "))
				return nil
			},
			systemd: func() bool { return true }}
		if _, ok := h.installed(); ok {
			t.Fatal("a service before one was made")
		}
		o := upOptions{UseExit: "home", Port: 41999}
		if runtime.GOOS != "linux" {
			o = upOptions{Port: 41999}
		}
		checked := ""
		if err := h.install(t.Context(), self, o, func(p string) error { checked = p; return nil }); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(h.bin); string(b) != "the program" || checked != h.bin {
			t.Fatalf("the service runs %q, checked %q", b, checked)
		}
		text, _ := os.ReadFile(h.unit)
		if !strings.Contains(string(text), "knock dir") || !strings.Contains(string(text), "41999") {
			t.Fatalf("the service file:\n%s", text)
		}
		if got, ok := h.installed(); !ok || got != o {
			t.Fatalf("read back %+v, wrote %+v", got, o)
		}
		start := "systemctl enable --now knock.service"
		if darwin {
			start = "/bin/launchctl bootstrap system " + h.unit
		}
		if len(ran) == 0 || ran[len(ran)-1] != start {
			t.Fatalf("ran %q", ran)
		}
		// A program that anyone could replace is never run as root.
		if err := h.install(t.Context(), self, o, rootOnly); err == nil && os.Getuid() != 0 {
			t.Fatal("installed a service from a folder that is not the administrator's")
		}
		if err := h.remove(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, ok := h.installed(); ok {
			t.Fatal("still there after removing")
		}
		if err := h.remove(t.Context()); err == nil {
			t.Fatal("removed nothing, and said nothing")
		}
	}
	h := serviceHost{unit: filepath.Join(dir, "x"), bin: filepath.Join(dir, "y"), systemd: func() bool { return false }}
	if err := h.install(t.Context(), self, upOptions{}, rootOnly); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("without systemd: %v", err)
	}
	if err := (upOptions{Port: 70000}).check(); err == nil {
		t.Error("took a port that does not exist")
	}
	if err := (upOptions{UseExit: "x; rm -rf /"}).check(); err == nil {
		t.Error("took an exit name that is not a name")
	}
}

func TestShortcut(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KNOCK_SHORTCUT_DIR", home)
	d := &dash{host: "127.0.0.1:1", token: "TOKEN"}
	code, body := raw(d, "shortcut", m{})
	var made struct{ File string }
	if json.Unmarshal([]byte(body), &made); code != 200 || !strings.HasPrefix(made.File, home) {
		t.Fatalf("shortcut: %d %s", code, body)
	}
	script := made.File
	if runtime.GOOS == "darwin" {
		script = filepath.Join(made.File, "Contents", "MacOS", "knock-open")
		for _, f := range []string{"Contents/Info.plist", "Contents/Resources/knock.icns"} {
			if _, err := os.Stat(filepath.Join(made.File, f)); err != nil {
				t.Error(err)
			}
		}
	}
	b, err := os.ReadFile(script)
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	if err != nil || !strings.Contains(string(b), self) || !strings.Contains(string(b), "dashboard --idle") {
		t.Fatalf("the shortcut runs: %s (%v)", b, err)
	}
	if fi, _ := os.Stat(script); fi.Mode().Perm()&0o100 == 0 {
		t.Error("the shortcut cannot be run")
	}
	// Making it again replaces it.
	if code, body := raw(d, "shortcut", m{}); code != 200 {
		t.Fatalf("again: %s", body)
	}
	if shellQuote("it's") != `'it'\''s'` || desktopQuote("/a b/knock") != `"/a b/knock"` || desktopQuote("/a/knock") != "/a/knock" {
		t.Error("quoting")
	}
}

// Homebrew deletes the folder of the old version when it updates knk. A
// shortcut made before that has to open the new one.
func TestShortcutOutlivesHomebrew(t *testing.T) {
	top := t.TempDir()
	version := func(v string) string {
		p := filepath.Join(top, "Cellar", "knk", v, "bin", "knk")
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(v), 0o755), os.MkdirAll(filepath.Join(top, "opt"), 0o755)); err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(top, "opt", "knk"))
		if err := os.Symlink("../Cellar/knk/"+v, filepath.Join(top, "opt", "knk")); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := version("0.6.0")
	path := lasting(old)
	if b, _ := os.ReadFile(path); string(b) != "0.6.0" {
		t.Fatalf("%s has %q", path, b)
	}
	version("0.7.0")
	os.RemoveAll(filepath.Join(top, "Cellar", "knk", "0.6.0"))
	if b, _ := os.ReadFile(path); string(b) != "0.7.0" {
		t.Errorf("after an update, %s has %q", path, b)
	}
	// Anything else stays as it is, also one that Homebrew does not point at.
	version("0.8.0")
	for _, p := range []string{"/usr/bin/knk", "/home/a/Cellar/knk", filepath.Join(top, "Cellar", "knk", "0.7.0", "bin", "knk")} {
		if got := lasting(p); got != p {
			t.Errorf("%s became %s", p, got)
		}
	}
}

func TestCommandByHand(t *testing.T) {
	for _, c := range []struct{ args, want string }{
		{"service remove", "sudo knk service remove"},
		{"service install --router --port 41820", "sudo knk service install --router --port 41820"},
		{"service install --use-exit home --join-file /tmp/x/link --name laptop --operator 501 --progress /tmp/x/progress",
			"sudo knk join - --name laptop (and paste the link), then: sudo knk service install --use-exit home"},
		{"history save --page /tmp/x/history.json", "sudo knk history save history.json (then choose that file in the page)"},
	} {
		if got := byHand(strings.Fields(c.args)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.args, got, c.want)
		}
	}
}

// The Exec line of a desktop entry is read twice: as a string, which takes
// backslashes away, and then as a command line.
func TestDesktopQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/knk":        "/usr/bin/knk",
		"/home/u/my knock":    `"/home/u/my knock"`,
		"/home/u/knock(1)":    `"/home/u/knock(1)"`,
		`/home/u/a"b`:         `"/home/u/a\\"b"`,
		"/home/u/$HOME/knock": `"/home/u/\\$HOME/knock"`,
		`/home/u/a\b`:         `"/home/u/a\\\\b"`,
		"/home/u/100%/knock":  `"/home/u/100%%/knock"`,
	} {
		if got := desktopQuote(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
