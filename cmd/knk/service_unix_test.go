//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

// fakeSystem runs "programs" that are text files: what one says is what the
// status socket answers once the system has started it.
type fakeSystem struct {
	*testing.T
	h       serviceHost
	dir     string
	ran     []string
	ln      net.Listener
	onStart func() // called before the system starts the service
}

func newFakeSystem(t *testing.T, darwin bool) *fakeSystem {
	dir, err := os.MkdirTemp("/tmp", "knk") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	was, first, wait, still := statusSocket, lookWait, startWait, steady
	statusSocket, lookWait, startWait, steady = filepath.Join(dir, "s"), time.Second, time.Second, 100*time.Millisecond
	f := &fakeSystem{T: t, dir: dir}
	t.Cleanup(func() {
		f.end()
		statusSocket, lookWait, startWait, steady = was, first, wait, still
		os.RemoveAll(dir)
	})
	f.h = serviceHost{darwin: darwin, unit: filepath.Join(dir, "knock.service"), bin: filepath.Join(dir, "opt", "knock"), log: "/var/log/knock-knock.log",
		systemd: func() bool { return true },
		run: func(ctx context.Context, name string, args ...string) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			f.ran = append(f.ran, filepath.Base(name)+" "+strings.Join(args, " "))
			switch args[0] {
			case "restart", "kickstart", "enable", "bootstrap":
				if f.onStart != nil {
					f.onStart()
				}
				f.start()
			}
			return nil
		}}
	return f
}

func (f *fakeSystem) end() {
	if f.ln != nil {
		f.ln.Close()
		f.ln = nil
	}
}

// start runs the program that is in place: "VERSION [offline] [brief] [late]",
// or "broken". A late one answers, and reaches its server, half a second later.
func (f *fakeSystem) start() {
	f.end()
	b, err := os.ReadFile(f.h.bin)
	if err != nil {
		f.Fatal(err)
	}
	says := strings.Fields(string(b))
	has := func(word string) bool { return slices.Contains(says, word) }
	if says[0] == "broken" {
		return
	}
	began := time.Now()
	ln, err := net.Listen("unix", statusSocket)
	if err != nil {
		f.Fatal(err)
	}
	f.ln = ln
	if has("brief") {
		time.AfterFunc(50*time.Millisecond, func() { ln.Close() })
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if early := has("late") && time.Since(began) < 500*time.Millisecond; !early {
				json.NewEncoder(c).Encode(node.Status{Report: trust.Report{Knock: says[0]}, Connected: !has("offline")})
			}
			c.Close()
		}
	}()
}

func (f *fakeSystem) program(says string) string {
	p := filepath.Join(f.dir, "downloaded")
	if err := os.WriteFile(p, []byte(says), 0o755); err != nil {
		f.Fatal(err)
	}
	return p
}

func TestServiceUpdate(t *testing.T) {
	fine := func(string) error { return nil }
	for _, c := range []struct {
		name, old, new string
		left           string // what an update that was broken off left behind
		downgrade      bool
		runs           string // afterwards
		says, err      string
	}{
		{name: "a newer one", old: "0.1.0", new: version.Knock, runs: version.Knock, says: "Before, it ran 0.1.0"},
		{name: "the same", old: version.Knock, new: version.Knock, runs: version.Knock, says: "already"},
		{name: "one that does not start", old: "0.1.0", new: "broken", runs: "0.1.0", err: "runs 0.1.0 again"},
		{name: "one that stops a moment later", old: "0.1.0", new: version.Knock + " brief", runs: "0.1.0", err: "runs 0.1.0 again"},
		{name: "one that does not reach the server", old: "0.1.0", new: version.Knock + " offline", runs: "0.1.0", err: "does not reach the server"},
		{name: "without a server before either", old: "0.1.0 offline", new: version.Knock + " offline", runs: version.Knock + " offline", says: "was not checked"},
		{name: "in place of one that did not work", old: "broken", new: version.Knock, runs: version.Knock, says: "now runs knock " + version.Knock},
		{name: "neither works", old: "broken", new: "broken again", runs: "broken", err: "which did not either, is back"},
		{name: "the old one is just starting", old: "0.1.0 late", new: "broken", runs: "0.1.0 late", err: "runs 0.1.0 again"},
		{name: "an older one", old: "99.0.0", new: version.Knock, runs: "99.0.0", err: "--downgrade"},
		{name: "an older one on purpose", old: "99.0.0", new: version.Knock, downgrade: true, runs: version.Knock, says: "Before, it ran 99.0.0"},
		{name: "one was broken off, and what it left does not work", left: "0.0.9", old: "broken", new: "broken again", runs: "0.0.9", err: "is back"},
		{name: "one was broken off, and what it left works", left: "0.0.9", old: "0.1.0", new: "broken", runs: "0.1.0", err: "runs 0.1.0 again"},
	} {
		for _, darwin := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				f := newFakeSystem(t, darwin)
				if err := f.h.install(t.Context(), f.program(c.old), upOptions{Relay: true, Port: 41999}, fine); err != nil {
					t.Fatal(err)
				}
				if c.left != "" {
					os.WriteFile(f.h.bin+".before", []byte(c.left), 0o755)
				}
				// What someone added by hand stays as well.
				unit, _ := os.ReadFile(f.h.unit)
				unit = append(unit, "# mine\n"...)
				os.WriteFile(f.h.unit, unit, 0o644)
				f.ran = nil
				// The terminal is gone as soon as the old one stops.
				ctx, stop := context.WithCancel(t.Context())
				f.onStart = stop
				said, err := f.h.update(ctx, f.program(c.new), fine, c.downgrade)
				stop()
				if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) || !strings.Contains(said, c.says) {
					t.Fatalf("said %q, %v", said, err)
				}
				if b, _ := os.ReadFile(f.h.bin); string(b) != c.runs {
					t.Errorf("the service has %q", b)
				}
				if now, _ := os.ReadFile(f.h.unit); string(now) != string(unit) {
					t.Errorf("the service file changed:\n%s", now)
				}
				if left, _ := os.ReadDir(filepath.Dir(f.h.bin)); len(left) != 1 {
					t.Errorf("left behind: %v", left)
				}
				want := "systemctl restart knock.service"
				if darwin {
					want = "launchctl kickstart -k system/" + launchdLabel
				}
				if nothing := c.says == "already" || c.err == "--downgrade"; !nothing && (len(f.ran) == 0 || f.ran[0] != want) || nothing && len(f.ran) > 0 {
					t.Errorf("ran %q", f.ran)
				}
			})
		}
	}
}

// A launchd service that was taken out of launchd by hand is put back in.
func TestServiceUpdateLoadsTheService(t *testing.T) {
	f := newFakeSystem(t, true)
	fine := func(string) error { return nil }
	if err := f.h.install(t.Context(), f.program("0.1.0"), upOptions{}, fine); err != nil {
		t.Fatal(err)
	}
	f.end()
	run := f.h.run
	f.h.run = func(ctx context.Context, name string, args ...string) error {
		if args[0] == "kickstart" {
			return errors.New("no such service")
		}
		return run(ctx, name, args...)
	}
	if _, err := f.h.update(t.Context(), f.program(version.Knock), fine, false); err != nil {
		t.Fatal(err)
	}
}

func TestServiceUpdateRefuses(t *testing.T) {
	f := newFakeSystem(t, false)
	fine := func(string) error { return nil }
	newer := f.program(version.Knock)
	if _, err := f.h.update(t.Context(), newer, fine, false); err == nil || !strings.Contains(err.Error(), "no knock service") {
		t.Errorf("without a service: %v", err)
	}
	if err := f.h.install(t.Context(), f.program("0.1.0"), upOptions{}, fine); err != nil {
		t.Fatal(err)
	}
	f.ran = nil
	link := filepath.Join(f.dir, "link")
	os.Symlink(f.h.bin, link)
	if _, err := f.h.update(t.Context(), link, fine, false); err == nil || !strings.Contains(err.Error(), "runs already") {
		t.Errorf("with the service's own copy: %v", err)
	}
	newer = f.program(version.Knock)
	if _, err := f.h.update(t.Context(), newer, func(string) error { return errors.New("anyone can change it") }, false); err == nil || !strings.Contains(err.Error(), "anyone") {
		t.Errorf("into a folder that is not the administrator's: %v", err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := f.h.update(ctx, newer, fine, false); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("stopped before it began: %v", err)
	}
	if os.Getuid() != 0 { // root may write anywhere
		os.Chmod(filepath.Dir(f.h.bin), 0o555)
		_, err := f.h.update(t.Context(), newer, fine, false)
		os.Chmod(filepath.Dir(f.h.bin), 0o755)
		if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("with no place for the new one: %v", err)
		}
	}
	if b, _ := os.ReadFile(f.h.bin); string(b) != "0.1.0" || len(f.ran) > 0 {
		t.Errorf("the service has %q; ran %q", b, f.ran)
	}
	if left, _ := os.ReadDir(filepath.Dir(f.h.bin)); len(left) != 1 {
		t.Errorf("left behind: %v", left)
	}
	// Choices belong to install. An update that took them and did nothing
	// with them would leave a router that does not forward.
	if err := dispatch(t.Context(), "service", []string{"update", "--relay"}); err == nil || !strings.Contains(err.Error(), "service install --relay") {
		t.Errorf("with a choice: %v", err)
	}
}
