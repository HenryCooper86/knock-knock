//go:build !windows

package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// serviceHost is where the service lives on this system. Tests point it at
// a directory of their own.
type serviceHost struct {
	darwin bool
	unit   string // the file that tells the system to run knock
	bin    string // the copy of this program that the system runs
	log    string // where the service writes what it says, on macOS
	run    func(ctx context.Context, name string, args ...string) error
	// systemd says whether this Linux system can run the unit at all.
	systemd func() bool
}

const launchdLabel = "net.bionicloud.knock"

var theHost = func() serviceHost {
	run := func(ctx context.Context, name string, args ...string) error {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if runtime.GOOS == "darwin" {
		return serviceHost{darwin: true, unit: "/Library/LaunchDaemons/" + launchdLabel + ".plist", bin: "/Library/Application Support/knock-knock/knock", log: "/var/log/knock-knock.log", run: run}
	}
	return serviceHost{unit: "/etc/systemd/system/knock.service", bin: "/opt/knock-knock/knock", run: run, systemd: func() bool {
		_, err := os.Stat("/run/systemd/system")
		return err == nil
	}}
}

// file returns what the service file says for these options.
func (h serviceHost) file(o upOptions) string {
	args := append([]string{h.bin}, o.args()...)
	if h.darwin {
		var b strings.Builder
		b.WriteString(xml.Header + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n<plist version=\"1.0\">\n<dict>\n")
		text := func(s string) string {
			var e strings.Builder
			xml.EscapeText(&e, []byte(s))
			return e.String()
		}
		fmt.Fprintf(&b, "\t<key>Label</key>\n\t<string>%s</string>\n\t<key>ProgramArguments</key>\n\t<array>\n", launchdLabel)
		for _, a := range args {
			fmt.Fprintf(&b, "\t\t<string>%s</string>\n", text(a))
		}
		fmt.Fprintf(&b, "\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ThrottleInterval</key>\n\t<integer>5</integer>\n\t<key>StandardOutPath</key>\n\t<string>%s</string>\n\t<key>StandardErrorPath</key>\n\t<string>%[1]s</string>\n</dict>\n</plist>\n", text(h.log))
		return b.String()
	}
	for i, a := range args {
		if strings.ContainsAny(a, " \t\"'\\$%") {
			args[i] = strconv.Quote(a)
		}
	}
	return "[Unit]\nDescription=knock-knock, this device's place in a private network\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nExecStart=" + strings.Join(args, " ") +
		"\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
}

// installed reports whether a service file is there, and the options in it.
func (h serviceHost) installed() (upOptions, bool) {
	raw, err := os.ReadFile(h.unit)
	if err != nil {
		return upOptions{}, false
	}
	s := string(raw)
	o := upOptions{Router: strings.Contains(s, "--router"), ExitNode: strings.Contains(s, "--exit-node"), Relay: strings.Contains(s, "--relay")}
	words := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\n<>", r) })
	for i, w := range words {
		var next string
		for _, x := range words[i+1:] {
			if x != "/string" && x != "string" {
				next = x
				break
			}
		}
		switch w {
		case "--use-exit":
			o.UseExit = next
		case "--port":
			o.Port, _ = strconv.Atoi(next)
		}
	}
	return o, true
}

// rootOnly refuses a path that someone other than root could replace. The
// system runs what is there as root, every time the computer starts.
func rootOnly(path string) error {
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o002 != 0 || (fi.Mode().Perm()&0o020 != 0 && st.Gid != 0) {
			return fmt.Errorf("%s can be changed by someone other than the administrator, so a service must not run a program from there", p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// place copies this program to where the service runs it from. The copy
// belongs to root, so that nothing short of root can change what runs as root.
func (h serviceHost) place(self string) error {
	if self == h.bin {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(h.bin), 0o755); err != nil {
		return err
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(h.bin), ".knock-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Chmod(0o755), out.Sync(), out.Close()); err != nil {
		return err
	}
	return os.Rename(out.Name(), h.bin)
}

func (h serviceHost) install(ctx context.Context, self string, o upOptions, check func(string) error) error {
	if err := o.check(); err != nil {
		return err
	}
	if !h.darwin && !h.systemd() {
		return errors.New("this system does not use systemd, so knock cannot make a service here; start it yourself with 'sudo knk up'")
	}
	if err := h.place(self); err != nil {
		return err
	}
	if err := check(h.bin); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.unit), 0o755); err != nil {
		return err
	}
	// One that is running holds the status socket and the network interface.
	h.stop(ctx)
	if err := os.WriteFile(h.unit, []byte(h.file(o)), 0o644); err != nil {
		return err
	}
	if h.darwin {
		return h.run(ctx, "/bin/launchctl", "bootstrap", "system", h.unit)
	}
	if err := h.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	return h.run(ctx, "systemctl", "enable", "--now", filepath.Base(h.unit))
}

// swapIn puts a program that is in the same folder in the service's place.
func (h serviceHost) swapIn(program string) error { return os.Rename(program, h.bin) }

// restart ends the service and starts it again. The system does that in one
// step, so it also happens if this program is stopped meanwhile, as when the
// terminal it runs in came through the network.
func (h serviceHost) restart(ctx context.Context) error {
	if !h.darwin {
		return h.run(ctx, "systemctl", "restart", filepath.Base(h.unit))
	}
	err := h.run(ctx, "/bin/launchctl", "kickstart", "-k", "system/"+launchdLabel)
	if err != nil && h.run(ctx, "/bin/launchctl", "bootstrap", "system", h.unit) == nil {
		return nil // it was not loaded
	}
	return err
}

// saysWhy is where to read what the service said.
func (h serviceHost) saysWhy() string {
	if h.darwin {
		return "see " + h.log
	}
	return "see 'journalctl -u " + strings.TrimSuffix(filepath.Base(h.unit), ".service") + "'"
}

// stopped says whether somebody stopped the service. One that fails and is
// started again and again is not.
func (h serviceHost) stopped() bool {
	if h.darwin {
		return exec.Command("/bin/launchctl", "print", "system/"+launchdLabel).Run() != nil
	}
	out, err := exec.Command("systemctl", "show", "-p", "ActiveState", "--value", filepath.Base(h.unit)).Output()
	state := strings.TrimSpace(string(out))
	return err == nil && (state == "inactive" || state == "failed")
}

// alone keeps a program from being ended with this terminal.
func alone(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// stop ends the service if it runs. That it did not run is not a failure.
func (h serviceHost) stop(ctx context.Context) {
	if h.darwin {
		h.run(ctx, "/bin/launchctl", "bootout", "system/"+launchdLabel)
		return
	}
	h.run(ctx, "systemctl", "disable", "--now", filepath.Base(h.unit))
}

// remove stops the service and takes its file away. The device stays a
// member of the network: its keys are not touched.
func (h serviceHost) remove(ctx context.Context) error {
	if _, err := os.Stat(h.unit); errors.Is(err, fs.ErrNotExist) {
		return errors.New("there is no knock service on this computer")
	}
	h.stop(ctx)
	if err := os.Remove(h.unit); err != nil {
		return err
	}
	if !h.darwin {
		return h.run(ctx, "systemctl", "daemon-reload")
	}
	return nil
}
