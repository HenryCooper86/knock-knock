package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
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
	"time"

	"knock-knock/internal/link"
	"knock-knock/internal/netif"
	"knock-knock/internal/node"
	"knock-knock/internal/trust"
)

// A service keeps 'knock up' running: from when the computer starts, and
// again if it stops. It is what lets a person connect a computer without
// keeping a terminal open.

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

// upOptions are the choices of 'knock up' that a service keeps.
type upOptions struct {
	Router   bool   `json:"router"`
	ExitNode bool   `json:"exit_node"`
	UseExit  string `json:"use_exit"`
	Port     int    `json:"port"`
}

func (o upOptions) args() []string {
	args := []string{"up"}
	if o.Router {
		args = append(args, "--router")
	}
	if o.ExitNode {
		args = append(args, "--exit-node")
	}
	if o.UseExit != "" {
		args = append(args, "--use-exit", o.UseExit)
	}
	if o.Port != 0 {
		args = append(args, "--port", strconv.Itoa(o.Port))
	}
	return args
}

func (o upOptions) check() error {
	if o.Port < 0 || o.Port > 65535 {
		return errors.New("the port must be between 1 and 65535")
	}
	if (o.Router || o.ExitNode || o.UseExit != "") && !netif.CanForward {
		return errors.New("only Linux devices can forward for a network, be an exit or use one so far")
	}
	if o.UseExit != "" && !trust.ValidName(o.UseExit) {
		return errors.New("that is not the name of an exit")
	}
	return nil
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
	o := upOptions{Router: strings.Contains(s, "--router"), ExitNode: strings.Contains(s, "--exit-node")}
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
		return errors.New("this system does not use systemd, so knock cannot make a service here; start it yourself with 'sudo knock up'")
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

const approvalWait = 15 * time.Minute

// progress is what a join that waits tells whoever started it.
type progress struct {
	Code string `json:"code,omitempty"` // an admin has to approve the device that shows this
}

func serviceCommand(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	var o upOptions
	fset.BoolVar(&o.Router, "router", false, "forward for routes that an admin assigns to this device (Linux only)")
	fset.BoolVar(&o.ExitNode, "exit-node", false, "let devices that the rules allow reach the internet through this one (Linux only)")
	fset.StringVar(&o.UseExit, "use-exit", "", "send this device's internet traffic through the exit with this `name` (Linux only)")
	fset.IntVar(&o.Port, "port", 0, "UDP port for WireGuard")
	joinFile := fset.String("join-file", "", "first enroll this device with the link in this `file`, and delete the file")
	name := fset.String("name", defaultName(), "name for this device, when it is enrolled here")
	operator := fset.Int("operator", -1, "the `user id` that may see this device's status, when it is enrolled here")
	note := fset.String("progress", "", "write to this `file` what an enrollment waits for")
	return func(args []string) error {
		if len(args) != 1 || (args[0] != "install" && args[0] != "remove") {
			return errors.New("use 'sudo knock service install [--router] [--exit-node] [--use-exit NAME]' or 'sudo knock service remove'")
		}
		if err := needRoot("service " + args[0]); err != nil {
			return err
		}
		h := theHost()
		if args[0] == "remove" {
			if err := h.remove(ctx); err != nil {
				return err
			}
			fmt.Println("knock no longer starts with this computer. The device is still a member of its network.")
			return nil
		}
		if *joinFile != "" {
			if err := joinFrom(ctx, *joinFile, *name, *operator, *note); err != nil {
				return err
			}
		}
		// A service for a device that never joined would only fail and
		// start again, for ever.
		if id, err := stateDir().LoadIdentity(); err != nil {
			return errors.New("this computer has not joined a network yet; join with a link first ('sudo knock join -', or Connect this computer in the dashboard)")
		} else if _, err := stateDir().LoadLog(id.Network); err != nil {
			return errors.New("this computer started to join a network and never finished; join again with a link ('sudo knock join -', or with a link in the dashboard)")
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if err := h.install(ctx, self, o, rootOnly); err != nil {
			return err
		}
		fmt.Println("knock now runs on this computer, and starts with it. See how it is doing with 'knock status'.")
		return nil
	}
}

// joinFrom enrolls this device with the link in file. The link may be a
// secret, which is why it comes in a file and not as an argument, where
// every user of this computer could read it.
func joinFrom(ctx context.Context, file, name string, operator int, note string) error {
	raw, err := os.ReadFile(file)
	os.Remove(file)
	if err != nil {
		return err
	}
	l, err := link.Parse(strings.TrimSpace(string(raw)))
	if err != nil {
		return err
	}
	if l.Kind != link.Invite && l.Kind != link.Join {
		return errors.New("this is not a link that adds a device")
	}
	if !trust.ValidName(name) {
		return errors.New("device names use a-z, 0-9 and hyphens, up to 63 characters")
	}
	// Nobody can stop this from the page once the password was given, so it
	// gives up by itself if no admin approves.
	ctx, stop := context.WithTimeout(ctx, approvalWait)
	defer stop()
	_, err = node.Join(ctx, stateDir(), l, name, operator, nil, func(code string) {
		if note != "" {
			// This runs as root in a folder that belongs to the user, so
			// it makes the file anew and follows no link put in its place.
			b, _ := json.Marshal(progress{Code: code})
			if f, err := os.OpenFile(note, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644); err == nil {
				f.Write(b)
				f.Close()
			}
		}
	})
	// Someone who presses the button twice has not done anything wrong.
	if errors.Is(err, node.ErrEnrolled) {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("no admin approved this device in 15 minutes; ask them, then try again")
	}
	return err
}
