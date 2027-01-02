package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

// A service keeps 'knk up' running: from when the computer starts, and
// again if it stops. It is what lets a person connect a computer without
// keeping a terminal open.

// upOptions are the choices of 'knk up' that a service keeps.
type upOptions struct {
	Router   bool   `json:"router"`
	ExitNode bool   `json:"exit_node"`
	UseExit  string `json:"use_exit"`
	Relay    bool   `json:"relay"`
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
	if o.Relay {
		args = append(args, "--relay")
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
	fset.BoolVar(&o.Relay, "relay", false, "carry packets between devices that cannot reach each other directly, if an admin makes this device a relay")
	fset.IntVar(&o.Port, "port", 0, "UDP port for WireGuard")
	joinFile := fset.String("join-file", "", "first enroll this device with the link in this `file`, and delete the file")
	name := fset.String("name", defaultName(), "name for this device, when it is enrolled here")
	operator := fset.String("operator", "", "the `user` that may see this device's status, when it is enrolled here")
	downgrade := fset.Bool("downgrade", false, "let 'update' go back to an older knock")
	note := fset.String("progress", "", "write to this `file` what an enrollment waits for")
	return func(args []string) error {
		if len(args) != 1 || (args[0] != "install" && args[0] != "update" && args[0] != "remove") {
			return errors.New("use '" + sudo + "knk service install [--router] [--exit-node] [--use-exit NAME] [--relay]', '" + sudo + "knk service update' or '" + sudo + "knk service remove'")
		}
		if args[0] == "update" {
			given := ""
			fset.Visit(func(f *flag.Flag) {
				if f.Name != "downgrade" {
					given = f.Name
				}
			})
			if given != "" {
				return fmt.Errorf("an update keeps the choices that the service has; to change them, use '%sknk service install --%s' and the others you want", sudo, given)
			}
		}
		if err := needRoot("service " + args[0]); err != nil {
			return err
		}
		h := theHost()
		// Two at once would take the program away that the other goes back to.
		// A computer that never joined has no folder for the lock, or service.
		if _, ok := h.installed(); ok {
			unlock, err := stateDir().LockService()
			if err != nil {
				return err
			}
			defer unlock()
		}
		if args[0] == "remove" {
			if err := h.remove(ctx); err != nil {
				return err
			}
			fmt.Println("knock no longer starts with this computer. The device is still a member of its network.")
			return nil
		}
		if args[0] == "update" {
			self, err := os.Executable()
			if err != nil {
				return err
			}
			said, err := h.update(ctx, self, rootOnly, *downgrade)
			if err == nil {
				fmt.Println(said)
			}
			return err
		}
		if *joinFile != "" {
			if err := joinFrom(ctx, *joinFile, *name, *operator, *note); err != nil {
				return err
			}
		}
		// A service for a device that never joined would only fail and
		// start again, for ever.
		if id, err := stateDir().LoadIdentity(); err != nil {
			return errors.New("this computer has not joined a network yet; join with a link first ('" + sudo + "knk join -', or Connect this computer in the dashboard)")
		} else if _, err := stateDir().LoadLog(id.Network); err != nil {
			return errors.New("this computer started to join a network and never finished; join again with a link ('" + sudo + "knk join -', or with a link in the dashboard)")
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if err := h.install(ctx, self, o, rootOnly); err != nil {
			return err
		}
		fmt.Println("knock now runs on this computer, and starts with it. See how it is doing with 'knk status'.")
		return nil
	}
}

var (
	// lookWait is how long the service gets to show that it works before an
	// update. It may be just starting again, or without its server for a moment.
	lookWait = 10 * time.Second
	// startWait is how long it gets to answer once it was started.
	startWait = 30 * time.Second
	// steady is how long it then has to keep answering.
	steady = 3 * time.Second
)

// update has the service run this program in place of the copy it has, and
// keeps everything else about it. The computer may be one that can be reached
// only through this network. So a new program stays only if it works, and the
// old one is put back otherwise, whether or not anyone is there to see it.
// Callers hold the lock for the service.
func (h serviceHost) update(ctx context.Context, self string, check func(string) error, downgrade bool) (string, error) {
	if _, ok := h.installed(); !ok {
		return "", errors.New("there is no knock service on this computer; '" + sudo + "knk service install' makes one")
	}
	if err := check(h.bin); err != nil {
		return "", err
	}
	is, err := os.Stat(h.bin)
	if err != nil {
		return "", err
	}
	if mine, err := os.Stat(self); err != nil {
		return "", err
	} else if os.SameFile(mine, is) {
		return "", errors.New("this is the program that the service runs already; run 'service update' with the new knk")
	}
	before, worked := look(ctx)
	was := cmp.Or(before.Report.Knock, "an older one")
	if same, err := sameContent(self, h.bin); err != nil {
		return "", err
	} else if same && worked {
		return fmt.Sprintf("The service runs this program already, knock %s.", version.Knock), nil
	}
	if worked && !downgrade && before.Report.Knock != "" && !trust.AtLeast(version.Knock, before.Report.Knock) {
		return "", fmt.Errorf("the service runs knock %s, and this program is older, %s; to go back to it, add --downgrade", was, version.Knock)
	}

	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("nothing was changed: %w", err)
	}

	// The program to go back to. If there is one already, an update was broken
	// off. Unless the service works, that one is the better choice.
	keep := h.bin + ".before"
	_, err = os.Lstat(keep)
	made := worked || err != nil
	if made {
		os.Remove(keep)
		if err := keepCopy(h.bin, keep); err != nil {
			os.Remove(keep)
			return "", fmt.Errorf("nothing was changed: %w", err)
		}
	}
	// From here on it must end, one way or the other, also if this terminal
	// came through the network and is gone now.
	ctx = context.WithoutCancel(ctx)
	if err := h.place(self); err != nil {
		if made {
			os.Remove(keep)
		}
		return "", fmt.Errorf("nothing was changed: %w", err)
	}
	if err = h.restart(ctx); err == nil {
		err = answers(version.Knock, before.Connected)
	}
	if err == nil {
		os.Remove(keep)
		said := fmt.Sprintf("The service now runs knock %s.", version.Knock)
		if worked {
			said += fmt.Sprintf(" Before, it ran %s. Its choices are the same.", was)
		}
		if !before.Connected {
			said += " It was not connected to a server before, so whether it can be was not checked; see 'knk status'."
		}
		return said, nil
	}
	// This takes no room on the disk, which may be why the new one failed.
	back := h.swapIn(keep)
	if back != nil {
		return "", fmt.Errorf("knock %s does not work here (%w), and the one before could not be put back (%w); it is in %s", version.Knock, err, back, keep)
	}
	if back = h.restart(ctx); back == nil && worked {
		back = answers(before.Report.Knock, false)
	}
	switch {
	case back != nil:
		return "", fmt.Errorf("knock %s does not work here (%w), and the one before is back but did not start (%w); %s", version.Knock, err, back, h.saysWhy())
	case !worked:
		return "", fmt.Errorf("knock %s does not work here: %w; the one before, which did not either, is back; %s", version.Knock, err, h.saysWhy())
	}
	return "", fmt.Errorf("knock %s does not work here, so the service runs %s again: %w; %s", version.Knock, was, err, h.saysWhy())
}

// look asks the service how it is, and waits a little for a good answer.
func look(ctx context.Context) (s node.Status, runs bool) {
	for end := time.Now().Add(lookWait); ; {
		if got, err := node.ReadStatus(statusSocket); err == nil {
			s, runs = got, true
		}
		if runs && s.Connected || time.Now().After(end) || !sleepFor(ctx, 250*time.Millisecond) {
			return s, runs
		}
	}
}

// keepCopy gives a file a second name, or copies it where that cannot be.
func keepCopy(from, to string) error {
	if os.Link(from, to) == nil {
		return nil
	}
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o755)
}

// answers waits until the knock on this computer says that it is this version
// and, if asked for, that it has reached a server. One that stops again a
// moment later does not count.
func answers(want string, connected bool) error {
	var since time.Time
	for end := time.Now().Add(startWait); ; time.Sleep(250 * time.Millisecond) {
		s, err := node.ReadStatus(statusSocket)
		switch {
		case err != nil:
			err = errors.New("it does not answer")
		case s.Report.Knock != want:
			err = fmt.Errorf("knock %s answers", cmp.Or(s.Report.Knock, "of an older version"))
		case connected && !s.Connected:
			err = errors.New("it does not reach the server, and the one before did")
		case since.IsZero():
			since = time.Now()
			continue
		case time.Since(since) >= steady:
			return nil
		default:
			continue
		}
		since = time.Time{}
		if time.Now().After(end) {
			return err
		}
	}
}

func sameContent(a, b string) (bool, error) {
	x, err := os.ReadFile(a)
	if err != nil {
		return false, err
	}
	y, err := os.ReadFile(b)
	return bytes.Equal(x, y), err
}

// joinFrom enrolls this device with the link in file. The link may be a
// secret, which is why it comes in a file and not as an argument, where
// every user of this computer could read it.
func joinFrom(ctx context.Context, file, name, operator string, note string) error {
	raw, err := readOnce(file, false, "link")
	if err != nil {
		return err
	}
	l, err := link.Parse(raw)
	if err != nil {
		return err
	}
	if l.Kind != link.Invite && l.Kind != link.Join {
		return errors.New("this is not a link that adds a device")
	}
	if !trust.ValidName(name) {
		return errors.New("device names use a-z, 0-9 and hyphens, up to 63 characters")
	}
	uid, err := operatorID(operator)
	if err != nil {
		return err
	}
	// Nobody can stop this from the page once the password was given, so it
	// gives up by itself if no admin approves.
	ctx, stop := context.WithTimeout(ctx, approvalWait)
	defer stop()
	if moved, err := node.Follow(ctx, stateDir(), l); errors.Is(err, node.ErrEnrolled) {
		slog.Warn("this device stays with the servers it knows", "err", err)
		return nil
	} else if err != nil || moved {
		return err
	}
	_, err = node.Join(ctx, stateDir(), l, name, uid, nil, func(code string) {
		if note != "" {
			// This runs as root in a folder that belongs to the user, so
			// it makes the file anew and follows no link put in its place.
			b, _ := json.Marshal(progress{Code: code})
			if f, err := os.OpenFile(note, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o644); err == nil {
				f.Write(b)
				f.Close()
			}
		}
	})
	// Someone who presses the button twice has not done anything wrong.
	if errors.Is(err, node.ErrEnrolled) {
		return nil
	}
	if err == nil {
		return noteOperator(operator)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("no admin approved this device in 15 minutes; ask them, then try again")
	}
	return err
}
