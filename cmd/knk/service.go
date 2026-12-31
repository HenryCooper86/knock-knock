package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/netif"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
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
	note := fset.String("progress", "", "write to this `file` what an enrollment waits for")
	return func(args []string) error {
		if len(args) != 1 || (args[0] != "install" && args[0] != "remove") {
			return errors.New("use '" + sudo + "knk service install [--router] [--exit-node] [--use-exit NAME] [--relay]' or '" + sudo + "knk service remove'")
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
