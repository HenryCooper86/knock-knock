//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
)

// here writes what knock says the way it is typed on this system.
func here(text string) string { return text }

// sudo goes before a command that needs the administrator.
const sudo = "sudo "

// socketPath is where a running knock answers questions about itself.
const socketPath = "/var/run/knock-knock.sock"

const defaultStateDir = "/var/lib/knock-knock"

// noFollow makes opening a file fail where a link was put in its place.
const noFollow = syscall.O_NOFOLLOW

// elevated says whether this program runs as the administrator.
func elevated() bool { return os.Geteuid() == 0 }

func needRoot(cmd string) error {
	if !elevated() {
		return fmt.Errorf("this changes system networking; run it as 'sudo knk %s'", cmd)
	}
	return nil
}

// me names the user this program runs as, in the form setOperator takes.
func me() string { return strconv.Itoa(os.Getuid()) }

// invoker names the user who started this program through sudo, if any.
func invoker() string { return os.Getenv("SUDO_UID") }

// giveToInvoker lets that user have a file that this program just made.
func giveToInvoker(f *os.File) error {
	uid, err := strconv.Atoi(invoker())
	gid, gerr := strconv.Atoi(os.Getenv("SUDO_GID"))
	if !elevated() || err != nil || gerr != nil {
		return nil
	}
	return f.Chown(uid, gid)
}

// operatorID turns the name of the user who may see this device's status
// into the user id that the device remembers, or -1 for nobody.
func operatorID(user string) (int, error) {
	if user == "" {
		return -1, nil
	}
	uid, err := strconv.Atoi(user)
	if err != nil || uid < 0 {
		return -1, errors.New("--operator takes a user id")
	}
	return uid, nil
}

// noteOperator does nothing: the device's own record holds the user id.
func noteOperator(string) error { return nil }

// scratchDir makes a new folder for this user alone, for files that are
// handed to the administrator's side.
func scratchDir(prefix string) (string, error) { return os.MkdirTemp("", prefix) }

// removeSecret deletes the open file with a key in it.
func removeSecret(_ *os.File, name string) { os.Remove(name) }

// prepareHost gets this computer ready for 'knk up'. Only Windows needs it.
func prepareHost() error { return nil }

// start runs the command name. Windows has more ways to be started.
func start(ctx context.Context, name string, argv []string) error { return dispatch(ctx, name, argv) }

// openSecret opens a file that a user made for the administrator to read. It
// follows no link put in its place, and does not wait at a pipe.
func openSecret(file string) (*os.File, error) {
	return os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// foreign says whether a file is not one that a user made for this: one with
// a second name somewhere, or, coming from the dashboard, one that belongs to
// the administrator. A user's file never does, and such a file is not the
// user's to send anywhere.
func foreign(_ *os.File, fi os.FileInfo, page bool) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Nlink > 1 || (page && isRoot() && st.Uid == 0))
}

// ownFile gives a file this program made to the user uid.
func ownFile(f *os.File, uid int) error { return f.Chown(uid, -1) }

// opener is the command that shows a file in the browser of the user uid, or
// of this program's own user if that is negative.
func opener(file string, uid int) []string {
	args := []string{"xdg-open", file}
	if runtime.GOOS == "darwin" {
		args[0] = "/usr/bin/open"
	}
	if uid >= 0 {
		args = append([]string{"sudo", "-n", "-u", "#" + strconv.Itoa(uid)}, args...)
	}
	return args
}
