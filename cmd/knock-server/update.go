package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/update"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

const program = "knock-server"

// updateCommand asks GitHub, and only when somebody runs it. A server never
// looks for a newer version by itself.
func updateCommand(args []string) error {
	fs := flag.NewFlagSet("knock-server update", flag.ExitOnError)
	check := fs.Bool("check", false, "only say whether there is a newer knock")
	yes := fs.Bool("yes", false, "do not ask before installing it")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	ctx := context.Background()
	r, err := update.Latest(ctx)
	if err != nil {
		return err
	}
	if trust.AtLeast(version.Knock, r.Version) {
		fmt.Printf("This is knock-server %s. The newest release is %s, so there is nothing to install.\n", version.Knock, r.Version)
		return nil
	}
	fmt.Printf("There is a newer knock, %s. This is %s. What is new:\n  https://github.com/HenryCooper86/knock-knock/releases/tag/v%[1]s\n", r.Version, version.Knock)
	if *check {
		fmt.Println("To install it: sudo knock-server update")
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	tool := update.Installed(ctx, self, program)
	if os.Geteuid() != 0 && (tool != "" || !update.CanWrite(filepath.Dir(self))) {
		return errors.New("only root can do this; run 'sudo knock-server update'")
	}
	how := "in place of " + self
	if tool != "" {
		how = "with " + string(tool)
	}
	if !*yes {
		if err := confirm(fmt.Sprintf("Install knock-server %s %s?", r.Version, how)); err != nil {
			return err
		}
	}
	if tool == "" {
		return inPlace(ctx, r, self)
	}
	return withPackage(ctx, r, self, tool, *yes)
}

// stdin is the one reader of standard input, so that no answer is lost.
var stdin = bufio.NewReader(os.Stdin)

func confirm(question string) error {
	fmt.Printf("%s [y/N] ", question)
	answer, _ := stdin.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a == "y" || a == "yes" {
		return nil
	}
	return errors.New("nothing was changed")
}

// isNow makes sure that a program is the server of this version, and runs here.
func isNow(path, want string) error { return update.Runs(path, program+" "+want, "--version") }

// backWait is how long going back is tried.
const backWait = 10 * time.Minute

// withPackage installs the package of this system, which restarts the service.
// If the new server does not run, the one before comes back.
func withPackage(ctx context.Context, r *update.Release, self string, tool update.Tool, yes bool) error {
	state := show("ActiveState")
	if exe := runs(); state == "active" && exe != self {
		return fmt.Errorf("nothing was changed: the service runs %s, and this is %s. Update the one that it runs", exe, self)
	}
	name := tool.File(program, r.Version)
	b, err := r.Fetch(ctx, name)
	if err != nil {
		return err
	}
	// The way back has to be here before anything changes.
	old, err := update.At(ctx, version.Knock)
	if err != nil {
		return fmt.Errorf("without the release that runs now there would be no way back to it, so nothing was changed; you can install %s by hand: %w", name, err)
	}
	oldName := tool.File(program, old.Version)
	before, err := old.Fetch(ctx, oldName)
	if err != nil {
		return err
	}
	// Between two attempts of one that fails it is "activating". Such a server
	// serves nobody, so there is nothing to ask it and nothing to go back to.
	ran, failing := state == "active", state != "active" && state != "inactive" && state != "failed" && state != ""
	if ran {
		says, ok := spared(time.Minute)
		if !ok {
			if yes {
				return fmt.Errorf("nothing was changed. %s 'knk server list' on your computer says how the servers are. To update this one all the same, leave out --yes", says)
			}
		}
		fmt.Println(says)
		if !ok {
			if err := confirm("Update this server all the same?"); err != nil {
				return err
			}
		}
	}
	// From here on it goes to the end, also if this terminal is gone.
	signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	err = tool.Install(name, b)
	if err != nil && isNow(self, version.Knock) == nil && (!ran || stays(self, 20*time.Second)) {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	if err == nil {
		err = isNow(self, r.Version)
	}
	if err == nil && ran && !stays(self, 40*time.Second) {
		err = fmt.Errorf("knock-server %s does not keep running; 'sudo journalctl -u knock-server' says why", r.Version)
	}
	if err == nil {
		if failing && !stays(self, 40*time.Second) {
			return fmt.Errorf("knock-server is %s now, and the service still fails, as it did before; 'sudo journalctl -u knock-server' says why", r.Version)
		}
		fmt.Printf("knock-server is %s now.\n", r.Version)
		switch state {
		case "":
			fmt.Println("systemd does not run it here. If something else does, restart it.")
		case "inactive", "failed":
			fmt.Println("The service was not running before. To start it: sudo systemctl start knock-server")
		}
		return nil
	}
	fmt.Printf("%v\nGoing back to %s.\n", err, version.Knock)
	// Something else may be installing packages in this moment, such as the
	// system's own updates.
	back := tool.Install(oldName, before)
	for end := time.Now().Add(backWait); back != nil && time.Now().Before(end); back = tool.Install(oldName, before) {
		fmt.Println("Trying again in 10 seconds.")
		time.Sleep(10 * time.Second)
	}
	if back != nil {
		back = fmt.Errorf("%w. Install it by hand: %s, from https://github.com/HenryCooper86/knock-knock/releases/tag/v%s", back, oldName, old.Version)
	}
	if back == nil {
		back = isNow(self, version.Knock)
	}
	if back == nil && ran {
		if back = update.ToTheEnd("systemctl", "restart", service); back == nil && !stays(self, 40*time.Second) {
			back = errors.New("it does not keep running either; see 'sudo journalctl -u knock-server'")
		}
	}
	if back != nil {
		return fmt.Errorf("the update failed, and so did going back to knock-server %s: %w", version.Knock, back)
	}
	return fmt.Errorf("the update failed, and this server is knock-server %s again", version.Knock)
}

// inPlace puts the program where this one is. What starts the server is not
// ours then, so neither is restarting it.
func inPlace(ctx context.Context, r *update.Release, self string) error {
	b, err := r.Fetch(ctx, update.Archive(program, r.Version, runtime.GOOS, runtime.GOARCH))
	if err != nil {
		return err
	}
	now, err := update.Program(b, program, r.Version, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	at, err := update.Put(filepath.Dir(self), now)
	if err != nil {
		return err
	}
	defer os.Remove(at)
	if err := isNow(at, r.Version); err != nil {
		return err
	}
	if err := os.Rename(at, self); err != nil {
		return err
	}
	fmt.Printf("%s is knock-server %s now. A server that is running stays as it is until you restart it.\nIf the network has several, restart one at a time, and look at 'knk server list' in between.\n", self, r.Version)
	return nil
}
