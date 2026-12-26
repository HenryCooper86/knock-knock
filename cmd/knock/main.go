// Command knock enrolls and runs a device, and administers a network.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const usage = `knock connects your devices in a private, encrypted network.

Admin commands (run as yourself; the admin key stays on this computer):
  knock create - [--name home] [--range 100.80.0.0/16]
                                             create a network; asks for the claim link
  knock invite [--uses 1] [--expires 24h]    make a secret link that enrolls a device
  knock link                                 show the public link for requesting approval
  knock pending                              list devices waiting for approval
  knock approve <fingerprint>                approve the device showing this fingerprint
  knock devices                              list devices
  knock revoke <name>                        remove a device permanently
  knock invites                              list usable invites
  knock revoke-invite <id>                   cancel an invite

Device commands:
  sudo knock join <link> [--name laptop]     enroll this device; use "-" to paste a secret link
  sudo knock up [--port N] [--endpoint IP:PORT]
  knock status [--json]
`

type command struct {
	args int // required positional arguments
	run  func(ctx context.Context, fs *flag.FlagSet) func(args []string) error
}

var commands = map[string]command{
	"create": {1, create}, "invite": {0, invite}, "link": {0, joinLink}, "pending": {0, pending},
	"approve": {1, approve}, "devices": {0, devices}, "revoke": {1, revoke},
	"invites": {0, invites}, "revoke-invite": {1, revokeInvite},
	"join": {1, join}, "up": {0, up}, "status": {0, status},
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Print(usage)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := dispatch(ctx, os.Args[1], os.Args[2:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "knock:", err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, name string, argv []string) error {
	c, ok := commands[name]
	if !ok {
		return fmt.Errorf("unknown command %q; run 'knock help'", name)
	}
	fs := flag.NewFlagSet("knock "+name, flag.ContinueOnError)
	run := c.run(ctx, fs)
	// The flag package stops at the first positional argument; allow any order.
	var args []string
	for {
		if err := fs.Parse(argv); err != nil {
			return err
		}
		if argv = fs.Args(); len(argv) == 0 {
			break
		}
		args, argv = append(args, argv[0]), argv[1:]
	}
	if len(args) != c.args {
		return fmt.Errorf("'knock %s' takes %d argument(s), got %d; run 'knock help'", name, c.args, len(args))
	}
	return run(args)
}

// readSecret lets a link be piped in, which keeps it out of process listings
// and shell history.
func readSecret(arg string) (string, error) {
	if arg != "-" {
		return arg, nil
	}
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprint(os.Stderr, "Paste the link: ")
	}
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if s = strings.TrimSpace(s); s == "" {
		return "", errors.Join(errors.New("no link on standard input"), err)
	}
	return s, nil
}
