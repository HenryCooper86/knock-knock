// Command knk enrolls and runs a device, and administers a network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/HenryCooper86/knock-knock/internal/version"
)

const usage = `knk is the command of knock-knock, which connects your devices in a private, encrypted network.

Admin commands (run as yourself; the admin key stays on this computer):
  knk create - [--name home] [--range 100.80.0.0/16]
                                             create a network; asks for the claim link
  knk invite [--uses 1] [--expires 24h] [--groups servers,web] [--devices-expire 90d]
                                             make a secret link that enrolls a device
  knk link                                   show the public link for requesting approval
  knk pending                                list devices waiting for approval
  knk approve <code> [--groups servers] [--expires 90d]
                                             approve the device showing this code
  knk sign-in set <provider> <client ID>     let people sign in to show whose device is waiting
  knk sign-in show | off
  knk devices                                list devices and their groups
  knk group <device> <groups>                set a device's groups: servers,web or none
  knk expire <device> <when>                 set when a device stops being a member, or renew it:
                                             90d, 12h, 2027-01-10 or never
  knk revoke <name>                          remove a device permanently
  knk share <device> <services> [--for 7d]   let one device from outside open tcp/22 or such on one device
                                             here, and nothing else, until it expires by itself
  knk invites                                list usable invites
  knk revoke-invite <id>                     cancel an invite

  knk retry [--give-up]                      send a change again that was signed and never confirmed, or
                                             give it up; until then this computer signs no other change

  knk server list                            show the servers and whether they work
  knk server add - [--yes]                   add one, so that the network survives a failure;
                                             asks for the claim link the new server printed
  knk server remove <address>
  knk server restore - [--from FILE] [--anyway] [--yes]
                                             when every server is lost: bring the network back on a new
                                             one, from the copy that this computer and each device have;
                                             asks for the claim link the new server printed
  knk server follow [<link>]                 on another admin's computer, after that: say who signed for
                                             the new server, and use it
  sudo knk history save FILE                 on any device: save its copy of the network's history, for
                                             --from. It has names, addresses and rules in it, so keep
                                             it private

  knk dashboard [--port N] [--no-open]       do all of this in your browser, also what comes before a
                                             network: create one, take one over, connect this computer.
                                             A secret is asked for in a window of your system, or by
                                             the program named in KNOCK_ASKPASS
  knk canvas [--port N] [--no-open]          draw the network, also before one exists: devices, groups
                                             and who may open what; then build it step by step

When the admin computer is lost or stolen:
  knk recovery-kit                           make a second owner key to keep offline; 'knk create'
                                             makes the first one
  knk recover - [--from FILE]                on another computer: take over with the kit's key, then
                                             remove the lost one with 'knk admin remove'. If the kit's
                                             servers are gone, use a file from 'knk history save';
                                             --anyway does so against what a server says that was taken over

More than one admin (each has a key of their own, on their own computer):
  knk admin list
  knk admin new <join link>                  on the new admin's computer: make a key and print it
  knk admin add <key> <name> [--role manager] [--groups guests]
                                             owner: full control; manager: devices and access;
                                             enroller: lets devices in, only into --groups
  knk admin role <name> <role> [--groups guests]
  knk admin remove <name>
  knk admin lock | unlock                    put this computer's admin key behind a passphrase, so that
                                             a copy of the file is not a copy of the key
  knk two-person <kinds | off>               need two admins to change: rules,groups,networks,devices,admins
  knk changes                                list changes that wait for a second admin
  knk sign <id> [--yes]                      show one and approve it as the second admin
  knk reject <id>                            end one, or withdraw your own

Access commands (nothing is allowed until a policy allows it):
  knk policy show                            print the current policy as a file
  knk policy template [home|office|servers]
                                             print rules to start from, with checks that keep them true
  knk policy check <file>                    show what would change, without changing it
  knk policy apply <file> [--yes]            show what would change, confirm, then apply
                                             ('off' before a rule keeps it and shuts its door)
  knk explain <from> <to> [service]          say what is allowed and which rule allows it

Networks behind a device, such as an office or a printer:
  knk route add <name> <address or network> <device> [<device>...] [--yes]
                                             name it, so that policies can allow it; with
                                             several devices, each device that uses it
                                             takes the first one it can reach
  knk route through <name> <device> [<device>...] [--yes]
                                             change which devices lead to it, and their order
  knk route remove <name>
  knk route list

A device as a relay, for devices that cannot reach each other directly:
  knk relay add <device> [--yes]             let the others send through it, in place of a server;
                                             it cannot read what it carries, and carries only once
                                             it is started with --relay
  knk relay remove <device> [--yes]
  knk relay list

Internet through a device, and DNS servers that no server can swap:
  knk exit add <name> <device> [--yes]       let devices that a rule allows leave through it
  knk exit remove <name>
  knk dns set <domain> <server>...           ask these servers about names under a domain;
                                             the domain . is every other name, on devices that use an exit
  knk dns remove <domain>
  knk dns list

Device commands:
  sudo knk join <link> [--name laptop] [--no-sign-in]
                                             enroll this device; use "-" to paste a secret link
  sudo knk up [--port N] [--endpoint IP:PORT] [--router] [--exit-node] [--use-exit NAME] [--relay]
              [--no-names] [--no-dns]
                                             --router lets this device forward for routes (Linux)
                                             --exit-node lets it be an exit for others (Linux)
                                             --use-exit sends this device's internet traffic through an exit (Linux)
                                             --relay lets it carry for devices that cannot reach each other,
                                             if an admin makes it a relay
                                             --no-names leaves /etc/hosts alone
                                             --no-dns ignores the DNS servers the admins signed
  sudo knk service install [--router] [--exit-node] [--use-exit NAME] [--relay]
                                             keep this device connected: start knock with the computer,
                                             and again if it stops; 'sudo knk service remove' undoes it
  sudo knk service update                    after you got a newer knk: make the service run it, with
                                             the choices it has; if it does not work, the old one is back
  knk update [--check] [--yes]               install the newest release, after checking its signature, the
                                             way this knk was installed; --check only says if there is one.
                                             knock never looks for a newer version by itself
  knk status [--json]
  knk version
  knk whois <address or name> [--json]       who that is, by the signed log: the device, who signed in
                                             on it, its groups. For a program that lets people in by
                                             their knock address. Fails if nobody has it

Events, sent by this device to a log system (it sends only what it verified or saw itself):
  sudo knk logs add datadog [--site datadoghq.eu]
  sudo knk logs add elastic --url https://es.example:9200 [--index logs-knock-default]
  sudo knk logs add wazuh --url udp://wazuh.example:514
  sudo knk logs add http --url https://example.com/events [--auth] [--sign]
  sudo knk logs add syslog --url tls://logs.example:6514
  sudo knk logs add file --url /var/log/knock-events.json
                                             a key is asked for and not shown; a test event is sent first.
                                             With any: [--name N] [--send changes,refused,alarms,devices]
                                             [--history] sends every change so far as well
  knk logs                                   list them, and how the sending goes
  sudo knk logs test <name>
  sudo knk logs remove <name>

Workflows, run by this device: when something happens, tell somebody and prepare a change
(a workflow cannot change the network; an admin signs what it prepared, or does not):
  sudo knk workflows channel add slack       the webhook's address is asked for and not shown
  sudo knk workflows channel add web [--auth] [--sign]
  sudo knk workflows channel add email --server smtp://mail.example.com:587 --from A --to B [--user U]
  sudo knk workflows channel test|remove <name>
  knk workflows                              list channels, workflows and what they prepared
  knk workflows show                         the workflows as JSON; the dashboard builds them by hand
  sudo knk workflows set --file F            replace them with those in a file
  sudo knk workflows test|remove <name>
  knk doctor [device]                        say what keeps this device from the others, or from one
                                             of them, and what to do about it
`

// failed stands before what went wrong. The dashboard looks for it in what the
// administrator's side of this program printed.
const failed = "knk:"

type command struct {
	args int // required positional arguments, or -1 if the command checks them
	run  func(ctx context.Context, fs *flag.FlagSet) func(args []string) error
}

var commands = map[string]command{
	"create": {1, create}, "invite": {0, invite}, "link": {0, joinLink}, "pending": {0, pending},
	"approve": {1, approve}, "devices": {0, devices}, "revoke": {1, revoke}, "expire": {2, expire},
	"admin": {-1, adminCommand}, "recovery-kit": {0, recoveryKit}, "recover": {1, recoverCommand}, "share": {2, shareCommand}, "two-person": {-1, twoPerson}, "changes": {0, changesCommand}, "sign": {1, signCommand}, "reject": {1, rejectCommand}, "retry": {0, retryCommand},
	"invites": {0, invites}, "revoke-invite": {1, revokeInvite},
	"group": {2, setGroups}, "policy": {-1, policyCommand}, "explain": {-1, explain}, "route": {-1, routeCommand}, "relay": {-1, relayCommand}, "exit": {-1, exitCommand}, "dns": {-1, dnsCommand}, "dashboard": {0, dashboard}, "canvas": {0, canvas}, "sign-in": {-1, signInCommand}, "server": {-1, serverCommand}, "history": {2, historyCommand},
	"join": {1, join}, "up": {0, up}, "status": {0, status}, "version": {0, versionCommand}, "whois": {1, whois}, "doctor": {-1, doctor}, "service": {-1, serviceCommand}, "update": {0, updateCommand},
	"logs": {-1, logsCommand}, "workflows": {-1, workflowsCommand},
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Print(here(usage))
		return
	}
	if os.Args[1] == "--version" {
		os.Args[1] = "version"
	}
	ends := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) { // as it is under nohup
		ends = append(ends, syscall.SIGHUP) // the terminal was closed
	}
	ctx, stop := signal.NotifyContext(context.Background(), ends...)
	defer stop()
	err := start(ctx, os.Args[1], os.Args[2:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if w := new(waiting); errors.As(err, &w) {
		fmt.Println(w)
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, failed, here(err.Error()))
		os.Exit(1)
	}
}

func versionCommand(context.Context, *flag.FlagSet) func([]string) error {
	return func([]string) error {
		fmt.Println("knk", version.Knock)
		return nil
	}
}

func dispatch(ctx context.Context, name string, argv []string) error {
	c, ok := commands[name]
	if !ok {
		return fmt.Errorf("unknown command %q; run 'knk help'", name)
	}
	fs := flag.NewFlagSet("knk "+name, flag.ContinueOnError)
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
	if c.args >= 0 && len(args) != c.args {
		return fmt.Errorf("'knk %s' takes %d argument(s), got %d; run 'knk help'", name, c.args, len(args))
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
	s, err := stdin.ReadString('\n')
	if s = strings.TrimSpace(s); s == "" {
		return "", errors.Join(errors.New("no link on standard input"), err)
	}
	return s, nil
}
