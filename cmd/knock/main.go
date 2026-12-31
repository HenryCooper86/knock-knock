// Command knock enrolls and runs a device, and administers a network.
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
)

const usage = `knock connects your devices in a private, encrypted network.

Admin commands (run as yourself; the admin key stays on this computer):
  knock create - [--name home] [--range 100.80.0.0/16]
                                             create a network; asks for the claim link
  knock invite [--uses 1] [--expires 24h] [--groups servers,web] [--devices-expire 90d]
                                             make a secret link that enrolls a device
  knock link                                 show the public link for requesting approval
  knock pending                              list devices waiting for approval
  knock approve <code> [--groups servers] [--expires 90d]
                                             approve the device showing this code
  knock sign-in set <provider> <client ID>   let people sign in to show whose device is waiting
  knock sign-in show | off
  knock devices                              list devices and their groups
  knock group <device> <groups>              set a device's groups: servers,web or none
  knock expire <device> <when>               set when a device stops being a member, or renew it:
                                             90d, 12h, 2027-01-10 or never
  knock revoke <name>                        remove a device permanently
  knock share <device> <services> [--for 7d] let one device from outside open tcp/22 or such on one device
                                             here, and nothing else, until it expires by itself
  knock invites                              list usable invites
  knock revoke-invite <id>                   cancel an invite

  knock retry [--give-up]                    send a change again that was signed and never confirmed, or
                                             give it up; until then this computer signs no other change

  knock server list                          show the servers and whether they work
  knock server add - [--yes]                 add one, so that the network survives a failure;
                                             asks for the claim link the new server printed
  knock server remove <address>

  knock dashboard [--port N] [--no-open]     do all of this in your browser, also what comes before a
                                             network: create one, take one over, connect this computer.
                                             A secret is asked for in a window of your system, or by
                                             the program named in KNOCK_ASKPASS
  knock canvas [--port N] [--no-open]        draw the network, also before one exists: devices, groups
                                             and who may open what; then build it step by step

When the admin computer is lost or stolen:
  knock recovery-kit                         make a second owner key to keep offline; 'knock create'
                                             makes the first one
  knock recover -                            on another computer: take over with the kit's key, then
                                             remove the lost one with 'knock admin remove'

More than one admin (each has a key of their own, on their own computer):
  knock admin list
  knock admin new <join link>                on the new admin's computer: make a key and print it
  knock admin add <key> <name> [--role manager] [--groups guests]
                                             owner: full control; manager: devices and access;
                                             enroller: lets devices in, only into --groups
  knock admin role <name> <role> [--groups guests]
  knock admin remove <name>
  knock admin lock | unlock                  put this computer's admin key behind a passphrase, so that
                                             a copy of the file is not a copy of the key
  knock two-person <kinds | off>             need two admins to change: rules,groups,networks,devices,admins
  knock changes                              list changes that wait for a second admin
  knock sign <id> [--yes]                    show one and approve it as the second admin
  knock reject <id>                          end one, or withdraw your own

Access commands (nothing is allowed until a policy allows it):
  knock policy show                          print the current policy as a file
  knock policy template [home|office|servers]
                                             print rules to start from, with checks that keep them true
  knock policy check <file>                  show what would change, without changing it
  knock policy apply <file> [--yes]          show what would change, confirm, then apply
                                             ('off' before a rule keeps it and shuts its door)
  knock explain <from> <to> [service]        say what is allowed and which rule allows it

Networks behind a device, such as an office or a printer:
  knock route add <name> <address or network> <device> [<device>...] [--yes]
                                             name it, so that policies can allow it; with
                                             several devices, each device that uses it
                                             takes the first one it can reach
  knock route through <name> <device> [<device>...] [--yes]
                                             change which devices lead to it, and their order
  knock route remove <name>
  knock route list

A device as a relay, for devices that cannot reach each other directly:
  knock relay add <device> [--yes]           let the others send through it, in place of a server;
                                             it cannot read what it carries, and carries only once
                                             it is started with --relay
  knock relay remove <device> [--yes]
  knock relay list

Internet through a device, and DNS servers that no server can swap:
  knock exit add <name> <device> [--yes]     let devices that a rule allows leave through it
  knock exit remove <name>
  knock dns set <domain> <server>...         ask these servers about names under a domain;
                                             the domain . is every other name, on devices that use an exit
  knock dns remove <domain>
  knock dns list

Device commands:
  sudo knock join <link> [--name laptop] [--no-sign-in]
                                             enroll this device; use "-" to paste a secret link
  sudo knock up [--port N] [--endpoint IP:PORT] [--router] [--exit-node] [--use-exit NAME] [--relay]
               [--no-names] [--no-dns]
                                             --router lets this device forward for routes (Linux)
                                             --exit-node lets it be an exit for others (Linux)
                                             --use-exit sends this device's internet traffic through an exit (Linux)
                                             --relay lets it carry for devices that cannot reach each other,
                                             if an admin makes it a relay
                                             --no-names leaves /etc/hosts alone
                                             --no-dns ignores the DNS servers the admins signed
  sudo knock service install [--router] [--exit-node] [--use-exit NAME] [--relay]
                                             keep this device connected: start knock with the computer,
                                             and again if it stops; 'sudo knock service remove' undoes it
  knock status [--json]
  knock whois <address or name> [--json]     who that is, by the signed log: the device, who signed in
                                             on it, its groups. For a program that lets people in by
                                             their knock address. Fails if nobody has it

Events, sent by this device to a log system (it sends only what it verified or saw itself):
  sudo knock logs add datadog [--site datadoghq.eu]
  sudo knock logs add elastic --url https://es.example:9200 [--index logs-knock-default]
  sudo knock logs add wazuh --url udp://wazuh.example:514
  sudo knock logs add http --url https://example.com/events [--auth] [--sign]
  sudo knock logs add syslog --url tls://logs.example:6514
  sudo knock logs add file --url /var/log/knock-events.json
                                             a key is asked for and not shown; a test event is sent first.
                                             With any: [--name N] [--send changes,refused,alarms,devices]
                                             [--history] sends every change so far as well
  knock logs                                 list them, and how the sending goes
  sudo knock logs test <name>
  sudo knock logs remove <name>

Workflows, run by this device: when something happens, tell somebody and prepare a change
(a workflow cannot change the network; an admin signs what it prepared, or does not):
  sudo knock workflows channel add slack     the webhook's address is asked for and not shown
  sudo knock workflows channel add web [--auth] [--sign]
  sudo knock workflows channel add email --server smtp://mail.example.com:587 --from A --to B [--user U]
  sudo knock workflows channel test|remove <name>
  knock workflows                            list channels, workflows and what they prepared
  knock workflows show                       the workflows as JSON; the dashboard builds them by hand
  sudo knock workflows set --file F          replace them with those in a file
  sudo knock workflows test|remove <name>
  knock doctor [device]                      say what keeps this device from the others, or from one
                                             of them, and what to do about it
`

type command struct {
	args int // required positional arguments, or -1 if the command checks them
	run  func(ctx context.Context, fs *flag.FlagSet) func(args []string) error
}

var commands = map[string]command{
	"create": {1, create}, "invite": {0, invite}, "link": {0, joinLink}, "pending": {0, pending},
	"approve": {1, approve}, "devices": {0, devices}, "revoke": {1, revoke}, "expire": {2, expire},
	"admin": {-1, adminCommand}, "recovery-kit": {0, recoveryKit}, "recover": {1, recoverCommand}, "share": {2, shareCommand}, "two-person": {-1, twoPerson}, "changes": {0, changesCommand}, "sign": {1, signCommand}, "reject": {1, rejectCommand}, "retry": {0, retryCommand},
	"invites": {0, invites}, "revoke-invite": {1, revokeInvite},
	"group": {2, setGroups}, "policy": {-1, policyCommand}, "explain": {-1, explain}, "route": {-1, routeCommand}, "relay": {-1, relayCommand}, "exit": {-1, exitCommand}, "dns": {-1, dnsCommand}, "dashboard": {0, dashboard}, "canvas": {0, canvas}, "sign-in": {-1, signInCommand}, "server": {-1, serverCommand},
	"join": {1, join}, "up": {0, up}, "status": {0, status}, "whois": {1, whois}, "doctor": {-1, doctor}, "service": {-1, serviceCommand},
	"logs": {-1, logsCommand}, "workflows": {-1, workflowsCommand},
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Print(here(usage))
		return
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
		fmt.Fprintln(os.Stderr, "knock:", here(err.Error()))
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
	if c.args >= 0 && len(args) != c.args {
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
	s, err := stdin.ReadString('\n')
	if s = strings.TrimSpace(s); s == "" {
		return "", errors.Join(errors.New("no link on standard input"), err)
	}
	return s, nil
}
