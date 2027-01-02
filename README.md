<p align="center">
  <img src="site/assets/logo.svg" alt="knock-knock" width="300">
</p>

<p align="center">
  A self-hosted, WireGuard-based <b>zero trust</b> mesh network in which even <b>the control server is not trusted</b>.
</p>

<p align="center">
  <a href="https://knock.bionicloud.net">Website</a> |
  <a href="docs/guide.md">Guide</a> |
  <a href="docs/zero-trust.md">Zero trust</a> |
  <a href="docs/design.md">Design</a> |
  <a href="docs/comparison.md">Comparison</a>
</p>

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/dashboard-overview-light.webp">
  <img src="docs/images/dashboard-overview-dark.webp" alt="The dashboard's first page: a card for each group with its devices, a labelled line between groups with an allowed connection between them, the server apart because it holds no key, and a list of what needs attention.">
</picture>

Nothing is open until a signed rule opens it, every device proves who it is with a key, and each
device enforces the rules itself. Admins sign every change and each device checks the signatures,
so a server that has been taken over cannot add a device, change a rule or redirect an address.

## Contents

- [What it does](#what-it-does)
- [Screenshots](#screenshots)
- [Status](#status)
- [Quick start](#quick-start)
- [Documentation](#documentation)
- [What is where](#what-is-where)
- [Test](#test)
- [License](#license)

## What it does

- **Nothing is open unless a rule opens it.** A rule names who may open what, and every device
  checks the rules itself. A change shows who gains and who loses what before you sign it.
- **The server holds no key.** It passes signed messages on. What a server that has been taken
  over can still do is [listed in full](docs/design.md#what-a-compromised-server-can-do).
- **Devices connect directly** through most NATs. When they cannot, they send through one of your
  own devices that you made a relay, or through a server; neither can read what it carries.
- **Names, networks and exits.** `ssh nas` from anywhere, a printer or a whole office network
  through a device next to it (or through a second one when the first stops), and a device's
  internet traffic through another one.
- **Several admins, with limits.** Owners, managers and enrollers each sign with a key of their
  own, and a change can need two of them. Access can end by itself on a date.
- **People sign in, and you still decide.** With [Pocket ID](https://github.com/pocket-id/pocket-id),
  which you run yourself and which uses passkeys, or any OpenID Connect provider, a new device
  shows you whose it is and the groups they are in there. Your computer checks that, not the server,
  and no device is let in or put in a group without you.
- **A dashboard and a canvas on your own computer,** not on the server. Draw the network before
  you build it, then build it one step at a time. Everything can be done in the browser or in a
  terminal.
- **It tells you.** Events go to your log system, a workflow tells you and gets a change ready to
  sign, and `knk doctor` names the reason two devices do not talk.

## Screenshots

The dashboard, on a made-up network of eleven devices.

<table>
  <tr>
    <td width="50%" valign="top"><img src="docs/images/dashboard-devices.webp" alt="The Devices page: each device with its address, groups, system, version of knock and state."><br><b>Devices.</b> What each one runs and whether it has the latest change.</td>
    <td width="50%" valign="top"><img src="docs/images/dashboard-rules.webp" alt="The Rules page: a rule is built from three choices, and each rule in the list has a switch."><br><b>Rules.</b> Build one by choosing who may open what, and turn one off without losing it.</td>
  </tr>
  <tr>
    <td valign="top"><img src="docs/images/dashboard-preview.webp" alt="What would change: one device loses one port on the database, and three checks still hold."><br><b>Before you sign.</b> Who gains and who loses what, and whether your checks still hold.</td>
    <td valign="top"><img src="docs/images/dashboard-rewind.webp" alt="Rewind: a slider over every signed change, with the network diagram as it was after the chosen one."><br><b>Rewind.</b> Who could open what after any change ever signed.</td>
  </tr>
  <tr>
    <td valign="top"><img src="docs/images/dashboard-networks.webp" alt="The Networks page: two networks behind a device, each through two devices, one exit and one relay."><br><b>Networks.</b> Things that cannot run knock, exits, relays and DNS servers.</td>
    <td valign="top"><img src="docs/images/dashboard-canvas.webp" alt="The canvas with the blueprint of an office with guests, and beside it the steps that turn the drawing into a network."><br><b>Canvas.</b> Draw the network first, from a blueprint or from nothing. The list beside it builds it with you.</td>
  </tr>
</table>

[The website](https://knock.bionicloud.net) has a tour, a year in the life of one network, and a
server that you have taken over, to try to break in with.

<table>
  <tr>
    <td width="50%" valign="top"><img src="docs/images/website-home.webp" alt="The top of the website: a network diagram in which you play a server that was taken over, and every attempt is refused."><br><b>Try to break in.</b> You play the server, and every device refuses you.</td>
    <td width="50%" valign="top"><img src="docs/images/website-limits.webp" alt="The website's list of what a server that has been taken over can do: six things refused, four not prevented."><br><b>The limits, in full.</b> Six things refused, four not prevented.</td>
  </tr>
</table>

## Status

**Version 0.9.0. It works, and it is not ready for production.** It has had no independent
security review. The end of the design document lists what else is missing.

| Runs on | As | How far it is |
| --- | --- | --- |
| Linux | device, router, exit, relay, server | tested with real programs in containers on every change |
| macOS | device | tested on GitHub's Mac machines on every change |
| Windows | device | new: tested on GitHub's Windows machines only |
| Android | device, as an app | new: has run in an emulator, on no real phone yet |
| iPhone | device, as an app | built: its screens have run in a simulator, its tunnel never has |

The dashboard and the canvas run on the admin's own computer: Linux, macOS or Windows.

## Quick start

Get `knk`, the command for devices and admins, and `knock-server` for the server:

- **Mac:** `brew install HenryCooper86/knock-knock/knk`
- **Linux:** the packages for Debian, Ubuntu, Fedora and Red Hat from the [newest release](https://github.com/HenryCooper86/knock-knock/releases/latest).
  `sudo apt install ./FILE` or `sudo dnf install ./FILE` installs one.
- **Windows:** the `.zip` from the same place. It is a preview, and Windows warns about it, because no publisher signed it.

[Every release is signed](docs/releasing.md#check-a-release), and two commands check what you downloaded. To build both
from the source instead, run `go build -o bin/ ./cmd/...` and write `./bin/` in front of the commands below.

**New to this?** `knk canvas` opens a drawing board in your browser, also before any
network exists, and walks you through the steps below. **Prefer buttons?** `knk dashboard`
does everything except starting the server.

1. On a Linux machine that every device can reach, with TCP and UDP 8443 open:

       sudo knock-server --advertise vpn.example.com:8443

   It prints a private claim link.

2. On your computer:

       knk create -        # paste the claim link
       knk invite

   Back up the admin key file it names. Losing it means losing control of the network.

3. On each device:

       sudo knk join -     # paste the invite link
       sudo knk up

4. Allow access. Devices cannot reach each other until a policy says so. Write a file:

       allow laptop -> nas: tcp/22, tcp/443, icmp

   and apply it on your computer:

       knk policy apply access.txt     # shows what changes and asks first

[The guide](docs/guide.md) has these steps in full and fourteen more: names, networks behind a
device, relays, sign-in, three servers, several admins, exits, DNS, checks, sharing with a guest,
recovery, your log system and workflows.

## Documentation

| | |
| --- | --- |
| [The guide](docs/guide.md) | Every step, with its commands. |
| [Zero trust](docs/zero-trust.md) | What zero trust asks for, what knock-knock covers and what it does not, and how to set up a network that follows it. |
| [Design](docs/design.md) | How it works, its limits, and what is still missing before production use. |
| [Releases](docs/releasing.md) | How to check what you downloaded, and how a release is made and signed. |
| [Security](SECURITY.md) | How to report a problem privately, and what counts as one. |
| [Comparison](docs/comparison.md) | knock-knock next to NetBird, Tailscale, Nebula, innernet and others: what they have, what we built and what we left out. |
| [knock.bionicloud.net](https://knock.bionicloud.net) | The website. |

## What is where

| Folder | What is in it |
| --- | --- |
| [`cmd/knk`](cmd/knk) | The program for devices and admins: the commands, the dashboard and the canvas (`web/`). |
| [`cmd/knock-server`](cmd/knock-server) | The server. |
| [`internal/trust`](internal/trust) | The signed log: devices, rules, admins, and what each device checks. |
| [`internal/path`](internal/path) | How packets travel: direct, through a relay device, or through a server. |
| [`internal/node`](internal/node) | A device: it reads the log, enforces the rules and sets up WireGuard. |
| [`internal/`](internal) | The rest: the packet filter, policy language, DNS, the server, sign-in, events and workflows. |
| [`android/`](android), [`ios/`](ios), [`mobile/`](mobile) | The phone apps, and the Go code they share. |
| [`site/`](site) | The website. |
| [`test/e2e/`](test/e2e) | Tests with real programs in Linux containers. |
| [`docs/`](docs) | The documents above, and the screenshots. |

## Test

    go test -race ./...
    test/e2e/run.sh        # real programs in Linux containers; needs Docker
    test/e2e/policy.sh     # access rules with real connections; needs Docker
    test/e2e/route.sh      # names and networks behind a device; needs Docker
    test/e2e/failover.sh   # several devices that lead to one network; needs Docker
    test/e2e/cluster.sh    # losing and replacing servers; needs Docker
    test/e2e/nat.sh        # NAT traversal through real NAT routers; needs Docker
    test/e2e/relay.sh      # a device as a relay between two NAT routers; needs Docker
    test/e2e/exit.sh       # exits and signed DNS servers; needs Docker
    test/e2e/pocketid.sh   # signing in with a real Pocket ID; needs Docker, downloads its image
    test/e2e/service.sh    # knock as a systemd service, and updating it; needs Docker
    test/e2e/update.sh     # updating knk and servers on Debian and Fedora, from a stand-in for GitHub; needs Docker and ssh-keygen
    test/e2e/packages.sh   # the packages for Debian and Fedora, with systemd; needs Docker
    test/e2e/homebrew.sh   # installing knk with Homebrew; changes the Homebrew it finds, and puts it back
    test/e2e/macos.sh      # on a Mac: a device and its service with launchd; changes the computer it
                           # runs on, so only on a machine made for tests
    test/e2e/windows.ps1   # on Windows: a device and a service with a real adapter; changes the
                           # computer it runs on, so only on a machine made for tests

GitHub runs all of these on every pull request and on `main`, and builds the Android app and the
iPhone app.

## License

knock-knock is under the [MIT license](LICENSE). A few files in this repository come from others
and keep their own terms:

- **Wintun**, the network driver for Windows in `internal/netif/wintun/`: unmodified files from
  WireGuard LLC under its [Prebuilt Binaries License](internal/netif/wintun/LICENSE.txt).
- **Icons** in the dashboard and on the website: from Lucide, under the
  [ISC license](cmd/knk/web/lucide-license.txt).
- **The typeface** in the dashboard and on the website: Inter, by The Inter Project Authors, under the
  [SIL Open Font License](cmd/knk/web/fonts/inter-license.txt). The file holds only the
  characters the pages use.
- **The woodpecker footage** on the website, in `site/assets/woodpecker/`: made from a free video
  on Vecteezy, whose free license asks for attribution and is meant for non-commercial projects.
  It is not under the MIT license; see its [credits](site/assets/woodpecker/CREDITS.txt) before
  you reuse it.

WireGuard is a registered trademark of Jason A. Donenfeld.
