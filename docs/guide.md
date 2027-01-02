# The guide

Everything knock-knock does, one step at a time, with the command for each step. The first four
steps make a working network; the rest are for when you need them. The dashboard does all of it
except starting the server, so read this as "what happens" if you prefer buttons.

1. [Start a server](#1-start-a-server)
2. [Create the network](#2-create-the-network)
3. [Add each device](#3-add-each-device)
4. [Allow access](#4-allow-access)
5. [Use names](#5-use-names)
6. [Reach things that cannot run knock](#6-reach-things-that-cannot-run-knock)
7. [The dashboard](#7-the-dashboard)
8. [Let people sign in](#8-let-people-sign-in)
9. [Survive the loss of a server](#9-survive-the-loss-of-a-server)
10. [Access that ends by itself](#10-access-that-ends-by-itself)
11. [Several admins and the two-person rule](#11-several-admins-and-the-two-person-rule)
12. [Leave through another device](#12-leave-through-another-device)
13. [DNS servers that no server can swap](#13-dns-servers-that-no-server-can-swap)
14. [Checks and requirements](#14-checks-and-requirements)
15. [Share one device with someone outside](#15-share-one-device-with-someone-outside)
16. [Losing the admin computer](#16-losing-the-admin-computer)
17. [Events to your log system](#17-events-to-your-log-system)
18. [Workflows](#18-workflows)

And [when something does not work](#when-something-does-not-work).

## Before you start

There are two programs: `knk`, the command for devices and admins, and `knock-server`.

- **On a Mac:** `brew install HenryCooper86/knock-knock/knk`. Homebrew builds it from the source of the release.
- **On Linux:** packages for Debian, Ubuntu, Fedora, Red Hat and their relatives are with the
  [newest release](https://github.com/HenryCooper86/knock-knock/releases/latest). Choose `amd64` or `x86_64` for Intel and AMD,
  `arm64` or `aarch64` for ARM. For any other Linux there is a `.tar.gz` with just the program.

      sudo apt install ./knk_0.9.0_amd64.deb            # Debian, Ubuntu
      sudo dnf install ./knk-0.9.0-1.x86_64.rpm         # Fedora, Red Hat

- **On Windows:** the `.zip` from the same place; see [On Windows](#on-windows).

[Check what you downloaded](releasing.md#check-a-release): every release is signed.

**From the source** instead, with Go: `go build -o bin/ ./cmd/...` in a copy of the repository makes both programs in `bin/`;
write `./bin/` in front of the commands below. Or run
`go install github.com/HenryCooper86/knock-knock/cmd/...@latest`, which puts them where Go keeps programs.

**If you used it before January 2027,** the command was `knock`. Delete the old `bin/knock`, and make
the desktop shortcut again in Settings, since the old one opens the old program. A recovery kit from
then says `knock recover -`: type `knk recover -`. Everything else keeps its name: `knock-server`,
`knock://` links, the `KNOCK_` settings, the system service, and rules such as
`require @staff: knock 0.4+`.

**New to this? Draw it first.** `knk canvas` opens a drawing board in your browser, also
before any network exists. Start from a blueprint (a family at home, a small office, a few servers)
or from nothing: put your devices on it, sort them into groups, and draw a rule from who may open
something to what they may open. Nothing is open unless a rule allows it. The list beside the drawing
then builds it with you, one step at a time, with the command for each step. The steps below are
what it walks you through.

**Prefer buttons?** `knk dashboard` opens a page on your own computer that does everything
below except starting the server: start a network, connect this computer, add devices, write rules,
add servers and admins. A secret, such as the claim link, is typed into a window of your own system
and never into the page. Settings can put a shortcut on your desktop, so the terminal is needed once.
Each dialog also shows the command that does the same.

## 1. Start a server

On a Linux machine that every device can reach, with TCP and UDP 8443 open, install the package:

    sudo apt install ./knock-server_0.9.0_amd64.deb            # Debian, Ubuntu
    sudo dnf install ./knock-server-0.9.0-1.x86_64.rpm         # Fedora, Red Hat

Write the server's address into `/etc/knock-server.conf`, as `ADVERTISE=vpn.example.com:8443`, then:

    sudo systemctl enable --now knock-server
    sudo journalctl -u knock-server --no-pager -o cat          # shows a private claim link

Everyone who may read the system's log can see that link, so use it right away; it works once. The server runs as
a user of its own that may write to `/var/lib/knock-server` and to no other folder of the machine. Removing the package
keeps the data.

**To update the server,** run this on it:

    knock-server update --check      # only says whether there is a newer one
    sudo knock-server update         # installs it, and restarts the server

It gets the newest release from GitHub, checks that it is signed with the release key, and asks before it installs
anything. It also gets the release that runs now, before it changes anything: if the newer server does not keep running, that one is
put back by itself. The server is away for a few seconds. Devices that are connected to each other directly do not notice.
If the network has several servers, see [step 9](#9-survive-the-loss-of-a-server). `knk server list` and the dashboard's Servers page say
which knock each server runs, and whether there is a newer one on another server or on your computer.
Servers can do this since 0.8.0. From an older one go there by hand: install the newer package, which restarts the server.

If you ran the server by hand before, with its data in that folder, stop it first, and the service goes on with the
same network. The folder has to be a plain one, not a link or a disk of its own.

**Without the package,** `sudo knock-server --advertise vpn.example.com:8443` runs the server until you stop it, and prints the
claim link. `sudo knock-server update` then puts the newer program in place of this one, and you restart the server yourself.

## 2. Create the network

On your computer:

    knk create -        # paste the claim link
    knk invite

Back up the admin key file it names. Losing it means losing control of the network.

## 3. Add each device

On each device:

    sudo knk join -     # paste the invite link
    sudo knk up

`sudo knk service install` keeps it running and starts it with the computer; the
dashboard's "This computer" page does the same with a button.

**To update knock on a device:**

    knk update --check      # only says whether there is a newer one
    sudo knk update         # installs it; with Homebrew without sudo

It gets the newest release from GitHub, checks that it is signed with the release key, and asks before it installs
anything. It uses the way this `knk` was installed: the package on Linux, Homebrew on a Mac, or else the program in
place of the old one. The service gets the new one too. `knk` can do this since 0.7.0. From 0.6.0 go there by
hand: install the newer `knk` as you did the first time, and then run `sudo knk service update`.

knock never looks for a newer version by itself. When you run `knk update`, GitHub sees your address and the name of the file, which
says the kind of system and processor; with Homebrew it also sees which version you had. It does not see who you are. With Homebrew, use
`knk update` and not `brew upgrade`: only the first checks the signature. `knk status` says when another of your devices runs a newer knock, which it knows from that device.
`knk update` does not update a server: run [`sudo knock-server update`](#1-start-a-server) on that.

The service keeps its choices, such as `--router`. It has its own copy of the program, so a newer `knk` that came
another way, as with `brew upgrade`, changes nothing until you run `sudo knk service update`; `knk status` says when the
two differ. If the newer one does not start or does not reach the server, the one before is put back by itself. On Linux and macOS
that also happens if the connection you came in on breaks, so you can do this on a computer that you reach only through
knock. On Windows, leave the window open until it says how it went. To go back to an older knock, add `--downgrade`.
On Linux, installing a newer package does this update by itself, unless you stopped the service. Removing the package also removes the service, and keeps the device's keys.

No ports need to be open on devices. If one has a port forward, use it with `--endpoint PUBLIC_IP:PORT --port PORT`.

### On Windows

**On Windows** (new, and so far tested by machines only; see below) there is no `sudo`: open a
terminal as administrator for `knk join -`, `knk up` and `knk service install`, or let the
dashboard ask Windows for an administrator. Windows warns when you first run it, because no publisher
signed it; check the download first. `knk.exe` carries the network driver it needs ([Wintun](../internal/netif/wintun/README.md)) and
puts it next to itself. A Windows device is not a router or an exit and does not use an exit, as
on macOS.

### On Android

**On Android** (new; it has run in an emulator and on no real phone yet) there is an app in
[android/](../android/). Scan the link as a QR code (the dashboard shows one next to every link, and
`knk invite --qr` draws one in the terminal), tap a `knock://` link on the phone, or paste it
into the app, and turn the switch on. Without an invite the app shows a code for the admin to enter, and where the network has people sign in, a button to do that. A phone is a device like
any other: it checks the signed changes and enforces the rules itself, with the same code as a
computer. Other devices' names work, also short ones such as `nas`. A phone is not a router or an
exit, does not use an exit, and nobody signs in on it yet. Build it with `android/build-core.sh`
and then `./gradlew :app:assembleDebug` in `android/`; see "Phones" in the design document.

### On an iPhone

**On an iPhone** (newer still: the app is built and its screens have run in a simulator, where it
joins and leaves a network, but **its tunnel has never run**, because that takes a real iPhone)
there is an app in [ios/](../ios/) that does what the Android app does, the same way. Build the Go
code with `ios/build-core.sh`, put your Apple team in `ios/Config/Local.xcconfig` as
`ios/Config/Signing.xcconfig` says, open `ios/Knock.xcodeproj` in Xcode, plug in the phone and
run. It needs a paid Apple Developer membership, because Apple gives the right to be a VPN to no
other.

## 4. Allow access

**Allow access.** Devices cannot reach each other until a policy says so. Write a file:

    allow laptop -> nas: tcp/22, tcp/443, icmp
    allow @family -> @servers: tcp/8096   # media

Then, on your computer:

    knk group nas servers
    knk policy apply access.txt     # shows what changes and asks first
    knk explain laptop nas tcp/22   # says which rule allows it

To allow everything, use `allow * -> *: any`. To turn a rule off for a while and keep it, write
`off` in front of the line, or press Turn off in the dashboard.

## 5. Use names

**Use names.** `ssh nas` or `ssh nas.home.internal`, where `home` is the network's name. Names are
lines in `/etc/hosts` (on Windows, the `hosts` file of the system), removed when knock stops.
`knk up --no-names` leaves the file alone.

## 6. Reach things that cannot run knock

**Reach things that cannot run knock,** such as a printer or an office network, through a Linux device there:

    knk route add printer 192.168.1.20 nas
    knk route add office 192.168.1.0/24 nas
    sudo knk up --router            # on nas; needs iptables

Then allow them by name, for example `allow laptop -> printer: tcp/631`. `*` does not include them.

Name a second device on the same network, and the office stays reachable while the first restarts:

    knk route through office nas bak     # for a new one: knk route add office 192.168.1.0/24 nas bak

Each device uses the first one it can reach, moves on within seconds when that one stops
answering, and moves back when it has returned and stayed. Connections that were open through
one are cut by a move and have to be opened again. The printer above is inside the office, so
it gets the same devices with the same command. `knk status` shows which is in use.

### A relay of your own

**Two devices that cannot reach each other directly** send through a server. A device of yours
that the others can reach, such as one with a public address, can carry for them instead:

    knk relay add box
    sudo knk up --relay             # on box; any desktop system

That is often faster, and it goes on working when no server can be reached. The relay cannot
read or change what it carries, and it opens nothing: the rules decide who may talk, as before.
It does see which devices talk, when and how much. `knk status` shows a path as `through box`.

## 7. The dashboard

**Use the dashboard** for any of this: `knk dashboard` opens it in your browser. It runs on
your computer, not on the server, because it uses your admin key. It shows what needs attention, a network
diagram of who can open what, every signed change ever made, and answers "can laptop open tcp/22 on nas?".
It walks you through adding a device, a network, an exit or an admin, and you can build a rule by
choosing who may open what instead of typing it. Press Ctrl K (⌘K on a Mac) to find anything.
A click on the logo, or Ctrl B (⌘B), makes the menu small: icons only, and more room for the page.
Its **Canvas** page is the drawing board from above, now showing the real network: drag a device
into a group, draw a rule, add what you plan next. Anything that changes the network is shown
first and signed with your key; a plan is only a drawing until then.
On the Access page, **Rewind** replays every signed change and shows who could open what after
each, also for connections that have been blocked since. When someone leaves, removing one of their devices
offers to remove every device they signed in with.
While no server answers, the page shows what this computer knew last and says so. Nothing can be changed then, and **Servers**
says what to do: wait, bring the network back on a new server as in step 9, or let the one that is left go on alone.

## 8. Let people sign in

**Let people sign in** when they add a device, so you see whose it is:

    knk sign-in set https://accounts.google.com CLIENT_ID --client-secret SECRET
    knk link                       # the command to run on new devices

Any OpenID Connect provider works. Register a desktop or public client that may redirect to
`http://127.0.0.1` on any port. If yours needs a fixed port, use `knk join --sign-in-port N` and
register `http://127.0.0.1:N/callback`. Use this client for nothing else, because the server sees
the sign-in results it passes on. You still approve each device, and a device without a browser can
be approved by its code. Update knock on every device before you turn this on.

### With Pocket ID, which you run yourself

[Pocket ID](https://github.com/pocket-id/pocket-id) is a small sign-in service of your own. People
sign in to it with a passkey: a fingerprint, a face or a security key, and no password. knock is
tested against a real Pocket ID on every change (`test/e2e/pocketid.sh`, with version 3.5.0).

1. In Pocket ID, as an admin, add an OIDC client and name it knock-knock. Make it a public client,
   which has no secret, and give it the callback URL `http://127.0.0.1/callback`. Pocket ID accepts
   any port for that address, so no fixed port is needed. Turn off **Allow device code sign-in** on
   the client, which is on for a new one: see "A device without a browser" below for why.
2. Tell knock, with the address people open Pocket ID at and the client ID it shows:

       knk sign-in set https://id.example.com CLIENT_ID

   In the dashboard it is under Settings, **Signing in**, which shows the same steps.
3. See that each person's email address is verified in Pocket ID. A sign-in with an address that is
   not verified does not count: the device says so, and can still be let in by its code.

Pocket ID has to be reached over `https://` under a name, which passkeys need as well. Leave the
client's signing algorithm at RS256, its default, or ES256: knock reads no other.

**Its groups are offered to you.** When someone signs in, you see the groups Pocket ID has them in:
`knk pending` lists them, and the dashboard shows them as chips to press when you let the device
in. They put the device in nothing by themselves. It joins the groups you name:

    knk pending
    knk approve CODE --groups night-shift

A group is written here in small letters with hyphens, so `Night_Shift` there is offered as
`night-shift`, and a name that cannot be a group here is left out. Any provider that tells groups
when asked for the `groups` scope works the same way.

**A device without a browser** can be signed in for from another one, if you allow it:

    knk sign-in set https://id.example.com CLIENT_ID --by-code

`knk join` then also shows a short code and an address. The device's owner opens the address on a
phone or another computer, signs in there and types the code. In Pocket ID, turn **Allow device code
sign-in** on for the client as well. That switch is the one that counts: knock's setting only tells
devices to offer a code, and someone with a join link and another program can ask Pocket ID for one
whatever knock's setting says. So keep it off in Pocket ID for as long as it is off here. Not every
provider can tie a code to one device as knock needs; Pocket ID can, so with another provider try
it with one device first. This way is weaker than signing in on the device: whoever types the code signs
in for the device that shows it, wherever that device is. Someone who holds a join link can ask a
member to type a code for them, and their device then shows that member's email address to you. So
let in only a device you expect from that person, and tell people to type a code only for a device
of their own. It needs knock 0.5.0 or newer on every server and device, and the command and the
dashboard say all of this before anything is signed.

**On a phone** the app offers **Sign in at** your provider while it waits to be let in, next to its
code. It opens the phone's own browser, where the person's passkeys are, and returns by itself;
you then see their email address next to the device, as for a computer. It uses the same client and
the same callback URL, so there is nothing more to set up. A phone does not sign in by a code: it
has a browser. This has run in an Android emulator and an iPhone simulator with a stand-in
provider, and with no real Pocket ID or real phone yet.

## 9. Survive the loss of a server

**Survive the loss of a server.** Start two more servers, on different machines, as in step 1. Each
prints its own claim link. All of them must be able to reach each other on their port. Then, on your computer:

    knk server add -        # paste the second server's claim link
    knk server add -        # and the third's
    knk server list         # says what can fail

Any one of the three can now fail or restart. Devices learn the new servers by themselves. Update knock
on every device before you add the first one. To replace a server for good: `knk server remove
<address>`, then add a new one. If it is the only one, add the new one first. A server is not removed
while none of those that stay has a complete copy of the network.

**To update the servers,** run `sudo knock-server update` on each, one after the other. With three or more, it makes sure before it restarts one that
enough of the others answer and have a complete copy, so that the network goes on meanwhile. If they do not within a minute, it says so and asks
what to do. With two, nothing can be changed for the few seconds that the first one restarts.
With `--yes` it asks nothing, and changes nothing if the others cannot go on. So this updates all three, and stops at the first that fails:

    for s in s1 s2 s3; do ssh -t $s sudo knock-server update --yes || break; done

If two of three are lost for good, stop the last one, run `knock-server --take-over` with its usual
`--data`, start it again, and remove the lost ones. With the package, those are `sudo systemctl stop knock-server`,
`sudo knock-server --take-over` and `sudo systemctl start knock-server`. Never do this while the others might still be running: there would be two networks.

**If every server is lost,** also if you had only one, nothing but the server is gone. Your computer and every device have the
whole signed history, and devices that are connected stay connected. Start a new server as in step 1. Then open the dashboard,
which has **Bring the network back** under **Servers**, or run this on your computer:

    knk server restore -    # paste the new server's claim link

Before that, **make sure that the old server is off**, and not only out of reach from where you are. If it still runs somewhere,
there will be two networks. It stops if an old server answers, but it cannot see one that it does not reach.

It says what it will bring back, asks, and says what is left to do. If it is cut off, do the same again with the
same claim link. With the address of the old server, devices change over by themselves within a minute. With another address,
each device needs the link that the command prints, once: `sudo knk join <link>`. So give your server a name of your own,
such as `vpn.example.com`, and not only an IP address.

It needs the **newest** copy of the history. A device that knows a change which is missing in it cannot follow the
new server, and has to join again. If a device joined, or somebody changed something, since you last used `knk` on your
computer, take the history from a device first:

    sudo knk history save history.json           # on a device that was connected until the end
    knk server restore - --from history.json     # on your computer, with that file

In the dashboard you choose that file. If the device on your computer has heard of a newer copy, or of another one, both say
so and stop, and if that device itself has the newer copy, the dashboard offers to take it from there. With `--anyway`, or a tick in the dashboard, they
go on, for example if the device with the newer copy is gone for good. The file has names, addresses and rules in it, and the client secret
of a sign-in provider if you use one, so keep it private. Afterwards make new links and invites, since those from before lead
to the old server, and cancel the old invites with `knk revoke-invite`. Keep the recovery kit from `knk create`: only its key
and yours can change the servers. It works together with a file from `knk history save`, see step 16. Other admins run
`knk server follow <link>` on their computers, with the link that `knk link` prints, or choose **An owner brought it back
already** under **Servers** in their dashboard. It says who signed for the new server, and asks. Devices and servers need version 0.9.0 for all of this; `knk update` works without a server.

If a server was taken over and not lost, switch it off first and do the same. If you cannot switch it off, have its name lead
to the new server before you run the command, and start knk again on each device afterwards, because one that is connected
stays with the old server. That is one more reason for a name of your own.

## 10. Access that ends by itself

**Give access that ends by itself.** A rule can stop on a date, and a device can expire:

    allow laptop -> db: tcp/5432 until 2027-01-10    # in the rules file
    knk invite --devices-expire 30d          # guests and contractors
    knk expire contractor-pc 2027-03-01      # or 90d, or never; also renews

Each device checks this with its own clock, so it works with the server down and the server cannot
stretch it. An expired device stays enrolled but reaches nothing until you renew it. Update knock on
every device before you use this.

## 11. Several admins and the two-person rule

**Share the work, and require two people for what matters.** Each admin has a key of their own:

    knk admin new 'LINK'                 # on the new admin's computer; LINK is from 'knk link'
    knk admin add KEY sam --role manager # on yours; check the key with them by voice
    knk two-person rules,admins          # one proposes, a different one approves
    knk changes                          # what waits for a second admin
    knk sign ID                          # shows what it changes, then signs

An owner can do everything, a manager runs devices and access, and an enroller only lets devices in,
into groups you name. Devices check this themselves, so a stolen key or a hostile server cannot do
more than the key's role, and with the two-person rule not even that alone. Add a second owner so that
one lost key does not lose the network. Update knock on every device before you use this.

## 12. Leave through another device

**Send a device's internet traffic through another one,** for example from a café through home:

    knk exit add home-internet nas          # on your computer
    sudo knk up --exit-node                 # on nas (Linux)
    sudo knk up --use-exit home-internet    # on the laptop (Linux)

and allow it in the policy: `allow laptop -> home-internet: any`. All three must agree. The rule opens
the internet only, not private networks behind `nas`. If the exit cannot be used, the laptop's internet
traffic stops instead of going out directly, and `knk status` says why.

## 13. DNS servers that no server can swap

**Choose DNS servers that no server can swap.** They are signed like everything else:

    knk dns set corp.example 192.168.1.53   # names under corp.example, on every device
    knk dns set . 9.9.9.9                   # every other name, on devices that use an exit

The second line keeps the questions of a device that uses an exit away from the network it sits in.
Devices that use systemd-resolved do not apply these yet.

## 14. Checks and requirements

**Say what must stay true.** A check is a line in the policy that no later change may break:

    check not @guests -> @servers       # must stay impossible
    check laptop -> nas: tcp/22         # must stay possible

`knk policy template` prints three sets of rules to start from, each with checks. A check stops
mistakes: your own program refuses to sign a change that breaks one. It does not stop someone who
stole a key; the two-person rule does.

A requirement says what devices must run to open anything at all:

    require @staff: knock 0.4+, system macos linux, macos 14+

Each device says which system and which knock it runs, and the others refuse one that falls
short until it is updated. The Devices page shows what each one says and sorts by it. This is
the device's own word: it stops a forgotten, outdated device, not one that lies.

## 15. Share one device with someone outside

**Share one device with someone outside.**

    knk share nas tcp/22 --for 7d

The link lets one device of theirs open SSH on `nas` and nothing else for a week. No rule applies
to a guest and nothing on your network can open anything on it. It does see your devices' names.

## 16. Losing the admin computer

**Prepare for losing the admin computer.** `knk create` wrote a recovery kit next to the admin
key: a second owner key with instructions. Print it or move it to a USB stick and delete the file.

    knk recover -              # on another computer, with the line from the kit
    knk admin remove founder   # the lost computer's key signs nothing from now on
    knk recovery-kit           # a new kit, since the old one is now in use

If the servers are gone as well, or were replaced since the kit was made, take the history from any device with
`sudo knk history save history.json` and run `knk recover - --from history.json`, or choose the file under **Take over with a
recovery kit** in the dashboard. (If somebody took the servers over and they refuse
the kit, add `--anyway`.) Then bring the network back with
`knk server restore -`, as in step 9. This needs the kit that `knk create` made, because only a key from that day can
change the servers.

    knk admin lock             # any time: put the admin key behind a passphrase

## 17. Events to your log system

**Send what happens to your log system.** On a device that is always on:

    sudo knk logs add datadog --site datadoghq.eu          # asks for the API key, without showing it
    sudo knk logs add elastic --url https://es.example:9200
    sudo knk logs add wazuh --url udp://10.0.0.5:514
    sudo knk logs add http --url https://example.com/events --sign
    knk logs                                               # where events go, and how that is going

The device sends every signed change after it verified it, what it refused, and alarms such as
"another device has changes that the server did not give me". The server takes no part, so it
cannot leave an event out or invent one. A test event is sent before a destination is saved.
`--history` also sends every change so far; `--send changes,alarms` chooses. The dashboard has
the same under This computer. These were tested against stand-ins, not the real services.

## 18. Workflows

**Let it tell you, and get changes ready.** A workflow says: when this happens, tell somebody
and prepare a change. In the dashboard, open Workflows and drag blocks into place. From a
terminal:

    sudo knk workflows channel add slack                   # asks for the webhook address, without showing it
    sudo knk workflows channel add email --server smtp://mail.example.com:587 --from knock@example.com --to you@example.com
    knk workflows show > flows.json                        # edit, then:
    sudo knk workflows set --file flows.json
    sudo knk workflows test new-devices                    # once, with a made-up event
    knk workflows                                          # what runs, and what waits for you to sign

A workflow can tell a chat, a web address or a mailbox, and it can prepare a change for a device:
remove it, renew it, or move it into or out of a group. It cannot make that change. What it
prepared waits in the dashboard until an admin reviews and signs it. The device runs its
workflows itself, on what it verified, so a server can neither start one nor silence one.
Tested against stand-ins for a chat, a web address and a mail server, not the real services.

## When something does not work

When two devices do not talk, run `knk doctor <name>` on one of them. It says which of these is the
reason and what to do: the server, an expiry, no rule, a rule in one direction only, a device that is
off, or traffic the rules refused.

When a change is not confirmed, for example because the server went away while you made it, your
computer keeps the signed change and makes no other until that one is settled. Repeat it, or:

    knk retry                  # send it again
    knk retry --give-up        # stop keeping it; asks first, and says what that means

The dashboard shows it under Needs attention. The reason is in the design document, under
[One entry for each position](design.md#one-entry-for-each-position).

A blocked connection says so at once. When a program on a device tries to open something the rules do
not allow, the device answers it there and then ("connection refused", or "prohibited" for anything
that is not TCP), so nobody waits for a timeout to learn that there is no rule. Nothing is sent to
anyone for this: every device has the rules.

`knk whois 100.80.0.7` says who an address is by the signed log: the device, who signed in on it,
its groups, its key, and what it may open here. With `--json` it is for a program that lets people in
by their knock address, and it fails for an address nobody has.

`knk status` shows connections and what was recently blocked. `knk revoke <name>` removes a device permanently.
To enroll by approval instead of a secret link, use `knk link`, then `knk approve` or the dashboard.
