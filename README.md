# knock-knock

A self-hosted, WireGuard-based **zero trust** mesh network in which even **the control server is
not trusted**. Nothing is open until a signed rule opens it, every device proves who it is with a
key, and each device enforces the rules itself. Admins sign every change and each device checks the
signatures, so a compromised server cannot add a device, open a door or redirect an address.

- [knock.bionicloud.net](https://knock.bionicloud.net): the website, with a tour, a year in the life
  of one network, and what a server that has been taken over can and cannot do.
- [docs/zero-trust.md](docs/zero-trust.md): what zero trust asks for, what knock-knock covers and
  what it does not, and how to set up a network that follows it.
- [docs/design.md](docs/design.md): the design, its limits and the roadmap.
- [docs/comparison.md](docs/comparison.md): knock-knock next to NetBird and others.

**Status: version 0.4.0. It works, and it is not ready for production.** It has had no independent
security review, and there are no releases or installers: you build it with Go, as below. The end of
the design document lists what else is missing.

Devices connect directly through most NATs. When they cannot, they send through one of your own
devices that you made a relay, or through a server; neither can read what it carries. Nothing is
allowed until an admin-signed policy allows it. Devices reach each other by name, and reach networks
behind a device, through a second device when the first one stops. Three servers keep the network
manageable when one fails. A device sends what happens to your log system, and a workflow tells you
and gets a change ready for you to sign.

| Runs on | As | How far it is |
| --- | --- | --- |
| Linux | device, router, exit, relay, server | tested with real programs in containers on every change |
| macOS | device | works |
| Windows | device | new: tested on GitHub's Windows machines only |
| Android | device, as an app | new: has run in an emulator, on no real phone yet |
| iPhone | device, as an app | built: its screens have run in a simulator, its tunnel never has |

The dashboard and the canvas run on the admin's own computer: Linux, macOS or Windows.

## Try it

    go build -o bin/ ./cmd/...

**New to this? Draw it first.** `./bin/knock canvas` opens a drawing board in your browser, also
before any network exists. Start from a blueprint (a family at home, a small office, a few servers)
or from nothing: put your devices on it, sort them into groups, and draw a door from who may open
something to what they may open. Nothing is open unless a door opens it. The list beside the drawing
then builds it with you, one step at a time, with the command for each step. The steps below are
what it walks you through.

**Prefer buttons?** `./bin/knock dashboard` opens a page on your own computer that does everything
below except starting the server: start a network, connect this computer, add devices, write rules,
add servers and admins. A secret, such as the claim link, is typed into a window of your own system
and never into the page. Settings can put a shortcut on your desktop, so the terminal is needed once.
Each dialog also shows the command that does the same.

1. **Server** (Linux; open TCP and UDP 8443):

       sudo ./bin/knock-server --advertise vpn.example.com:8443

   It prints a private claim link.

2. **Your computer:**

       ./bin/knock create -        # paste the claim link
       ./bin/knock invite

   Back up the admin key file it names. Losing it means losing control of the network.

3. **Each device:**

       sudo ./bin/knock join -     # paste the invite link
       sudo ./bin/knock up

   `sudo ./bin/knock service install` keeps it running and starts it with the computer; the
   dashboard's "This computer" page does the same with a button.

   No ports need to be open on devices. If one has a port forward, use it with `--endpoint PUBLIC_IP:PORT --port PORT`.

   **On Windows** (new, and so far tested by machines only; see below) there is no `sudo`: open a
   terminal as administrator for `knock join -`, `knock up` and `knock service install`, or let the
   dashboard ask Windows for an administrator. Build with `GOOS=windows go build -o bin/ ./cmd/...`;
   `knock.exe` carries the network driver it needs ([Wintun](internal/netif/wintun/README.md)) and
   puts it next to itself. A Windows device is not a router or an exit and does not use an exit, as
   on macOS.

   **On Android** (new; it has run in an emulator and on no real phone yet) there is an app in
   [android/](android/). Scan the link as a QR code (the dashboard shows one next to every link, and
   `knock invite --qr` draws one in the terminal), tap a `knock://` link on the phone, or paste it
   into the app, and turn the switch on. Without an invite the app shows a code for the admin to enter. A phone is a device like
   any other: it checks the signed changes and enforces the rules itself, with the same code as a
   computer. Other devices' names work, also short ones such as `nas`. A phone is not a router or an
   exit, does not use an exit, and nobody signs in on it yet. Build it with `android/build-core.sh`
   and then `./gradlew :app:assembleDebug` in `android/`; see "Phones" in the design document.

   **On an iPhone** (newer still: the app is built and its screens have run in a simulator, where it
   joins and leaves a network, but **its tunnel has never run**, because that takes a real iPhone)
   there is an app in [ios/](ios/) that does what the Android app does, the same way. Build the Go
   code with `ios/build-core.sh`, put your Apple team in `ios/Config/Local.xcconfig` as
   `ios/Config/Signing.xcconfig` says, open `ios/Knock.xcodeproj` in Xcode, plug in the phone and
   run. It needs a paid Apple Developer membership, because Apple gives the right to be a VPN to no
   other.

4. **Allow access.** Devices cannot reach each other until a policy says so. Write a file:

       allow laptop -> nas: tcp/22, tcp/443, icmp
       allow @family -> @servers: tcp/8096   # media

   Then, on your computer:

       ./bin/knock group nas servers
       ./bin/knock policy apply access.txt     # shows what changes and asks first
       ./bin/knock explain laptop nas tcp/22   # says which rule allows it

   To allow everything, use `allow * -> *: any`. To shut a door for a while and keep its rule, write
   `off` in front of the line, or press Turn off in the dashboard.

5. **Use names.** `ssh nas` or `ssh nas.home.internal`, where `home` is the network's name. Names are
   lines in `/etc/hosts` (on Windows, the `hosts` file of the system), removed when knock stops.
   `knock up --no-names` leaves the file alone.

6. **Reach things that cannot run knock,** such as a printer or an office network, through a Linux device there:

       ./bin/knock route add printer 192.168.1.20 nas
       ./bin/knock route add office 192.168.1.0/24 nas
       sudo ./bin/knock up --router            # on nas; needs iptables

   Then allow them by name, for example `allow laptop -> printer: tcp/631`. `*` does not include them.

   Name a second device on the same network, and the office stays reachable while the first restarts:

       ./bin/knock route through office nas bak     # for a new one: knock route add office 192.168.1.0/24 nas bak

   Each device uses the first one it can reach, moves on within seconds when that one stops
   answering, and moves back when it has returned and stayed. Connections that were open through
   one are cut by a move and have to be opened again. The printer above is inside the office, so
   it gets the same devices with the same command. `knock status` shows which is in use.

   **Two devices that cannot reach each other directly** send through a server. A device of yours
   that the others can reach, such as one with a public address, can carry for them instead:

       ./bin/knock relay add box
       sudo ./bin/knock up --relay             # on box; any desktop system

   That is often faster, and it goes on working when no server can be reached. The relay cannot
   read or change what it carries, and it opens nothing: the rules decide who may talk, as before.
   It does see which devices talk, when and how much. `knock status` shows a path as `through box`.

7. **Use the dashboard** for any of this: `./bin/knock dashboard` opens it in your browser. It runs on
   your computer, not on the server, because it uses your admin key. It shows what needs attention, a network
   diagram of who can open what, every signed change ever made, and answers "can laptop open tcp/22 on nas?".
   It walks you through adding a device, a network, an exit or an admin, and you can build a rule by
   choosing who may open what instead of typing it. Press Ctrl K (⌘K on a Mac) to find anything.
   Its **Canvas** page is the drawing board from above, now showing the real network: drag a device
   into a group, draw a door, add what you plan next. Anything that changes the network is shown
   first and signed with your key; a plan is only a drawing until then.
   On the Access page, **Rewind** replays every signed change and shows who could open what after
   each, also for doors that have been shut since. When someone leaves, removing one of their devices
   offers to remove every device they signed in with.

8. **Let people sign in** when they add a device, so you see whose it is:

       ./bin/knock sign-in set https://accounts.google.com CLIENT_ID --client-secret SECRET
       ./bin/knock link                       # the command to run on new devices

   Any OpenID Connect provider works. Register a desktop or public client that may redirect to
   `http://127.0.0.1` on any port. If yours needs a fixed port, use `knock join --sign-in-port N` and
   register `http://127.0.0.1:N/callback`. Use this client for nothing else, because the server sees
   the sign-in results it passes on. You still approve each device, and a device without a browser can
   be approved by its code. Update knock on every device before you turn this on.

9. **Survive the loss of a server.** Start two more servers, on different machines, as in step 1. Each
   prints its own claim link. All of them must be able to reach each other on their port. Then, on your computer:

       ./bin/knock server add -        # paste the second server's claim link
       ./bin/knock server add -        # and the third's
       ./bin/knock server list         # says what can fail

   Any one of the three can now fail or restart. Devices learn the new servers by themselves. Update knock
   on every device before you add the first one. To replace a server for good: `knock server remove
   <address>`, then add a new one. To update the servers, do one at a time.

   If two of three are lost for good, stop the last one, run `knock-server --take-over` with its usual
   `--data`, start it again, and remove the lost ones. Never do this while the others might still be running: there would be two networks.

10. **Give access that ends by itself.** A rule can stop on a date, and a device can expire:

        allow laptop -> db: tcp/5432 until 2027-01-10    # in the rules file
        ./bin/knock invite --devices-expire 30d          # guests and contractors
        ./bin/knock expire contractor-pc 2027-03-01      # or 90d, or never; also renews

    Each device checks this with its own clock, so it works with the server down and the server cannot
    stretch it. An expired device stays enrolled but reaches nothing until you renew it. Update knock on
    every device before you use this.

11. **Share the work, and require two people for what matters.** Each admin has a key of their own:

        ./bin/knock admin new 'LINK'                 # on the new admin's computer; LINK is from 'knock link'
        ./bin/knock admin add KEY sam --role manager # on yours; check the key with them by voice
        ./bin/knock two-person rules,admins          # one proposes, a different one approves
        ./bin/knock changes                          # what waits for a second admin
        ./bin/knock sign ID                          # shows what it changes, then signs

    An owner can do everything, a manager runs devices and access, and an enroller only lets devices in,
    into groups you name. Devices check this themselves, so a stolen key or a hostile server cannot do
    more than the key's role, and with the two-person rule not even that alone. Add a second owner so that
    one lost key does not lose the network. Update knock on every device before you use this.

12. **Send a device's internet traffic through another one,** for example from a café through home:

        ./bin/knock exit add home-internet nas          # on your computer
        sudo ./bin/knock up --exit-node                 # on nas (Linux)
        sudo ./bin/knock up --use-exit home-internet    # on the laptop (Linux)

    and allow it in the policy: `allow laptop -> home-internet: any`. All three must agree. The rule opens
    the internet only, not private networks behind `nas`. If the exit cannot be used, the laptop's internet
    traffic stops instead of going out directly, and `knock status` says why.

13. **Choose DNS servers that no server can swap.** They are signed like everything else:

        ./bin/knock dns set corp.example 192.168.1.53   # names under corp.example, on every device
        ./bin/knock dns set . 9.9.9.9                   # every other name, on devices that use an exit

    The second line keeps the questions of a device that uses an exit away from the network it sits in.
    Devices that use systemd-resolved do not apply these yet.

14. **Say what must stay true.** A check is a line in the policy that no later change may break:

        check not @guests -> @servers       # must stay impossible
        check laptop -> nas: tcp/22         # must stay possible

    `knock policy template` prints three sets of rules to start from, each with checks. A check stops
    mistakes: your own program refuses to sign a change that breaks one. It does not stop someone who
    stole a key; the two-person rule does.

    A requirement says what devices must run to open anything at all:

        require @staff: knock 0.4+, system macos linux, macos 14+

    Each device says which system and which knock it runs, and the others refuse one that falls
    short until it is updated. The Devices page shows what each one says and sorts by it. This is
    the device's own word: it stops a forgotten, outdated device, not one that lies.

15. **Share one device with someone outside.**

        ./bin/knock share nas tcp/22 --for 7d

    The link lets one device of theirs open SSH on `nas` and nothing else for a week. No rule applies
    to a guest and nothing on your network can open anything on it. It does see your devices' names.

16. **Prepare for losing the admin computer.** `knock create` wrote a recovery kit next to the admin
    key: a second owner key with instructions. Print it or move it to a USB stick and delete the file.

        ./bin/knock recover -              # on another computer, with the line from the kit
        ./bin/knock admin remove founder   # the lost computer's key signs nothing from now on
        ./bin/knock recovery-kit           # a new kit, since the old one is now in use
        ./bin/knock admin lock             # any time: put the admin key behind a passphrase

17. **Send what happens to your log system.** On a device that is always on:

        sudo ./bin/knock logs add datadog --site datadoghq.eu          # asks for the API key, without showing it
        sudo ./bin/knock logs add elastic --url https://es.example:9200
        sudo ./bin/knock logs add wazuh --url udp://10.0.0.5:514
        sudo ./bin/knock logs add http --url https://example.com/events --sign
        ./bin/knock logs                                               # where events go, and how that is going

    The device sends every signed change after it verified it, what it refused, and alarms such as
    "another device has changes that the server did not give me". The server takes no part, so it
    cannot leave an event out or invent one. A test event is sent before a destination is saved.
    `--history` also sends every change so far; `--send changes,alarms` chooses. The dashboard has
    the same under This computer. These were tested against stand-ins, not the real services.

18. **Let it tell you, and get changes ready.** A workflow says: when this happens, tell somebody
    and prepare a change. In the dashboard, open Workflows and drag blocks into place. From a
    terminal:

        sudo ./bin/knock workflows channel add slack                   # asks for the webhook address, without showing it
        sudo ./bin/knock workflows channel add email --server smtp://mail.example.com:587 --from knock@example.com --to you@example.com
        ./bin/knock workflows show > flows.json                        # edit, then:
        sudo ./bin/knock workflows set --file flows.json
        sudo ./bin/knock workflows test new-devices                    # once, with a made-up event
        ./bin/knock workflows                                          # what runs, and what waits for you to sign

    A workflow can tell a chat, a web address or a mailbox, and it can prepare a change for a device:
    remove it, renew it, or move it into or out of a group. It cannot make that change. What it
    prepared waits in the dashboard until an admin reviews and signs it. The device runs its
    workflows itself, on what it verified, so a server can neither start one nor silence one.
    Tested against stand-ins for a chat, a web address and a mail server, not the real services.

When two devices do not talk, run `knock doctor <name>` on one of them. It says which of these is the
reason and what to do: the server, an expiry, no rule, a rule in one direction only, a device that is
off, or traffic the rules refused.

A door that is shut says so at once. When a program on a device tries to open something the rules do
not allow, the device answers it there and then ("connection refused", or "prohibited" for anything
that is not TCP), so nobody waits for a timeout to learn that there is no rule. Nothing is sent to
anyone for this: every device has the rules.

`knock whois 100.80.0.7` says who an address is by the signed log: the device, who signed in on it,
its groups, its key, and what it may open here. With `--json` it is for a program that lets people in
by their knock address, and it fails for an address nobody has.

`knock status` shows connections and what was recently blocked. `knock revoke <name>` removes a device permanently.
To enroll by approval instead of a secret link, use `knock link`, then `knock approve` or the dashboard.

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
  [ISC license](cmd/knock/web/lucide-license.txt).
- **The woodpecker footage** on the website, in `site/assets/woodpecker/`: made from a free video
  on Vecteezy, whose free license asks for attribution and is meant for non-commercial projects.
  It is not under the MIT license; see its [credits](site/assets/woodpecker/CREDITS.txt) before
  you reuse it.

WireGuard is a registered trademark of Jason A. Donenfeld.
