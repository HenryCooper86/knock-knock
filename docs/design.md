# knock-knock design

A self-hosted, WireGuard-based mesh where **the control server is not trusted**.
It stores and forwards; it cannot add a device, change an address or alter a rule,
because every device independently verifies admin signatures.

This is a zero trust network in the usual sense (nothing is trusted for where it is, every
connection needs a rule, each device gets the least it needs) with one addition: the controller is
not trusted either. [zero-trust.md](zero-trust.md) sets it next to the seven points of NIST
SP 800-207 and lists what is missing.

## Scope

- One organization per install, up to about 500 devices.
- Linux, macOS, Windows and Android clients (the last two are new and little tested), Linux server.
  An iPhone app is built and has not connected yet: that takes a real iPhone. Go throughout; the
  phone apps are thin Kotlin and Swift shells around it.
- No code from NetBird or any other mesh product. Libraries are used for WireGuard,
  cryptographic primitives, storage and Raft.

## Trust log

The network is an append-only, hash-chained log. Each entry holds the previous entry's
hash and an Ed25519 signature. Devices replay the log to derive the state.

| Entry | Signed by | Effect |
|---|---|---|
| `genesis` | first admin key | Names the network, address range and admin keys. Its hash is the **network ID**. |
| `invite` | admin | Authorizes an invite *public* key, with an expiry and a use limit. |
| `revoke_invite` | admin | Ends an invite. |
| `device` | admin, or a live invite | Adds a device: identity key, WireGuard key, name, IP. Also contains the device's own signature. |
| `revoke_device` | admin | Removes a device permanently. Its keys can never return. |
| `set_groups` | admin | Replaces the groups a device is in. Invites can also carry groups. |
| `policy` | admin | Replaces the access policy. |
| `set_route` | admin | Names an address or network that is reached through a device. |
| `remove_route` | admin | Removes it. Revoking the device does too. |
| `set_dns` | admin | Names the DNS servers for a domain, or for every other name on devices that use an exit. |
| `remove_dns` | admin | Removes them. |
| `sign_in` | admin | Sets the identity provider people can sign in with, or none. |
| `servers` | admin | Replaces the list of control servers: addresses and keys. |
| `set_expiry` | admin | Sets when a device stops being a member, or that it never does. |
| `set_admin` | owner | Adds an admin key with a name and a role, or changes its role. |
| `remove_admin` | owner | Removes an admin key. It can never return. |
| `two_person` | owner | Lists the kinds of change that need two admins. |
| `propose` | admin | Holds one change that waits for a second admin. It has no effect yet. |
| `approve` | another admin | Makes the proposed change. |
| `reject` | admin | Ends a proposal. Its author can always withdraw it. |

"Admin" means a key whose role allows that change; see Several admins below.

Verifiers fail closed: an unknown entry type or field stops the log advancing.
Signed bytes are transmitted verbatim, so there is no canonicalization step, and
every signature has its own domain-separation prefix. If the admin's signature shows that an unknown
entry is genuine, the device says that it needs an update.

A device does three things with a change, in this order. It puts the change **in force**, so a full or
slow disk does not delay a removal. It **saves** it, which holds nothing else up. Only then does it
**tell** of it: the other devices, log systems and its workflows. Otherwise a power cut could make it
forget a change that it told of, and act on the same change again when it comes back. If the disk
refuses, it tells of the change all the same, and tries again to save it.

### Joining

- **Invite link** contains the invite private key. The device signs its own `device`
  entry with it. The link is a secret; the default is one use within 24 hours.
- **Join link** is not secret. The device shows an 80-bit fingerprint, and the admin runs
  `knk approve <fingerprint>`. The fingerprint covers the device's keys and name, so a
  server that swaps the request cannot get it approved.
- **Signing in** can replace comparing the fingerprint; see below.

### What a compromised server can do

| Attack | Result |
|---|---|
| Add a device, change a key or IP | Rejected: no valid signature |
| Rewrite or roll back history | Rejected: devices store the log and only extend it |
| Send a device to a false endpoint | Announcements are signed; WireGuard authenticates the peer anyway |
| **Withhold new entries** (hide a revocation) | **Not prevented.** Detected when a peer's signed announcement shows a newer log than the server supplied. A server that also withholds announcements avoids detection. |
| **Show devices different histories** | **Not prevented** where the server gets two valid entries for the same position. One admin's computer signs no second one unless that admin gives up the first (below). Two admins can sign one each, if the server does not show one what the other signed, and so can the holder of an invite. Announcements carry the log's hash, so devices warn when histories differ, with the same withholding limit. |
| **Read metadata** | **Not prevented.** It sees names, overlay IPs, endpoints and timing, never traffic or private keys |
| **Refuse service** | **Not prevented.** Devices keep working from saved state |

A server with an unknown key gets no device by itself. A device that meets one at a known address asks who signed for
it, with a key made for that question, and follows only if a founding owner signed a list of servers with this address and
this key, for a position the device does not have yet, and that list is in the history it then gets. One limit: a device
that was off meanwhile goes by what it knows. Until it hears of the change, it still believes a founder who was removed, and
a server that was replaced at the same address, if they also control the way to it. Such a founder can take the device over;
such a server can only hold back what came later. A device that *joins* never asks. It has no history to compare with, so
its link stays tied to the key in it.

One narrow case: someone who holds an *expired, unused* invite **and** controls the server
can backdate its use, if no later entry is in the log. Revoking the invite closes this for
every device that receives the revocation.

### One entry for each position

A server could get a second entry for a position by saying that the first was refused. So an admin's
computer does not go by what a server says became of an entry, only by the log.

- **Saved, then sent.** The signed entry is on the admin's disk (`unsent.json`) before it leaves, and stays
  until the log shows that it was made or that another entry took its place. This also covers a command
  that is killed halfway.
- **Nothing else is signed in its place.** The same change again sends the same entry again. Any other
  change is refused, and the message names the one that is not settled.
- **It is never sent by itself.** Someone who stopped a removal because it was a mistake must not see it
  happen a week later. `knk retry` sends it, or the dashboard under Needs attention.
- **A person can give it up,** with `knk retry --give-up`. An honest server that is too old to read an
  entry refuses it for good, and a dishonest one looks the same from here. Giving up is the one way to
  sign a second entry, and the command says what that risks.
- **What a server would refuse is not signed:** the change is tried on a copy of the log first, and the
  clock is compared with the server's last answer.
- **A server takes an admin's old entry** if it is marked as sent again. An invite's stays refused, since
  its holder could date it back to before the invite expired.

What is left: two admins, or an admin and the holder of an invite, sign on different computers, and
only a server connects those. A new server is handed the signed list of servers before the others are;
if it does not accept that, the list is not kept, and the new server alone has seen it.

## Dashboard

`knk dashboard` serves a page from the admin's own computer. A page served by the control server
could be changed to steal the admin key, which would undo the whole design.

- It listens only on `127.0.0.1` and refuses requests addressed to any other name, which stops
  websites from reaching it by pointing their own name at the computer.
- Every action needs a random token made at each start. It is sent in a header, never a cookie, so
  other sites and other local programs never receive it. The browser is opened through a private
  file, because other users can see program arguments. The browser's history may keep the address;
  it is worthless once the dashboard stops.
- The page loads nothing from elsewhere and shows names and messages only as text.
- Rules are previewed first. What is applied must match the preview exactly, or it is refused.
- Approving by code means typing the code the device shows. The page does not show it, because
  comparing two codes on one screen proves nothing.
- Approving a person applies to the exact request that was shown. If the device asks for something
  else meanwhile, it is refused.
- Whether a device is online comes from announcements it signed. The server can hide these but not
  invent them. The page warns if a device was given a different history, or has changes that this
  computer was not given.
- While no server answers, it shows this computer's own copy of the history, which it checked, and says so. Who is online, what
  devices run and who waits for approval is then not known, and it says that too. It does the same while servers answer that are too few to go on, and names them. If a server refuses this computer or shows
  another history, the page says what is wrong and shows nothing in its place.
- The dashboard and other commands can run at once. The saved log only ever grows, so a server
  cannot use one of them to make this computer forget a removed device.

- Activity is the log in words. It is rebuilt from entries whose signatures this computer checked, so
  it is evidence of what changed and when, not a server's account of it. It names the key that signed
  each change: an admin key, or the invite a device used. With one admin key it cannot say which
  person acted.
- The page chooses light or dark colours and remembers that choice in the browser. Nothing else is
  stored there.

- Rewind, on the Access page, replays the log up to any change and draws who could open what right
  after it, as of the time that change was signed. It is computed on this computer from entries it
  verified. What devices said they ran on that day is not in the log, so requirements are left out,
  and whether a device was switched on is not known either.
- The map is a network diagram of cards. Each group has a card that lists its devices, each with
  its state in a word, and the networks behind them; a device's first group decides its card, and
  guests and devices in no group have cards of their own. Where a device of one card may open
  something on a device of another, one line joins the two cards and names both, however many
  connections it stands for; its arrow points at what is opened, and a click lists them and leads
  to the rule behind each. One line for each pair of groups keeps the picture readable where a
  line for each pair of devices did not. The lines run in the gaps between the rows of cards and
  never across a card, and a label never covers a line that only passes. In a window one card
  wide there is no room for lines, so each card names the groups it is connected to instead. The
  server stands apart at the top, joined to nothing, because it only passes changes on. A
  device's picture is a guess from its name and its system, and nothing depends on it. Pointing
  at a device shows a card: its status, owner, groups, what it can open and what opens it, and,
  once "This computer" has been looked at, whether this computer reaches it directly. That card
  is built from what the page already holds, so it asks the server nothing. The page may set no
  styles, so the gaps are elements whose height is an attribute, and the lines are drawn from
  the measured places of the cards.
- The rules are a table: who, an arrow, where, what, and a switch. The switch writes or removes the
  word `off` in the draft, so flipping it changes nothing until the change is previewed and signed.
  A comment after a rule serves as its name.
- Motion says that something happened: a page that was opened, a rule that was changed, a device that
  came or went, someone waiting for approval. Nothing moves for a person who asked for stillness.

Someone who can run programs as the admin's user can read the admin key anyway; the dashboard does
not protect against that.

### Everything from the page

Whatever a command does, the page does too, so that nobody needs a terminal on their own computer.
The commands stay, and each dialog shows the one that does the same.

- **Before a network exists** the page opens on Start: start a network, connect this computer to
  someone's network, make a key for an owner to add, take over with a recovery kit, or draw first.
  These requests are served without an admin key. A key that no owner has added yet shows "waiting
  for an owner" and can be put aside; the file is renamed, never deleted.
- **A secret never passes through the browser.** A claim link, a recovery key, an invite link on a
  computer with no admin key, and the key's passphrase are asked for in a window that the operating
  system draws (`osascript` on macOS; `zenity` or `kdialog` on Linux) and go straight to knock. The
  page only learns that it happened. Extensions, the clipboard history of a page and the browser's
  saved form data are thereby out of the picture. `KNOCK_ASKPASS` names a program to ask instead,
  as `SSH_ASKPASS` does. With no way to open a window the page says so and gives the command.
- **A key with a passphrase** leaves the page locked until the passphrase is given in such a window.
  One closed window does not bring up another: the page waits for the person to ask again.
- **Connecting this computer** installs `knk up` as a service (`knk service install`: a launchd
  daemon on macOS, a systemd unit on Linux) so that it starts with the computer. That takes the
  administrator's password, which the system asks for itself (`osascript … with administrator
  privileges`, or `pkexec`); knock never sees it. Only fixed words reach that command, and the invite
  link travels in a file only this user can read. The program the service runs is copied to a place
  that only root can write, so no user can swap it afterwards.
- **Updating the service** (`knk service update`) replaces only that copy; the service's file, with the
  choices in it, stays as it is. The computer may be one that can be reached only through this network,
  so an update must not leave it cut off. The new program has 30 seconds to answer, to reach a server if the
  old one had, and to keep answering for 3 more. Otherwise the old one is put back, by giving it its name
  again, which takes no room on the disk. On Linux and macOS the update goes on when its terminal is gone. Windows
  ends a program with its window; it still starts the service again by itself, with the new program, but nobody is left
  to put the old one back. Only one such command runs at a time, and an older program has to be asked for.
- **Getting a newer knk** (`knk update`) happens only when somebody runs it. Nothing updates by itself, and
  nothing looks for updates by itself. It reads the list of files of the newest release, checks the signature of the
  list with the release keys that are built into the `knk` that is running (`internal/update/signers`), and
  takes only files whose checksum is on that list. So neither GitHub nor the network in between can
  have something else installed this way. It refuses a release that is not newer, and one whose version is not the one in the
  signed list.
  With Homebrew there is more to look at, because it builds what a second repository tells it to, and no signature covers
  that one. `knk update` fetches it with Git, which runs nothing in it, and goes on only if it has the signed formula and no
  other file that Homebrew could use instead: Homebrew itself would also follow a second `knk.rb` in another folder, an alias or
  a list of new names. Only then does Homebrew run. **Homebrew by itself has no such check.** `brew update`, `brew upgrade` and
  every command that updates Homebrew first, such as installing something else, run what the repository says by then, with the
  rights of the user. That holds for every tap. Whoever wants no part of it installs the program from the release without
  Homebrew; `knk update` works there too.
  What it cannot notice is that a newer release is being kept from it: then it says that there is
  nothing to install. Another device that runs the newer one shows it, since `knk status` compares the versions that
  devices tell each other.
- **The code of this computer** is the one exception to "the page never shows a code": while this
  computer itself waits to be let in, its page is the device's own screen, and shows the code for
  an admin elsewhere to type. It never shows the code of another device.
- **A shortcut** on the desktop opens the dashboard. A dashboard started that way stops ten minutes
  after its page was closed, and the page can stop it at once.

### Canvas

The canvas draws the network as a network diagram that can be changed: each device as a picture
with its name under it, each group as a dashed frame around its devices, networks and exits beyond
the device that leads to them, the server apart in its cloud, and each rule as an arrow from who
may open something to what they may open. It is for people who have never set up a network, so it
also works before one exists. `knk canvas` and
`knk dashboard` start without an admin key then, and the page shows only the canvas.

- What is drawn and not real yet is a **plan**: a file, `plan.json`, next to the admin key. Nobody
  signs it and no server or device ever sees it. A planned device joins like any other device and a
  planned rule is signed like any other rule, after the same preview. So a plan that is wrong, lost
  or changed by another program on this computer allows nothing. The file can be deleted at any time;
  only the drawing is lost.
- Planned things look different from real ones, and say so. A rule that names a planned thing is
  kept in the plan and is not part of the rules, because a signed rule may only name what exists.
- A name proves nothing: whoever joins chooses it. A device becomes the planned one only if it
  used the link made for that drawing, as the log says, or if the admin typed its code for that
  drawing. A device that merely has the name is shown next to the drawing, with how it came in,
  and the rules drawn for the name wait until the admin says that it is the one. A device that
  used one drawing's link under the name of another drawing is kept apart from both.
- Rules that were edited and not signed are kept in the plan, with the rules they were made on.
  If the rules in force have changed since, the edits are made again on the new rules and the page
  says so, because signing the old copy would undo the other change unseen. Before signing, the
  page lists every line that is added or removed, next to what changes between devices: a removed
  check changes nothing between devices and would otherwise not show.
- "Could open" answers for planned things come from the same code that every device runs, given
  the real devices plus the planned ones. Planned devices get a key derived from their name that no
  device can hold, and the answer never leaves this computer. The page does not work out access by
  itself anywhere.
- Dragging a real device into another group is a signed change. The page first shows what every
  pair of devices gains and loses and which checks would break. What is signed is exactly what was
  shown, for that device, those groups and that state of the network, or nothing is.
- Creating the network stays in the terminal. The claim link is a secret that decides who owns the
  network, and it should not pass through a browser. The page shows the two commands and notices
  when the network exists.
- Before a network exists the page can read and save the plan and ask what it would allow. Every
  other action needs the admin key and is refused.
- Two windows cannot overwrite each other's plan unseen: a save names the version it changes.
- A plan file that the page could not have written is not used: its names go into commands that
  the page offers to copy.
- A board on which nothing was ever placed is arranged as a whole: who opens something in a row
  at the top, what is opened in a row at the bottom, the server at the left between them. "Tidy up"
  does the same again at any time, and can be undone. Where things stand is for the eye only.
- The server is drawn so that the picture is whole, with a dotted line to every frame and device
  that talks to it. It is no part of the plan: no rule can be drawn to it or from it, and it cannot
  be taken off. Servers are managed on their own page.
- Admins and the two-person rule are not on the canvas. They have their own pages.

[comparison.md](comparison.md) sets the features next to NetBird's and orders what to build next.

The page's icons are from [Lucide](https://lucide.dev) (ISC license). They ship inside the binary as
plain shapes in `icons.js`, with the license next to them, so the page still loads nothing from
anywhere else.

The text is set in [Inter](https://rsms.me/inter/) (SIL Open Font License), which also ships inside
the binary, cut down to the characters the pages use. Addresses, ports, keys and commands stay in
the system's fixed-width face. Every text size comes from one short scale in the stylesheet,
`--t-xs` to `--t-2xl` (seven sizes in the dashboard, eight on the website), so a new piece of the
page picks a size from the scale instead of inventing one.

The woodpecker in the logo is a public-domain (CC0) silhouette by Ferran Sayol, from
[PhyloPic](https://www.phylopic.org); the wall it knocks on is a firewall, and the one amber brick
is the knock.

Each colour has one meaning, on the page, on the website and in the phone apps. Amber is the logo and
the main button of a view, and nothing else. Green is what is online, allowed or done. Blue is what is
new or waits for a person. Orange is a warning and red is refused or broken. What is selected or in
focus is told by a neutral surface or outline and never by a colour.

Under its first screen the website has five tabs, one for each thing people use knock-knock for.
Each shows a piece of the dashboard that is built from page elements and a made-up network, not a
picture, so a switch can be flipped and a device shows its card. Nothing there talks to a network.

The website draws the network as a network diagram: device icons on plates, places and groups as dashed
frames, the internet as a cloud with the server in it, and a green arrow from one device straight to
another for what a rule allows. Its device icons are Lucide's too.

The website's front page also shows a filmed woodpecker on a log beside that diagram,
knocking on its frame. It is a free stock clip by Hamza Ansari from [Vecteezy](https://www.vecteezy.com)
with its green screen removed; `site/assets/woodpecker/CREDITS.txt` names the clip and its licence, which
asks for a credit and is meant for non-commercial projects. The body is a short transparent film and the
log with the feet a still picture, so `site/bird.js` can tip the body forward to knock while the feet stay
put. The files ship with the site, so the page still loads nothing from anywhere else.

Where there is no room beside the diagram, the bird stands on the diagram's corner and knocks on the
edge of the window. A second, smaller one follows the page once the first screen has scrolled away:
in the corner of the window, and on a phone in the bar at the top beside the Menu button, where it
covers nothing that is being read. Touch screens get the film as an animated picture, because several
of them draw a transparent film with a box round it.

The page is laid out for a phone on its own terms and not only narrowed. A table of the made-up
dashboard becomes a few chips for each line, the six pictures of what you get lie side by side to be
swiped through, the list under them starts with eight lines and a button for the rest, and a
screenshot of a whole page opens by itself when it is touched, since nobody can read one at that size.

## Signing in

People can sign in with an OpenID Connect provider when adding a device through a join link. This
shows the admin a verified email address, which is recorded as the device's owner.

The server is not trusted with any of it:

1. The join link names the exact log entry with the provider's address, so the server cannot
   give a new device another provider. After `knk sign-in set`, make new links. An older link still
   works with the code, but names the old provider, so a hostile server can still send people there;
   the admin's computer accepts only the current one.
2. The device signs in directly with the provider (authorization code with PKCE). The answer returns
   to a port on the same device, so a link sent to someone else gains its sender nothing. That holds
   for as long as the provider gives this client no other way to sign in: see "Signing in by a code".
3. The provider signs a statement that includes a hash of the device's own join request.
4. The server passes the statement on. The **admin's computer** gets the provider's keys itself and
   checks the statement. A statement copied to another device does not match that device.

So an admin can approve by email address without comparing a code. Approval is never automatic: with
a public provider anyone can sign in, and only the admin knows who belongs.

- The email address must be marked as verified by the provider. Otherwise the code is needed.
- A statement counts for 24 hours, not only for its own short lifetime, because it is bound to one
  device key and opens no session here.
- The server receives the provider's whole statement, also for people who are never approved: their
  email address and whatever else the provider includes. It could show the statement to another
  program that uses the same client ID and does not check the hash. Register a client ID for this
  network and use it for nothing else.
- Signing in happens once. Closing someone's account at the provider does not remove their devices;
  revoke those here.
- Every device can see owners' email addresses. The log keeps them even after a device is removed,
  because nothing can be taken out of it.
- Versions of knock from before this feature reject a log that uses it, so update every device first.
- Only RS256 and ES256 signatures are accepted.

### The provider's groups

A provider that says it knows the `groups` scope is asked for it, and its statement then names the
groups it has the person in. The admin's computer shows them when the device waits to be let in:
`knk pending` in a column, the dashboard as chips. They are an offer and nothing more. A device
joins the groups in the entry an admin signs, and the provider's list is not in it, so neither the
provider nor the server can put a device in a group. Names are shown as a group is written here
(`Night_Shift` as `night-shift`), at most sixteen of them, and a name that cannot be a group is left
out. A provider that does not list the scope is not asked: some refuse a sign-in that asks for what
they do not know. One that lists it and still refuses it to this client is asked once more without
it, so asking for groups breaks no sign-in that worked before. The server sees the groups in the
statement it passes on, as it sees the email address.

### Signing in by a code

A device without a browser cannot show the provider's page. If the admins allow it, such a device
asks the provider for a code (the device authorization grant, RFC 8628) and shows it with an
address; its owner opens the address on another device, signs in there and types the code. The
request carries the same hash of the device's join request, and the admin's computer accepts the
statement only if the provider put that hash in it, so the statement still counts for one device
only and the server still cannot move it to another.

What is lost is point 2 above. The answer no longer returns to the device that asked: whoever
types the code signs in for the device that shows it, wherever that device is. Someone who holds a
join link can ask a member to type a code for them, and their device then shows that member's email
address to the admin. That is why it is off unless the signed settings say otherwise, why the
command and the dashboard say what it means before anything is signed, and why a device shows the
way through its own browser first. The setting is part of the entry the join link names, so a server
cannot turn it on. An admin should let in only a device they expect from that person.

**The setting here is not what refuses a code. The provider is.** The signed setting tells knock on a
new device whether to ask for a code. Someone who holds a join link and runs another program can
ask the provider for one all the same, and the admin's computer cannot tell the two ways apart in
what comes back. So the switch that counts is the provider's own, for this client: in Pocket ID,
"Allow device code sign-in", which is on for a new client until someone turns it off. Keep it off
there for as long as the setting is off here. The guide and the dashboard's steps say so, and the
dashboard never says that someone signed in *on* a device: it says they signed in *for* it.

- The setting needs knock 0.5.0 on every server and device: an older one does not read the entry
  and stops taking changes there. The devices that said they run an older one are named before
  anything is signed.
- The admin cannot tell from the statement which of the two ways was used.
- The grant has no field of its own for the hash of the join request. knock sends it as `nonce`
  and takes the statement only if the provider put it in. Pocket ID does. A provider that leaves it
  out can be chosen, and every sign-in by a code then ends with "sign-in was for a different
  device" after the person typed the code; nothing wrong is accepted. Try it with one device.
- While both ways are open, one that fails says so at once and the other stays open. A provider
  that is away for a moment, or a proxy in front of it that answers in its place, is asked again.
- The phone apps sign in on the device, the first way, and not by a code: a phone has a browser.
  The app does not show the page itself. It hands the address to the phone's browser (a tab of the
  default browser on Android, the system's sign-in sheet on an iPhone), so the app never sees what
  is typed and the person's passkeys are there. The answer returns as on a computer, to a port
  that the device listens on, on the phone only; the device then tells the app to close the
  browser. Nothing opens until the person asks: the app offers a button next to the code, and the
  code works all the while. Closing the browser leaves the offer standing, and an answer that has
  arrived still counts if the browser is closed a moment later. A phone cuts a wait off when the
  app is put aside; the wait carries on with the statement the person gave, kept in memory while
  the app runs and never written down. Tried in an emulator and a simulator with a stand-in
  provider, and not yet with Pocket ID or on a real phone.

### Pocket ID

[Pocket ID](https://github.com/pocket-id/pocket-id) is an OpenID Connect provider that people run
themselves, and it signs people in with passkeys only. It fits a network whose server is not
trusted: nobody outside has to be asked who a person is. Nothing of it is in knock and nothing in
knock is special to it. What makes it first among the providers is that it is tested:
`test/e2e/pocketid.sh` runs a real Pocket ID (version 3.5.0, pinned by its digest) in a container
beside a server and devices, over HTTPS, on every change. It registers knock-knock with the
callback address the dashboard tells an admin to use, signs a person in on a device, checks that
the admin sees their email address and their group and that the group puts the device in nothing,
that an address Pocket ID has not verified does not count, that Pocket ID gives no code to any
program while its client does not allow that, that a device shows no code until an admin allowed
it, that it says so at once when only knock allows it and Pocket ID does not, and that with both
it is signed in for from another device.

The test does not use a passkey: that needs a browser and a key. The person is signed in to Pocket
ID with a one-time code from its admin interface instead, and everything after that is what a
browser does. What Pocket ID then says to knock is the same either way; the passkey step itself is
Pocket ID's and is not tested here.

## Several servers

A network can have up to five servers, normally three on different machines. Each has its own key and a
complete copy of the log. Raft, from a library, keeps the copies in agreement and chooses one server that is
**active**. Only that one answers; the others pass on requests and relay connections to it.

- **Any server will do.** Devices, links and the admin's computer know every server and move to the next
  when one stops answering. It is enough that a device can reach one of them.
- **A change is made only when more than half of the servers have stored it.** So the loss of any one of
  three loses nothing, and two halves of a broken network cannot both accept changes.
- **When the active server fails,** the others choose a new one after one to three seconds. It does not know
  yet who is online or waiting for approval; devices tell it again. Direct connections between devices do
  not notice any of this. Relayed ones pause for a few seconds, or about 10 if a server vanished without a
  word. A server that is stopped normally hands over first.
- **The admin decides who is a server.** The list is a signed log entry, so a hostile server cannot send
  devices to another one, or bring one into the cluster. Servers accept only each other, by key. A server
  that was away while others were replaced learns the new list from the first one that contacts it, which
  proves it with the signed entry.
- **Joining needs both sides.** A new server prints a claim link. The admin's computer uses it to tell the
  server which network it belongs to, with the signed list as proof.
- **The number of servers with a vote is kept odd.** With two servers, only the first has a vote and the
  second keeps a copy. Two votes would be worse than one: either failure would stop the network. New
  servers get a vote once they have a complete copy, and a step that would leave no majority is not taken. For
  the same reason a removed server must run until `knk server list` no longer shows it, unless it is lost.
- **A removed server that is active hands over first,** to one that stays, and keeps its vote until it is no
  longer needed. A new server accepts nothing from one that is not on the list, so it could never get
  its copy from the removed one. For the same reason the admin's computer removes a server only if one of
  those that stay has a complete copy. This prevents mistakes, not attacks: it goes by what the active server
  says, which could refuse the change anyway.
- **An unclear answer is resolved, not repeated.** If a server fails while a change is submitted, the same
  signed entry is sent again. It cannot be added twice, and no second one is signed in its place; see
  "One entry for each position" above.

Every server checks every entry itself, so one hostile server among three cannot forge anything, just as a
single one cannot. It can do everything else in the table above to the devices that use it: see metadata and
withhold changes. This holds for each server, not only for the active one, because every server passes on
answers that the device cannot tell from its own. Devices therefore change to another server every five
minutes, which limits how long one server alone can hide a revocation. It does not help against an active
server that hides it from all of them.

Raft itself protects against servers that fail, not ones that lie. Some checks in front of it narrow the gap.
A server refuses messages from another one that would add a server the admin did not list, push out a listed
one, replace entries that were agreed on, or leave Raft unable to start. Servers need roughly correct clocks,
because the clock limits how far a hostile one can push Raft's counters. Each also keeps its own copy of the
log, apart from Raft's files. What remains:

- A hostile server can disturb the others, for example by calling elections all the time.
- It can make the network **accept no more changes**: it can become the active server and give the others
  different entries, or give one of them a false position in Raft's log. Devices keep working with what they
  have, and nothing is lost. To repair it, shut the hostile server down and use `--take-over` on an honest one.
  If they differ, choose the one with the most entries: the admin's computer says so if a server has fewer
  than it has seen.
- A server that is new or was away for long can be misled with old lists that the admin once signed, because it
  cannot know yet that newer ones exist. Only that server is affected. Remove it, delete its data and add it
  again.

More servers therefore mean more availability and more places to protect.

To get rid of a hostile server, shut it down first if you can, then remove it. If you cannot, remove it
anyway: the others stop listening to it about 15 seconds after they know the new list, provided that enough
of them are online to go on without it.

If more than half of the servers are lost for good, `knock-server --take-over` makes one continue alone, from
its own copy of the log. A change that only the lost servers had stored is then missing. Devices that already
have it notice that the server has fewer entries than they do. Delete the data of the other old servers before adding them again.

### When every server is lost

The server was never trusted, so an empty one can take the place of the old. What it needs is the history, which every device
and every admin's computer has, and a list of servers with its key on top, signed by a founding owner. `knk server restore`
does that. The new server checks the whole history before it keeps anything, and starts alone. How devices find out and why
they believe it is [above](#what-a-compromised-server-can-do).

**The danger is an old copy.** The new list is one more entry. If the copy lacks the newest entry, there are two for one
position, and devices that have the other one refuse the new server for good. So the command compares the admin's own copy, the
one of the device on the same computer, and a file from `knk history save`. It takes the longest, and stops if two contradict each
other. It also asks the running device how many entries the others said they have, and which was the last. If one has more, or another one in
the same place, it names it and stops. That matters for a file as well: somebody who holds an invite can add devices
of their own to an old copy, and the longest copy is then a false one. Anybody in the network can say something wrong, so `--anyway`
goes on all the same. A device that was away itself cannot know, and there may be none to ask, so it always says from when the
copy is and lets a person decide. A copy whose last change is dated in the future is refused before anything is signed, because a new
server would refuse it after.

**Two servers must not have the network at once.** It tries every server on the list first, and every new one that it was used with
before, and stops if one of them answers. Only who has a server's key can answer for it, and who has the key has the data. If
another server is at an old address and shows that an owner signed for it, also under another name, the network is back already, and it
says so. It looks again after the question, right before it signs. What it cannot see is a server that runs and is out of reach, so it names each
one and asks the person to switch it off. A server that is switched off and comes
back later keeps its old history. Devices that follow the new one do not go back, because its list is for a position that they
have passed.

**One entry for each position** holds here as well. What is signed is saved before it is sent, and this computer signs nothing else
until the new server has it. A change that was never confirmed goes into the history first, before the list, and the question names
it. If the command is cut off, the same command asks the server whether it has everything, and otherwise sends the same entries
again. If the new server is lost too, the next one gets its list on top of the first. If the first one turns out to have everything
after all, what was signed for the second stays open until a person gives it up. If the old server comes back instead,
`knk retry --give-up` ends it. The admin's own copy gets nothing of all this before a server has it, so a false file leaves no trace.
If the network goes on without the new server, that one may still have it. The command line and the dashboard say so until the person says that it
is off.

**In the dashboard** it is the same code with the same refusals, in two steps. The first looks and signs nothing. It shows from when the copy is, where it
comes from, which servers leave the list, and every doubt. The second is a yes to exactly that: the program keeps what it showed,
looks again right before it signs, and refuses if anything is different by then. Going on in spite of a doubt takes a tick, and only for
the doubts that were shown. The claim link is typed into a window of the operating system, as everywhere. A file with the history
does go through the page: no admin's key is in it, only what every device has, which can include the client secret of a sign-in provider.

**An admin's computer** does not follow by itself, unlike a device. An admin signs changes on top of what the server says, so a
person looks first: `knk server follow` says who signed for the new server and when, and asks. It takes the new server's link, and asks
that one before the old, because an old server that was taken over can go on saying that all is well.

Do not restore a single server from an old backup: it would have forgotten changes that it promised to
keep, and the network could lose them. Remove it, delete its data and add it as a new one instead.

Updating: a server that meets an entry from a newer version stops and says so, because it could not follow
the network. Update the servers one at a time, then the admin's computer.

`knock-server update` gets a release as `knk update` does, with the same signature and the same keys, and only when somebody runs
it on the server. Nobody can start it from elsewhere, not even the admin: that would be a way into the machine, which the server
does not have now. What is different is what an update can break. One that fails on a server can stop changes for everybody, so it
gets the release that runs now too, before it changes anything, and puts it back if the newer one does not keep running for 6
seconds. Only the program goes back. The data stays as it is, because a server must not forget what it promised to
keep. With three servers, restarting one while another is down would stop changes as well, so it asks the
server that runs whether the others can go on without it: whether those with a vote that answer and have a complete copy are a majority. The server tells
systemd that every few seconds, as the text that `systemctl status` shows, so this needs no other way into the server. Only an answer from
after the update began counts. Two updates that begin in the same moment do not see each other. With two servers there is no such
majority, so while the first one restarts nothing can be changed, and the update says that.

Each server also says which version it runs, and the active one passes that on to the admin's computer. That is for people to
look at. A hostile server can say anything there, and the most it gets is that somebody runs an update, which
checks for itself.

**As a service.** The package for Linux has a systemd unit for the server. The server needs no rights on its
machine, so it gets none: it runs as a user that exists only for it, may write to its own folder and to no other
of the machine, sees no home folders and no devices, and may not become anyone else. Whoever breaks into the server can do
[what is listed above](#what-a-compromised-server-can-do), and does not get the machine with it. The one thing it
may do beyond that is listen on a port below 1024. It tells systemd when it answers, so a start that
fails says so. An administrator may run the same program by hand on the same data; the unit gives the files back to
the server's user before each start. The server refuses data with a link in it: whoever broke into it could otherwise
leave one there, and have the administrator's run write to another file of the machine.

**Packages.** `release/packages.go` writes the .deb and the .rpm itself, so that no library for it runs on the computer
with the release key. Installing a newer `knk` updates the service as `knk service update` does, with the
way back. Removing a package stops what it ran and never deletes keys or a network's data, not even when the settings
are purged: for a network with one server, or one device with the admin's key, they may be the only copy.

**Homebrew** builds `knk` from source on the computer that installs it. The source is an archive made by
`release/homebrew.go`, with the formula that names its checksum, and both are on the signed list of the release. The
archive that GitHub makes for each tag is on no such list. Homebrew runs without the administrator's rights, so it cannot
update the service; the formula says which command does. A shortcut on the desktop opens `opt/knk`, which
Homebrew keeps pointing at the newest version, and not the folder of one version, which it deletes.

## Transport

HTTPS with TLS 1.3, both sides using self-signed Ed25519 certificates. The client pins the
server key from the link; the server reads the caller's identity from the handshake. There
are no bearer tokens to steal or replay, and no CA or domain name is needed.

This means a TLS-terminating proxy cannot sit in front of the control port.

## Data plane

`wireguard-go` in userspace on both platforms. Linux kernel WireGuard is a later optimization.

### Paths

WireGuard sees one fixed endpoint per peer. Below it, `internal/path` chooses how packets
travel, so changing path never interrupts a session:

1. **Relay first.** Packets start through a server's relay at once, so there is no wait for NAT
   traversal. That relay shares the server's TLS port and works where UDP is blocked.
2. **Direct when possible.** Both devices probe each other's addresses at the same moment, which
   opens most NATs. Addresses come from local interfaces, `--endpoint`, STUN (UDP, same port
   number as the server) and probes that arrive from unexpected addresses.
3. **Trust a path only with proof.** Answering probes is not enough, because a firewall or an
   attacker can pass probes and drop WireGuard. Each device returns receipts, hashes of the
   encrypted packets that arrived intact on that path. Until receipts match what was sent,
   packets also go through the relay. A path that answers probes but drops traffic for
   6 seconds is not used for a minute, then longer each time. Packets sent
   before the other side learned their session do not count, because it keeps no receipts for them.
   After a pause, new packets get time to be confirmed first.
4. **Fall back when a path fails.** Active direct paths are tested every second. After 2.5
   seconds without an answer packets also go through the relay; after 6 the path is dropped.
   A network change or waking from sleep triggers all of this immediately.

If both devices are behind NATs that pick a random port per destination, they stay on the relay:
a server's, or a device that an admin made one (below).

Probes are encrypted with XChaCha20-Poly1305, using keys derived from an X25519 exchange. Each
device's probe key is in its signed announcement and is separate from its WireGuard key. Each
direction has its own key, so probes cannot be reflected. A path is used only after a peer
answers a fresh random challenge from that exact address. Probes to an IP that has never answered
are rate limited, so false addresses cannot turn devices into a flood against someone else.

We wrote this rather than use an ICE library so that it can share WireGuard's socket and switch
paths mid-session, and to avoid a large dependency tree.

### What the relay can do

It forwards packets that are already encrypted between devices. It can drop or delay them and
see who talks to whom, when and how much. It cannot read, alter or forge them. Only enrolled
devices can use it, and revoking a device disconnects it. Senders take turns, so one busy device
cannot crowd out the others.

### A device as a relay

A server's relay is the one that always works, and often the slow one: it is TCP, and the server
may be far from both devices. A device of the network that the others can reach, one with a public
address or a forwarded port, can carry for them instead, over UDP.

    knk relay add box            # an admin signs it
    sudo knk up --relay          # box agrees

Both are needed, as for a device that leads to a network. The signature is an entry in the log
(`set_relay`), so no server can add a relay, and it takes a manager, or two admins where changes to
networks take two. The device's agreement is how it is started: a relay spends its owner's
bandwidth on other people's traffic, and nobody else decides that. Up to eight devices can be
relays. A guest cannot be one, and neither can a phone: the apps only connect.

A path through a relay is a path like any other to `internal/path`: it is pinged, measured and
proven with receipts, and given up when it fails, by the same rules as a direct one.

- **Direct first, then a device, then a server.** A direct path replaces a relay as soon as one
  answers, whatever each measures. While a relay carries, both ends look for a direct path every
  20 seconds. A path through a relay is proven end to end, by receipts from the other device for
  WireGuard packets that came through that relay; until then packets also go through a server.
- **A direct path has to show it too.** One that answers probes may still drop traffic. So the
  relay that carried goes on carrying, beside the new direct path, until receipts come back for
  that one. If they do not, the direct path is set aside as in point 3 above, the relay carries
  alone again, and nothing was lost, also with no server. A path that was set aside is not chosen
  while anything else answers.
- **When the relay cannot be reached.** A path through a relay is given up in the moment this
  device loses its own path to that relay, and another relay is tried at once.
- **When it stops.** A relay that is shut down says so, and the devices go back to a server in the
  same moment: nothing is lost. If the connection to the servers' relay is itself waiting to
  retry, because the servers were away, it is tried at once; so it is when a server answers again. One that is cut off says nothing; after 2.5 seconds packets also
  go through a server, and after 6 the path is dropped. A relay that is back is found again at the
  next look, within about half a minute while there is traffic. One that an admin takes away, or
  whose device is removed or expires, is used no longer from the moment a device reads that.
- **With no server.** Devices that have found a relay keep using it while every server is down.
  The tests hold that for some seconds, not for the hours a server may be away.

What goes over the wire, on the same UDP socket as WireGuard and the probes:

    "KNK2" | sender[32] | nonce[24] | sealed( way[1] | other[32] | packet )

To the relay, `other` is the device the packet is for; from the relay, the device it came from. The
packet inside is WireGuard's, or a probe, and was sealed between the two devices already. Each hop
seals it once more, with XChaCha20-Poly1305 under keys from the same X25519 exchange as the probes
and a label of their own, one key for each direction. It adds 109 bytes; the tunnel's MTU of 1280
leaves room for that in a packet of 1500.

A relay carries a packet only if all of this holds, and drops it silently otherwise:

- an admin made it a relay and it was started with `--relay`;
- the packet opens with the key of an enrolled device that has not expired;
- it came from an address at which that device has answered a fresh challenge from the relay, so
  that what was recorded cannot be sent again from elsewhere;
- it is for another enrolled device to which the relay has a direct path that answers.

What leaves is exactly as long as what came in, so a relay amplifies nothing. A device takes a
packet that was passed on only from a device that an admin made a relay, at an address where that
relay has answered it. It then treats what is inside as it treats anything from the network:
WireGuard's own keys decide whether a packet is its peer's, and a probe opens only under the key
of the device it claims to be from. So a relay can do what a server's relay can do, and no more:
drop, delay, and see who talks to whom, when and how much. It cannot read, alter or forge, and it
cannot make one device pass for another.

A relay is not a party to any rule. WireGuard knows only the devices that the rules connect this
one to; a relay, and the devices a relay carries for, are known to `internal/path` alone, which
keeps an address and a ping for them. `knk status` on a relay says for how many devices it
carried in the last half minute; on any device it shows a path as `through box` and lists the
relays it can reach. The dashboard has them under Networks.

Limits: a path goes through one relay, never two. Nothing limits how much one device may send
through a relay yet, and a relay does not ask the rules whom it carries between: any device of the
network, a guest too, can have it send packets to any other. The other device drops what no rule
allows, so nothing is opened by it, but the relay's bandwidth and the other device's are spent. A
relay that passes probes and only some of the traffic can stay in use: receipts are samples, and
it sees which packets are sampled. It is trusted to carry, not to keep secrets; take away one
that misbehaves. Where several relays answer, a device keeps the one it found unless another
is clearly quicker; it does not look for the nearest. A relay behind an ordinary NAT works while a
server is there to arrange the first contact with each device, as for any two devices; one that
must work with no server needs a public address, a forwarded port, or `--endpoint`. Relays need
knock 0.4.0 on every server and device: an older one does not read the entry and stops taking
changes there, and the command and the dashboard name the devices that said they run one before
anything is signed. On Linux a relay is tested between real NAT routers in containers
(`test/e2e/relay.sh`); on macOS and Windows the same code runs in the tests, and no relay has yet
run there between real machines.

## Access policy

Nothing is allowed until a signed policy allows it. A policy is a short text file:

    allow @admins -> @servers: tcp/22, icmp   # administration
    allow * -> dns: udp/53, tcp/53

- **Rules name keys, not names.** Device names become identity keys when the policy is signed,
  so a new device that takes a removed one's name gets none of its access. Only admins assign
  groups. An invite's groups are fixed when it is made, and its holder cannot change them.
- **The receiver decides.** Every device filters what it receives, using the log it verified
  itself. A modified client or a hostile server gains nothing. Devices also filter what they send.
- **Unconnected devices stay strangers.** If no rule links two devices in either direction,
  they are not configured as WireGuard peers and cannot complete a handshake.
- **Changes apply to open connections.** Devices remember which side opened each connection and
  check every packet against what that side may open now.
- **Changes are shown first.** `knk policy check` and `apply` list what each device gains and
  loses. `knk explain laptop nas tcp/22` names the rule that allows something.
- **A blocked connection says no at once.** A device that may not send a packet of its own answers the
  program that sent it: a TCP reset, so that connecting fails with "connection refused", or for
  anything else the ICMP message a firewall sends ("communication administratively prohibited").
  The answer never leaves the device, and it says what the rules, which every device has, say
  anyway. So the sender's own device tells, not the receiver's: what a peer sends and may not is
  still dropped in silence, and a device that changed its software learns nothing by trying.
  No answer is given before the rules are loaded, to a packet for many machines, to a later
  fragment, to a reset or to an error message, and no more than 200 a second.
- **An address stays with its device.** The admin's program gives a new device an address that
  no device ever had, for as long as there is one, because firewalls, allow lists and logs
  outside knock go by addresses and would take the new device for the old. Only in a network
  where every address has been used once do they come round again. Devices do not check this:
  the address is in the signed entry, and rules go by keys.

A rule can be **turned off** without being deleted: `off allow laptop -> nas: tcp/22`. It stays in
the signed policy, is checked like any rule, and opens nothing, so that closing something for a while
does not mean remembering how it was opened. Turning it on is deleting one word, previewed and
signed like every change. A device or server from before 0.2 does not know such a rule. A server
refuses the change, so servers are updated first; a device, as with anything it does not know, stops
taking changes there and keeps the rules it had. The preview says so the first time a rule is turned
off, and names the devices that said they run an older knock.

Rules are one-way. Replies are recognized as follows:

| Protocol | A reply is |
|---|---|
| TCP | Any packet of a connection the other side was allowed to open. After a restart, connections already in progress are recognized again from the rules, but refused if they might be ones whose access was withdrawn in the last 7 days. A peer could send a stray packet this way but cannot open a connection. |
| UDP, ping | A packet matching one the receiver sent in the last 3 minutes (UDP) or 30 seconds (ping) |
| Others | Not recognized. They need `any` in both directions. |

Every device receives the whole log, so it can see all device names, groups and rules.

### Checks

A policy can say what must stay true:

    check not @guests -> @servers        # must not be able to open anything
    check laptop -> nas: tcp/22          # must be able to open this

- **A check is a promise against mistakes.** The admin's program works out the network as it would
  be after a change and refuses to sign one that breaks a check: new rules, a device's groups, a
  network behind a device, a second signature on a proposal, a shared device. The preview shows each
  check and what would break it.
- **A check is not a defence against a stolen key.** Checks travel in the signed policy, but devices
  enforce the rules, not the checks. Whoever holds a key that may replace the rules can replace the
  checks with them. The two-person rule is the answer to that.
- A check about a group covers every device in it, and a device is not checked against itself.
  `check not * -> x` also covers guests. A check about a device or network that is gone says
  nothing, and so does one about an expired device.
- **Invites count.** A device that joins with an invite is signed in by the invite, which no admin
  sees. So every usable invite stands in the checks as a device that could still come, from the
  moment it is made.
- A check that time has broken, for example because a rule ended, is shown as broken. Other changes
  go through as long as they do not break it for one more device. New rules cannot be applied until
  it holds or is deleted.
- `knk policy template` and the dashboard offer three sets of rules to start from, each with
  checks. Their groups are empty until devices are put in them, so applying one opens nothing.

### Requirements

A policy can say what devices must run to open anything:

    require @staff: knock 0.4+, system macos linux, macos 14+
    require *: knock 0.2+

- **What a device says about itself.** Every announcement carries the system (`macos`, `linux`),
  its version (on Linux, the kernel's) and the version of knock. The device signs it with its own
  key, so the server cannot say it for the device or change it.
- **The others judge.** A device that does not meet a requirement for it may open nothing: each peer
  leaves it out of what it accepts, as if no rule named it. What may be opened *on* it stays the
  same, so an old file server keeps serving. A device that has announced nothing does not pass, and
  neither does one whose version cannot be read. `require *` covers guests too.
- **This is a claim, not a proof.** A changed program can announce anything. A requirement stops the
  laptop nobody updated and the tablet in the drawer. It does not stop a device whose owner wants to
  lie, and nothing here pretends otherwise. Proof would need a key held in hardware that signs what
  was booted, which no part of this has.
- **A server can only make it worse for a device, not better.** It can hide a device's newest
  announcement, and the others then go by an older one or by none, which refuses more, not less. It
  could already cut the device off.
- The version of knock is in the source (`internal/version`), and a release is tagged with it.
  `knk status` and `knk doctor` say when a requirement is why a connection stays blocked, and
  `knk explain` names what the device lacks.
- **Previews count it.** The admin's program asks for the announcements before it shows what a
  change would do, so a new requirement, or a device moved into a group that has one, shows as that
  device's loss before anything is signed. A device that updates between the preview and the
  signature makes the preview stale, and it has to be looked at again. Checks do not count it: a
  promise is about the rules, and would otherwise break whenever a device fell behind.
- **Older devices cannot read a policy with requirements,** or an announcement that says what a
  device runs. Both are new fields, and a device refuses what it does not understand rather than
  ignore part of a rule. Update every device before signing the first requirement.

### Guests

`knk share nas tcp/22 --for 7d` makes a link for one device from outside:

- **A guest is under no rule.** Its signed invite names one device and some services. That is all
  the guest can open, whatever the rules say, and nothing can open anything on the guest. A rule
  cannot name it, `*` does not include it, and it cannot be put in a group or lead to a network.
- **It always ends.** The invite fixes when the guest expires, within a year. The day can be changed
  but not lifted. Devices also refuse a guest whose end is more than a year away by their own
  clocks, because the time in an entry is the signer's word.
- **Sharing is adding a rule,** so it takes a manager or an owner, and so does letting a guest
  stay longer. Where two admins are needed to change the rules, one admin cannot share and must
  propose a rule instead, a guest's link from before stops working, and a longer stay needs the
  second signature.
- The guest joins later, with the invite's signature, so the checks are tried when the link is made.
- A guest receives the whole log like every device, so it sees the names and addresses of the
  others. It does not use the network's DNS servers.

## Several admins

The key that created the network is an owner. An owner can add more admin keys, each with a name and a role:

| Role | May sign |
|---|---|
| owner | Everything, including admins, sign-in and the two-person rule |
| manager | Devices, invites, groups, rules, networks behind devices |
| enroller | Invites and approvals, only into the groups it was given; renewing and removing devices |

- **Devices check roles.** A role is part of a signed entry, and every device checks every entry against
  the signer's role at that point in the log. A server that accepts more from a key gains nothing.
- **A key is made where it is used.** `knk admin new` makes a key on the new admin's computer and prints
  the public half; an owner adds that. The private half never travels. The owner must be sure whose key
  it is: compare it by voice or in person, because a server or a chat program could swap it.
- **A removed key never returns,** and neither a device key nor an invite key can become an admin key.
  Removing or demoting an admin also drops what that admin proposed.
- **One owner always remains.** The last owner cannot be removed or demoted.
- **Only a key from the first entry can change the servers.** Servers check a list of servers before they
  have the log, with nothing but the first entry to go by. If every such key is removed, the list of
  servers can no longer change. `knk admin remove` warns about this.
- **Activity names the signer.** Each entry is shown with the name the signing key had at that time.
- An enroller chooses device names and can remove any device, so it can disturb but not widen access:
  rules name keys and groups, and it cannot change either beyond its own groups.
- Every device can read the admins' names and keys.

### Two-person rule

An owner can require two admins for chosen kinds of change: `rules`, `groups`, `networks`, `devices`
(removing one or changing its expiry) and `admins` (which includes this setting).

- **One proposes, a different one approves.** The proposal is an entry of its own and changes nothing.
  The approval names it by hash. Devices apply the change only at the approval, and refuse a direct
  change of that kind however it is signed. Nothing here depends on a server.
- **Both must hold the right at the end.** The proposer's and the approver's roles are checked when the
  approval is made, not only when the proposal was.
- **The approver sees the effect now.** `knk sign` and the dashboard show what the change does to the
  network as it is at that moment, and sign only if nothing changed while the admin was reading.
- **A proposal lapses after 7 days,** so an old one cannot be approved once everyone forgot its reason.
- **The rule cannot lock itself.** It can cover a kind only while two admins could sign that kind, and an
  admin cannot be removed or demoted if that would leave fewer.
- Enrolling devices is never two-person: invites and approvals are how devices get in at all. Changing
  the servers and sign-in is not either, because other parts check those entries by themselves.
- Two keys on one computer, or one person holding two keys, defeat the purpose. The log cannot tell.

## Things that end by themselves

A device can have an expiry time, and a rule can have an end:

    allow laptop -> db: tcp/5432 until 2027-01-10   # incident 4211

- **Both are in signed entries.** A device's expiry comes from the admin who approved it, from a later
  `set_expiry`, or from its invite, which fixes it for every device that uses the link. The holder of an
  invite cannot choose it.
- **Every device goes by its own clock.** The log holds no clock, so each device asks whether a peer has
  expired or a rule has ended whenever it works out what to enforce, and again every 10 seconds. No server
  is needed, and no server can stretch the time. A device whose clock is wrong is wrong only about what
  it accepts itself, and both ends check.
- **An expired device is a stranger, not a removed one.** Nothing opens it and it opens nothing, its peers
  drop it from WireGuard, and routes through it stop. It stays enrolled and keeps following the log, so it
  learns when an admin renews it with `knk expire <device> <when>`. Its name, address and keys stay
  taken. To cut a device off for good, remove it.
- **A rule's last day is the day named, in UTC.** An exact time such as `2027-01-10T15:00Z` works too. An
  ended rule stays in the log; `knk policy show` lists it as a comment so that applying the file again
  drops it.
- **An expiry cannot be set in the past.** Otherwise a signed entry could claim that a device was already
  a stranger before anyone decided so.
- The servers still relay for an expired device and let it read the log. That costs nothing: every
  receiver refuses its packets.
- Versions of knock from before this feature reject a log that uses it, so update every device first.
  A network that never sets an expiry or an end stays readable by older versions.
- The preview of a rule change compares what is allowed now. It does not show what will end later.

## Names

Each device writes the names of the peers it is connected to into `/etc/hosts`, as
`nas.home.internal` and `nas`. `.internal` is reserved for private use, so these names can never
belong to someone on the internet.

A hosts file does less than a DNS server but fails better. Mesh networks that take over DNS
settings can leave a device without internet names after a crash. Here the worst case is a few
stale lines, replaced at the next start. The names come from the signed log, so the server
cannot redirect them.

- Only lines between knock-knock's markers are changed, and the file is swapped in one step.
- A short name is left out if the file already defines it, if it is this device's own name, or if
  it is special (`localhost`, `wpad` and similar). The full name always works.
- A device that has the control server's name does not get it here, or it could cut others off from
  the server and so from the news of its own removal.
- A short name does take priority over one that DNS would find through a search domain. Anyone
  holding an invite chooses their device's name, so use full names or `--no-names` where that matters.
- Tools that ask a DNS server directly, such as `dig`, do not see these names. There are no
  wildcard names and no forwarding of company domains.

## Networks behind a device

A route names an address or network, and the device it is reached through. Policies use the name
like a device's: `allow laptop -> printer: tcp/631`.

- **`*` never includes routes.** A rule meant for devices cannot open an office network by accident.
  A rule for a network does cover narrower routes inside it, because they are the same machines.
- **The device must agree.** It forwards only if started with `--router`. An admin key alone, even a
  stolen one, cannot turn a laptop into a way into the network it happens to be on.
- **The router decides.** It checks every packet against the policy like any receiver. Access is one
  way: hosts behind it cannot open connections to devices.
- **The router forwards nothing else.** If it had to turn on forwarding, its firewall blocks all other
  forwarding, and this holds even after a crash. Stopping restores the previous state. The one
  exception is a container or virtual machine engine started in the meantime: forwarding then stays
  on for it, and everything else stays blocked.
- **Old rules do not return unseen.** Rules that name a removed route stay in the policy. `knk
  policy show` lists them as comments, and `knk route add` shows what they would allow and asks.
- **Hosts see the router's address,** not the device's, so they need no setup. Their own logs cannot
  tell devices apart.

### Several devices for one network

One device that leads to an office is one device whose restart cuts the office off. A route can name
up to four, in an order: `knk route add office 192.168.1.0/24 nas bak`, or later
`knk route through office nas bak`, or "Add a second" on the Networks page.

- **The order is signed, the choice is each device's.** An admin signs which devices lead to the
  network and in which order. Every device that uses it decides by itself which one to send through:
  the first that it can reach and that says it forwards. No server is asked, so a server that is
  down changes nothing, and none can send traffic to a device an admin did not sign for the
  network. What a server can do is what it could always do, get in the way: by dropping what passes
  through its relay it can make a device move to the next router, and by holding back a router's
  newer announcement it can leave a device believing that the router runs an older knock (below).
- **A device asks, and goes by the answer.** It asks each of them "do you forward right now?", by
  the direct path, and through the relay where there is none or once a question went unanswered,
  sealed with the keys the two already use to test paths. Only an answer to its own question counts,
  so nothing recorded makes a router that is gone look as if it were there. Seven seconds without
  an answer and the device moves on; a container test measures six to nine seconds from a crash to
  the next connection.
- **Often only while it matters.** It asks every two seconds while it sends anything through one of
  them, while an answer is due, and for the first half minute. Otherwise every twenty seconds, so
  that a phone is not kept awake for it. A device that sends nothing therefore learns of a router
  that is gone within about half a minute, and one that starts sending learns it seven seconds later
  at the latest.
- **A router that stops says so.** Stopped in the ordinary way it tells everyone, by the direct path
  and through the relay, and they move in about a second. It says it once: a device that misses it
  finds out by the silence. One that runs but was not started with `--router`, or could not turn
  forwarding on, answers that it does not forward, and is passed over.
- **The answer is about the device, not about each network.** A router that forwards but has lost
  its own link to the office still says yes, and traffic sent to it is lost until it is stopped or
  taken out of the order. It does not test what is behind it. `knk status` shows each of them as
  in use, ready, "it was stopped", "it is on, but not forwarding" or "it does not answer".
- **Back when it has stayed.** Traffic returns to an earlier device in the order once it has answered
  for ten seconds without a gap, so one that comes and goes does not take traffic with it each time.
- **A move cuts what is open.** Hosts see the router's address, so a connection through one router
  is unknown to the next. Programs reconnect; nothing is carried over.
- **Networks that overlap are led to by the same devices in the same order,** because WireGuard
  sends each address to one peer, and a device chooses that peer by the order. So a printer inside
  an office changes with the office: one signed change gives both the new devices, and the command
  and the page say so first.
- **Removing a device leaves the network to the others.** It goes only with the last of them.
- **The device says when it moved.** That is an event for log systems, and something a workflow can
  start on: "A network moves to another device".

Everything else is as with one: each of them must be started with `--router`, each checks every
packet against the rules, and the rules name the network, not the device. A device that leads to a
network is on it and reaches it without a rule.

A new route with one device is written as before. One with several, and other devices for a route
that exists, even one for one, need knock 0.3.0 on every server and device: an older one does not
read the change and stops taking changes there. The command and the page name the devices that said
they run an older knock, and ask, before anything is signed, also when a second admin approves.
A device that has not been heard from is not named: nobody knows what it runs. A router that says
it runs an older knock and has never answered a question cannot be asked, and counts as there while
WireGuard has a session with it, which takes minutes to show that it is gone. One that has said
nothing at all does not count as there. An exit keeps one device: which exit a device uses is for
whoever runs it to say.

A device leaves a route unused, and `knk status` says why, if it is on that network itself, if
another route to the same network exists, or if the route contains the control server or the DNS
server needed to find it. It checks again every 30 seconds and when the network changes. It also never
sends the tunnel to a peer address that a route leads into the tunnel.

Limits: IPv4 only. Two networks that use the same addresses cannot both be routed. A device whose
own network uses the same range as a route cannot use that route, which is common with
`192.168.1.0/24`. Forwarding uses iptables; other firewalls, such as firewalld, may need to be told to
allow it. A policy for a device does not restrict its address inside a routed network, so allowing a
whole network also allows the devices on it. The same applies to the router's own address there.

## Exits

An exit is a route for `0.0.0.0/0`: everything that no device and no other route covers. A device that
uses one sends its internet traffic through another device, for example from a café through the one at
home.

- **Three must agree.** An admin signs the exit and a rule that names it. The device that forwards
  starts with `--exit-node`; `--router` alone is not consent to carry internet traffic. The device whose
  traffic it is starts with `--use-exit <name>`. A rule only permits: an admin, and so a server, cannot
  move a device's traffic somewhere.
- **An exit is the internet and nothing else.** A rule for it does not open private address ranges, the
  overlay, the exit device's own addresses, or any network behind a device, including one behind the
  same device. Those need routes and rules of their own. The exit's filter enforces this, not only its
  firewall. In rules, a route inside a network is covered by a rule for that network; an exit is the
  one exception, in both directions.
- **Asking for an exit that cannot be used cuts the internet off.** If the exit is missing, expired or
  no rule allows it, the device's internet traffic is dropped instead of going out directly, and
  `knk status` says why. The same holds while the exit is unreachable. The device's own network
  stays reachable.
- **The tunnel stays outside.** This program's own packets carry a mark and skip the exit's routing
  table, so WireGuard, the control connection and the relay keep using the device's own network. With a
  strict reverse path check (`rp_filter=1`), answers to them are marked through connection tracking,
  which needs iptables.
- **IPv6 is refused** while an exit is in use, because the overlay carries IPv4 only and IPv6 would go
  around it.
- **Stopping restores everything.** After knock stops, traffic goes out directly again: there is no
  block that outlasts the program. After a crash, the routing rules stay until the next start, with
  nothing behind them, so traffic also goes out directly.
- Hosts on the internet see the exit's address. The exit sees where its users connect, as any internet
  provider would.

Limits: only Linux devices can be an exit or use one. Several exits may exist; a device uses one, chosen
when it starts.

## DNS servers

An admin can sign which DNS servers answer for a domain. Devices then ask those servers about names
under it, and their usual servers about everything else. Because the list is in the log, a server
cannot point a device at a resolver of its own.

    knk dns set corp.example 192.168.1.53     # split DNS: only names under corp.example
    knk dns set . 9.9.9.9                     # every other name, only on devices that use an exit

- **The entry for every other name is for devices that use an exit.** Without it, such a device keeps
  asking its usual DNS server, which is often on the local network and sees every name; `knk status`
  warns about this. Other devices never take it, so signing it cannot break their names.
- **The filter still decides.** Questions travel like any other traffic. A server that is a device, or
  behind one, needs a rule for `udp/53` and `tcp/53`; one on the internet is reached through the exit
  on devices that use one.
- **On Linux each device answers its own questions.** `knk up` listens on the device's own overlay
  address, port 53, and passes each question to the servers for its domain. It answers only the device
  itself, so another device cannot use it to reach what it may not. `/etc/resolv.conf` points there;
  the servers it listed stay in the file as comments, so it can be put back by hand.
- **The network's own servers are always looked up the usual way.** The device has to find them
  whatever state the overlay is in.
- **On macOS** there is one file per domain in `/etc/resolver`, and the system asks the signed servers
  itself. Files that something else put there are left alone.
- `--no-dns` makes a device ignore all of this.

This gives up some of what the hosts file promises under Names: after a crash, a Linux device that used
signed DNS servers cannot resolve names until `knk up` runs again or the lines are removed. Networks
with no `dns` entry are not affected, and device names stay in the hosts file either way.

Limits: devices that use systemd-resolved do not apply signed DNS servers yet and say so in
`knk status`. A program that rewrites `/etc/resolv.conf`, such as NetworkManager, is corrected within
30 seconds, and questions asked in between go to the servers it wrote. Servers are IPv4 addresses. There
are no custom records.

## Losing the admin computer

- **Recovery kit.** `knk create` names a second owner key in the network's first entry and writes
  it to a text file with the steps to use it. `knk recover -` on another computer takes over with
  that key, and `knk admin remove` then takes the lost key away: from that entry on no device
  accepts what it signs. What it signed before stays, so the kit tells its reader to look at the
  latest changes. `knk recovery-kit` makes another one later; that key is an owner but, not being
  from the first entry, cannot change the servers.
- A kit knows the servers of the day it was made, and any one of them will do. After replacing
  servers, a later kit is best made again. The one from `knk create` is worth keeping, because its key can change the servers: it
  still works with a file from `knk history save`, where the history says which
  servers the network has now. If there are none, `knk recover --from` takes over without, and `knk server restore` is next.
- The kit is written next to the admin key, where it protects nothing. The dashboard says so on
  every page until the file is gone. A kit is never replaced, since it may be the only copy of a key
  the network trusts, and its key never reaches the browser.
- A second owner key counts as a second admin. Someone who holds both the admin key and the kit
  can satisfy the two-person rule alone.
- **Passphrase.** `knk admin lock` seals the admin key file with a passphrase (Argon2id, then
  XChaCha20-Poly1305, bound to the network), so that a copy of the file or a backup is not a copy
  of the key. Commands ask for it; the dashboard asks once when it starts and keeps the key in
  memory. It does not protect against a program running as the admin while the key is unlocked.
  A key on a security key or in a TPM would, and is not built.

## Events to a log system

`knk logs add` makes a device send what happens to Datadog, Elasticsearch, Wazuh, any syslog
collector, any HTTP endpoint or a file. The Dashboard does the same under This computer.

**A device sends, not the server.** A server that reported its own events could leave one out or
make one up, and nothing in the design trusts it to do neither. So the sender is a device that
runs `knk up`, with no admin key. Pick one that is always on.

It sends four kinds of event, and each destination chooses among them:

- **Changes.** Every entry of the signed log, in words, after this device verified its signature
  and its place in the chain: who signed, what it is about, its number and its hash. A server
  cannot add one, alter one or change the order.
- **Refused.** Traffic that this device's own filter refused because no rule allows it, with the
  other device, the service and how often.
- **Alarms.** A peer signed a history that contradicts this device's (at once, critical). A peer
  has had more of the log than this device was given for two minutes, which is what a server that
  withholds a removal looks like. No server answered for five minutes. This device expired, or
  does not run what the rules require.
- **Devices.** Another device connected to this one or left, and whether directly or through a
  relay.

What this gives and what it does not:

- A change is reported with its hash and by the device that verified it. Two devices that send
  to the same place and report two hashes for one number were shown different histories. The id
  of a change event contains the reporting device's name, so a store that keeps one document per
  id keeps what each device said.
- A device reports only what it has. A server that withholds a change from the sending device
  delays the event; the alarm above is the sign of it, and only if another device got the change
  and its announcement arrived.
- Refused traffic and connections are what this one device saw. To hear about the others, run a
  destination on each. There are no flow logs: traffic that a rule allows is not recorded.
- Times are the signer's for a change and this device's clock for the rest.
- The events are as true as the device. Someone with root on it can send anything with its key.

Delivery: changes are sent at least once. Where each destination has come is saved, so a restart
neither repeats nor skips, and a destination can start with the whole history (`--history`).
Elasticsearch gets each event under its own id with `create`, so a repeat is stored once; the
others may see a repeat after a crash. Syslog never answers: over TCP and TLS a connection that
is refused or dropped counts as a failure, over UDP only a closed port on a computer that is up
does, and anything else counts as sent. The other kinds wait in memory, up to 2000 per
destination, while a destination does not answer, and are lost on a restart. Failures are
retried with growing pauses of up to five minutes and shown in `knk status`, `knk logs` and
the dashboard. An event that a destination refuses for good (a 400, or a document that
Elasticsearch will not index) is found by sending one at a time, left out and counted, so that
it does not hold up the ones after it; after three in a row nothing more is skipped, because
then the destination is broken and not the event. When the queue is full, alarms are the last
to go. A device that is removed sends that change before it stops.

Formats:

| Destination | How |
|---|---|
| Datadog | `POST /api/v2/logs` on the site's logs intake with `DD-API-KEY`: `message`, `ddsource: knock`, `service`, `hostname`, `ddtags`, `status`, and the event under `knock`. A change older than 17 hours is sent without a date of its own, because Datadog rejects old dates; its time is in `knock.time` |
| Elasticsearch | `POST /<index>/_bulk` with `create` and the event's id; `@timestamp`, `message`, `event.*`, `log.level`, `observer.name`, and the event under `knock`. An API key in its encoded form, or `user:password` |
| Wazuh | Syslog in the older form (RFC 3164) over UDP, TCP or TLS, with `{"knock": {…}}` as the text |
| Any syslog collector | RFC 5424, with the same JSON as the text; a message a line over TCP, counted bytes over TLS (RFC 5425) |
| Any HTTP endpoint | `POST` of `{"source":"knock","events":[…]}`; optionally a token in `Authorization`, and `X-Knock-Signature: sha256=<HMAC of the body>` with a shared secret. Redirects are not followed |
| A file | One event a line |

Keys are in `streams.json` in the device's directory, which only root reads. On the command line
a key is typed without being shown, never given as an argument. In the dashboard it is typed
into a window of the system, passed to the administrator's side in a file that only the user
reads and that is deleted at once, and never reaches the page. A key goes to its destination
and nowhere else, never to a knock server. Sending without encryption is refused for any
address that is not on this computer or a private network, unless `--plain` says so. Status
shows where events go, without keys; of an HTTP endpoint it shows only the host, since the rest
of such an address is often a token, and the dashboard hands that address over in a file too.
What a destination answers is shown with this device's keys cut out of it.

A test event is sent before a destination is saved; if it does not arrive, nothing is added.

The filter remembers a hundred kinds of refused traffic between two looks, ten seconds apart, so
a scan of a thousand ports is reported as about a hundred refusals.

Not done: the formats were tested against local stand-ins that check what each service's
documentation asks for, not against Datadog, Elasticsearch or Wazuh themselves. No ready-made
Wazuh decoder or rules, no Datadog pipeline, no Elasticsearch index template. Messages for
people, to a chat or a mailbox, are what workflows send (next section). An admin's computer does
not send "a device waits to be let in"; a device does not know.

## Workflows

A workflow says: when this happens, and only if, do these. It is built in the dashboard under
Workflows by dragging blocks into three places, When, Only if and Then; `knk workflows` does
the same from a file.

**A workflow cannot change the network.** It can do two things. It can tell: send a message to
a chat, a web address or a mailbox. And it can prepare: leave a change for one device (remove it,
let it stay longer, put it in a group or take it out of one) as a note for an admin. The note
changes nothing. An admin opens it in the dashboard, sees why it was prepared and what it would
change, and signs it with the admin key as any other change, or dismisses it. A workflow holds no
admin key and none is ever given to one, so the rule that only an admin's signature changes the
network holds with workflows as it did without. Under the two-person rule a prepared change that
one admin signs still waits for a second.

**A device runs them, not the server.** Like log destinations, workflows belong to a device that
runs `knk up`. They act on the same events: changes after this device verified them, what its
own filter refused, alarms, and devices coming and going, plus one a clock makes ("a device
expires within N days"). A server that was taken over cannot start a workflow, stop one, alter a
message or learn where messages go. It can withhold a change from the device, which delays the
workflow as it delays everything else; the alarm for that is itself something a workflow can
start on.

What starts one:

| When | It is |
|---|---|
| A device is added, or removed | the signed change |
| A device expires soon | a number of days before its end date; once for each device and date |
| Rules, groups or networks change | a change to the rules, a device's groups or a network behind a device |
| Who runs the network changes | admins, the two-person rule, how people sign in, the list of servers |
| A change waits for a second admin | a proposal under the two-person rule |
| Anything is signed | every change |
| This device refuses a connection | inbound traffic that no rule allows |
| The server may be hiding or forging | the alarms of the previous section, without the all-clear ones |
| A device connects, or stops answering | as this device sees it |
| A network moves to another device | one of several devices that lead to it stopped answering, or came back |

Conditions narrow it: the device's name, one of its groups, who signed, or words in the text,
each as "is" or "is not". All must hold. Conditions about a device, and prepared changes, need a
start that names a device; the builder and the command refuse the others before anything is
saved. "At most once every N minutes" holds back repeats: what happens sooner is counted and
shown, not acted on, except a device about to expire, which is told when the pause is over. A
workflow acts on what happens after it was made or switched on again, never on the history: the
device notes the place in the log where it first saw the workflow, and looks at nothing before
it. Under the two-person rule a change counts as what it is when the second admin approves it,
so "a device is removed" starts on the approval and not on the proposal.

Channels are named, and a workflow names a channel. The channel holds what is secret: a chat's
incoming-webhook address (Slack's format, which Mattermost and Rocket.Chat also take), a web
address with an optional token for `Authorization` and an optional shared secret for
`X-Knock-Signature: sha256=<HMAC of the body>`, or a mail server with an account. Mail goes over
SMTP with STARTTLS or over implicit TLS, and is refused without encryption to any server that is
not on this computer or a private network, unless the channel says `--plain`. The same holds for
web addresses. A web address gets `{"source":"knock","flow":…,"text":…,"event":{…}}`. A message
says what happened in knock's words, or in the workflow's own with `{device}`, `{by}`,
`{network}`, `{time}` and `{text}` filled in. In a chat and in a mail it ends with which device
says so and which workflow; a web address gets those as fields. In a chat, what comes from an
event is written so that it cannot become a link or a call to everybody: some of it, such as
what a server answered, was written by another computer. The workflow's own words are sent as
they are.

Secrets are handled as for log destinations. `workflows.json` in the device's directory holds
them and only root reads it. On the command line an address or password is typed without being
shown, never given as an argument. In the dashboard it is typed into a window of the system and
passed to the administrator's side in a file that only the user reads and that is deleted at
once. The page gets a channel's name, its kind, and where it leads without the secret part (for
a chat only the host), and sends workflows that name channels. Saving, switching one off,
trying one and removing one go through the administrator's password window, since these are
settings of the computer; what the page sends is checked before that window opens, so nobody is
asked for a password for something that would be refused. A test message is sent before a
channel is saved, and Try runs one workflow once with a made-up event: its message says that it
is a test, and it prepares nothing.

Delivery: each channel is sent to on its own, so one that does not answer holds up only its own
messages. When a channel does not answer, everything that waits for it is tried again together
after a growing pause, up to six times, and then given up and shown as such; a message that a
channel refuses for good is given up at once. If more than 500 messages wait, the oldest go, an
alarm last, and the count is shown. What went wrong is said without the channel's address, key
or password, also when the other side repeats one in its answer. What was looked at is written
down before anything is sent, so a device that is stopped while sending does not act on the same
change again; messages that wait are kept in memory and lost on a restart. Counts, what was
already told about an expiry, and prepared changes are saved. A prepared change is not prepared
twice, and goes by itself when the change was made by anyone, when its device has left, or after
30 days; a device that has expired is still there, and its renewal waits. Dismissing hides a
prepared change on this computer. If its reason comes back a day or more later, it is prepared
again as a new one. A device that is removed tells so before it stops.

Not done: tested against local stand-ins for a chat, a web address and a mail server, not
against Slack or a real mail provider. No Microsoft Teams or Telegram format. No "a device
waits to be let in" (the waiting list is the server's word, which nothing here acts on). No
schedule other than expiry, no step that waits, no branching. A workflow sees what its own
device sees: refusals and connections of other devices need a workflow there. No assistant that
writes workflows from a sentence; whatever one would write would be these same blocks, checked
and saved the same way.

## Windows

A Windows device does what a macOS one does: it joins, connects, enforces the signed rules,
reaches the others by name, asks the signed DNS servers for their domains, runs the dashboard
and the admin commands, sends events to a log system, and can start with the computer. It is not
a router or an exit and does not use an exit.

- **The adapter** is Wintun, the driver the WireGuard project publishes. Its file is built into
  `knk.exe`, unchanged, for both kinds of processor, and a test compares it with the published
  checksum. Wintun is loaded from the folder of the program and from nowhere else, so `knk up`
  writes the file there first. Addresses and routes are set through the IP helper API.
- **DNS** for a domain is one rule of Windows' name resolution policy per domain, marked as
  knock's own and taken back when knock stops. A domain that already has a rule from something
  else keeps it, and knock reports that it left the domain alone. As on macOS, the servers for every other name are
  not used.
- **The firewall.** Windows counts the adapter as a public network and would drop what other
  devices send. knock has already refused, before Windows sees a packet, everything the signed
  rules do not allow, so one firewall rule lets in what arrives on the knock adapter and nothing
  else. A second rule lets UDP reach the program on the other adapters, which is how another
  device's first packet arrives; WireGuard answers nothing to a sender it does not know. Both
  are removed when knock stops, and by `knk service remove`.
- **Who may read what.** Windows has no file modes: a new folder takes the permissions of the
  folder around it, and the one for program data lets every user read. The folder with a
  device's keys (`C:\ProgramData\knock-knock`) therefore gets permissions of its own, for the
  system and the administrators only. It is made with them, so it is at no time open, and they
  are set again by every command that runs as administrator. Any user may make folders in
  program data, so a folder that belongs to someone who is not an administrator, or a link in
  its place, is refused rather than used. Windows does not tell a program which user is at the other end of a socket,
  so the status socket sits in a folder of its own that lets in, besides the administrators,
  the user who enrolled the device. That user can read and write the socket, and cannot replace it.
- **The administrator.** There is no `sudo`. The dashboard asks Windows for an administrator
  (the UAC window), which starts `knk.exe` again with those rights. Windows passes nothing of
  what such a program prints back to the one that started it, so the reason for a failure
  comes back in a file in a folder that the dashboard made for it. The UAC window names the
  program and has no place to say why it asks.
- **The service** runs as the system from `C:\Program Files\knock-knock`, which only
  administrators can change, and Windows starts it again five seconds after it stops. It
  writes what it says to `knock.log` in the device's folder.
- **Secrets** are typed into a window that Windows draws, as on the other systems. Links and
  keys reach the administrator's side in files, never as arguments.

Known limits on Windows: a knock that is stopped the hard way (its process killed, or the
computer switched off) leaves its DNS and firewall rules until it next starts or the service is
removed; and a dashboard that was itself started as administrator cannot hand over a key for a
log system, as on the other systems when it runs as root (`knk logs add` in that terminal
does).

Not done on Windows: the knk.exe file is not signed by a publisher, so Windows warns when a
downloaded copy is first run; there is no installer and no tray icon; and nothing here has
been tried on a real PC with a person at it yet, only on GitHub's Windows machines.

## Phones

A phone is a device like any other. The app is a thin shell around the same Go code: it verifies
the signed log, enforces the rules and chooses paths exactly as a computer does. `mobile/` is what
the app calls (join, start, status, stop), built into a library with gomobile. What differs is in
`internal/phone`, because a phone hands an app one tunnel and nothing else: no routing table, no
hosts file, and on Android no DNS settings per domain. Android has an app in `android/` and the
iPhone one in `ios/`, on the same two packages. What follows holds for both; what differs on an
iPhone comes after.

- **The app builds the tunnel.** The device says what must lead into it: its own address, the
  network's range, and each network behind a device that a rule lets it use. When that changes, the
  app builds the tunnel again and the device moves to it. A packet that arrives in that moment is
  lost. Nothing else on the phone goes through the tunnel.
- **Names are answered inside the tunnel.** There is no hosts file to write. The tunnel names one DNS
  server, at an address no network uses for a machine (`198.18.53.53`, or `192.0.2.53` if the
  network's own range covers the first). Questions sent there never reach WireGuard: the device
  answers them. It knows the other devices' names itself, sends names in a signed zone to that zone's
  servers, and passes every other question to the servers the phone would ask without knock, which
  the app reports whenever the phone changes network. Only this device's own questions are answered.
- **Only UDP, and only answers that fit.** Nothing here answers DNS over TCP, so an answer longer
  than a packet comes back marked as cut short. With Android's "Private DNS" set to a provider's name,
  Android asks that provider directly and the other devices' names do not work; their addresses do.
- **What the app tells the device,** because Go cannot ask Android: the phone's addresses, its DNS
  servers, and the Android version, which goes into the device's signed announcement as `android`.
- **Keys** are in the app's private storage, which other apps cannot read, and are excluded from
  backups and from the move to a new phone. They are not held in the phone's hardware keystore yet.
- **Joining** takes a link: scanned as a QR code, tapped anywhere on the phone, or pasted. The
  dashboard draws the code wherever it shows a link, and `knk invite --qr` and `knk link --qr`
  draw it in a terminal; the squares are made on the admin's computer by knock itself. The app reads
  the camera's pictures on the phone and keeps none, and it asks for the camera only when Scan a code
  is chosen. The app shows where the link leads before it is used. Without an invite the phone shows its code and waits for an admin. Where the
  network has people sign in, the person can do that meanwhile, and the admin then sees who asks.
- **Leaving** deletes the keys on the phone. The network still lists the device until an admin
  removes it, since only an admin's signature can.
- A phone is not a router or an exit and does not use an exit. Networks behind a device are IPv4.

Tested: the Go side by `go test` on every system (a phone and a computer join a test network,
reach each other, and the name is answered in the tunnel), and the app in an Android 17 emulator
against a server and a Linux device in containers: joining by invite and by approval, traffic both
ways over a direct path, names, a rule change taking effect, leaving, and removal by an admin.
Scanning was tested there too, with the emulator's camera looking at a code on a wall of its
made-up room: once a code from `knk invite --qr`, once a screenshot of the code in the dashboard.
Not tested: any real phone or its camera, mobile data, moving between networks, "Always-on VPN",
battery use. Not built yet: a notification.

### On an iPhone

The app in `ios/` has the same screens and wording as the Android one, in SwiftUI. What the system
makes different:

- **Two programs.** An iPhone runs a VPN in an extension, a second program that the system starts
  and stops and that may use about 50 MB. The device (the Go code) runs there. The app joins,
  shows, and asks the system to start or stop the extension; it asks the extension how the device
  is doing over the system's own channel between the two. Both are built around the same library.
- **One folder for both.** The keys and the copy of the log are in the folder the two share (an
  app group). The phone joins in a folder of the app's own and the result is moved there, because
  joining holds a lock while it waits for an admin, and the system ends an app that goes to sleep
  with a lock in a shared folder. The folder is left out of backups. If the wait is cut off because
  the person opened another app to send the code, joining starts again by itself with the same
  link and carries on.
- **The system keeps the tunnel.** It does not hand the extension the tunnel's file, as Android
  does. The file is among the extension's open files, and the Go code finds it by asking each what
  it is; only a tunnel answers. It works with a second handle and leaves the system's alone.
- **DNS by domain.** An iPhone can be told to send DNS only the questions for some domains. So
  only names of the network, and of domains with signed servers, come to the device; the phone
  asks its own servers for everything else, and the app reports none. When the signed domains
  change, the tunnel is built again, but not while the connection is being turned off. Signed
  servers for every name are for devices that use an exit, which a phone does not.
- **The extension's own traffic stays out of its tunnel.** An iPhone arranges that, so that a
  tunnel's packets do not go round in a circle. A question for a signed DNS server that is a
  device of the network, or behind one, has to go in, so its socket is tied to the tunnel's
  interface. Questions for any other server are left alone.
- **The reason a connection ended** by itself (the device was removed, or could not start) is left
  in a small file in the shared folder, and the app shows it when it is next opened.
- **A join that was given up** leaves that network's keys behind. A link to another network
  clears them away, since nobody can delete a folder on a phone; a link to the same network
  carries on with the same code. This holds on Android too.
- A `knock://` link that is tapped opens the app, which shows it and uses it only when the person
  says so. The camera is asked for only when Scan a code is chosen.

Tested: in an iPhone simulator (iOS 27), against a server on the same computer, by tests that work
the screens: a link is read before it is used, joining by invite, a second link refused while in a
network, waiting with a code and being approved by an admin, stopping the wait, leaving. The
connected screen was looked at with a made-up network, since a simulator has no VPN. The app also
builds for a real iPhone. **Not tested: anything in the extension.** The tunnel, finding its file,
DNS by domain and whether short names such as `nas` work with it, tying a question to the tunnel,
the status channel, the memory limit and the VPN permission have never run. Nor has the camera,
which a simulator lacks. Not built: a privacy manifest and what else the App Store
asks for, a widget or a shortcut to connect, "Connect On Demand".

## Local security

`knk up` runs as root. Its Unix socket checks the caller's UID through kernel peer
credentials, accepts only root and the user who enrolled the device, and only returns status.
It reads no input, so local users cannot re-enroll or reconfigure the device through it.

**Who an address is.** `knk whois <address or name>` answers from that status: the device, who
signed in on it, its groups, its key, when it expires, and what it may open here. An address in a
network behind a device is named as that, since machines there have no keys. A program that lets
people in by their knock address can ask (`--json`; the command fails for an address nobody has).
The answer is what the admins signed, and it holds for what comes through the tunnel, where
WireGuard ties each address to its device's key and the filter drops a packet under any other.

**A packet that comes another way can claim any address.** Something on the local network can send
this computer a packet that says it is from a knock address. knock is not fooled, since it sees
only the tunnel, but a program that listens on every address and goes by the sender's is. It
should listen on the device's knock address only. On Linux the system can also refuse such
packets (a strict reverse path filter); many systems come with a loose one, and `knk doctor`
says so, names the interfaces and gives the command. knock does not change that setting or drop
those packets itself yet.

## Roadmap

1. Signed enrollment and direct connections (done)
2. NAT traversal, encrypted relay (done)
3. Signed policies, deny by default, reachability explanations (done)
4. Private names, networks behind devices, exits, signed DNS servers (done)
5. Dashboard, OIDC sign-in (done)
6. Three-server clusters (done)

Built since, each with a section of its own above: checks and requirements, guests, several admins
and the two-person rule, things that end by themselves, the canvas, events to a log system,
workflows, Windows, the phone apps, several devices for one network, and a device as a relay.

Also needed before production use: restoring a server from the admin's copy of the log,
hardware protection for the admin key, WireGuard key rotation, relay bandwidth limits per device,
a relay that carries only between devices a rule connects, and an independent security review.
