# knock-knock design

A self-hosted, WireGuard-based mesh where **the control server is not trusted**.
It stores and forwards; it cannot add a device, change an address or alter a rule,
because every device independently verifies admin signatures.

## Scope

- One organization per install, up to about 500 devices.
- Linux and macOS clients, Linux server. Go throughout.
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
| `sign_in` | admin | Sets the identity provider people can sign in with, or none. |
| `servers` | admin | Replaces the list of control servers: addresses and keys. |

Verifiers fail closed: an unknown entry type or field stops the log advancing.
Signed bytes are transmitted verbatim, so there is no canonicalization step, and
every signature has its own domain-separation prefix. If the admin's signature shows that an unknown
entry is genuine, the device says that it needs an update.

### Joining

- **Invite link** contains the invite private key. The device signs its own `device`
  entry with it. The link is a secret; the default is one use within 24 hours.
- **Join link** is not secret. The device shows an 80-bit fingerprint, and the admin runs
  `knock approve <fingerprint>`. The fingerprint covers the device's keys and name, so a
  server that swaps the request cannot get it approved.
- **Signing in** can replace comparing the fingerprint; see below.

### What a compromised server can do

| Attack | Result |
|---|---|
| Add a device, change a key or IP | Rejected: no valid signature |
| Rewrite or roll back history | Rejected: devices store the log and only extend it |
| Send a device to a false endpoint | Announcements are signed; WireGuard authenticates the peer anyway |
| **Withhold new entries** (hide a revocation) | **Not prevented.** Detected when a peer's signed announcement shows a newer log than the server supplied. A server that also withholds announcements avoids detection. |
| **Show devices different histories** | Possible only with two valid entries for the same position: an admin entry the server reported as failed, or an invite key it holds. Announcements carry the log's hash, so devices warn when histories differ, with the same withholding limit. |
| **Read metadata** | **Not prevented.** It sees names, overlay IPs, endpoints and timing, never traffic or private keys |
| **Refuse service** | **Not prevented.** Devices keep working from saved state |

One narrow case: someone who holds an *expired, unused* invite **and** controls the server
can backdate its use, if no later entry is in the log. Revoking the invite closes this for
every device that receives the revocation.

## Dashboard

`knock dashboard` serves a page from the admin's own computer. A page served by the control server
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
- The dashboard and other commands can run at once. The saved log only ever grows, so a server
  cannot use one of them to make this computer forget a removed device.

Someone who can run programs as the admin's user can read the admin key anyway; the dashboard does
not protect against that.

## Signing in

People can sign in with an OpenID Connect provider when adding a device through a join link. This
shows the admin a verified email address, which is recorded as the device's owner.

The server is not trusted with any of it:

1. The join link names the exact log entry with the provider's address, so the server cannot
   give a new device another provider. After `knock sign-in set`, make new links. An older link still
   works with the code, but names the old provider, so a hostile server can still send people there;
   the admin's computer accepts only the current one.
2. The device signs in directly with the provider (authorization code with PKCE). The answer returns
   to a port on the same device, so a link sent to someone else gains its sender nothing.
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
  the same reason a removed server must run until `knock server list` no longer shows it, unless it is lost.
- **An unclear answer is resolved, not repeated.** If a server fails while a change is submitted, the same
  signed entry is sent again. It cannot be added twice, and no second one is signed in its place.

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
have it notice that the server has fewer entries than they do. The admin's computer has a copy of the log
too, but there is no command yet to restore a server from it. Delete the data of the other old servers before
adding them again.

Do not restore a single server from an old backup: it would have forgotten changes that it promised to
keep, and the network could lose them. Remove it, delete its data and add it as a new one instead.

Updating: a server that meets an entry from a newer version stops and says so, because it could not follow
the network. Update the servers one at a time, then the admin's computer.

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

1. **Relay first.** Packets start through the relay at once, so there is no wait for NAT
   traversal. The relay shares the server's TLS port and works where UDP is blocked.
2. **Direct when possible.** Both devices probe each other's addresses at the same moment, which
   opens most NATs. Addresses come from local interfaces, `--endpoint`, STUN (UDP, same port
   number as the server) and probes that arrive from unexpected addresses.
3. **Trust a path only with proof.** Answering probes is not enough, because a firewall or an
   attacker can pass probes and drop WireGuard. Each device returns receipts, hashes of the
   encrypted packets that arrived intact on that path. Until receipts match what was sent,
   packets also go through the relay. A path that answers probes but drops traffic for
   6 seconds is not used for a minute, then longer each time.
4. **Fall back when a path fails.** Active direct paths are tested every second. After 2.5
   seconds without an answer packets also go through the relay; after 6 the path is dropped.
   A network change or waking from sleep triggers all of this immediately.

If both devices are behind NATs that pick a random port per destination, they stay on the relay.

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
- **Changes are shown first.** `knock policy check` and `apply` list what each device gains and
  loses. `knock explain laptop nas tcp/22` names the rule that allows something.

Rules are one-way. Replies are recognized as follows:

| Protocol | A reply is |
|---|---|
| TCP | Any packet of a connection the other side was allowed to open. After a restart, connections already in progress are recognized again from the rules, but refused if they might be ones whose access was withdrawn in the last 7 days. A peer could send a stray packet this way but cannot open a connection. |
| UDP, ping | A packet matching one the receiver sent in the last 3 minutes (UDP) or 30 seconds (ping) |
| Others | Not recognized. They need `any` in both directions. |

Every device receives the whole log, so it can see all device names, groups and rules.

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
- **Old rules do not return unseen.** Rules that name a removed route stay in the policy. `knock
  policy show` lists them as comments, and `knock route add` shows what they would allow and asks.
- **Hosts see the router's address,** not the device's, so they need no setup. Their own logs cannot
  tell devices apart.

A device leaves a route unused, and `knock status` says why, if it is on that network itself, if
another route to the same network exists, or if the route contains the control server or the DNS
server needed to find it. It checks again every 30 seconds and when the network changes. It also never
sends the tunnel to a peer address that a route leads into the tunnel.

Limits: IPv4 only. Two networks that use the same addresses cannot both be routed. A device whose
own network uses the same range as a route cannot use that route, which is common with
`192.168.1.0/24`. Forwarding uses iptables; other firewalls, such as firewalld, may need to be told to
allow it. A policy for a device does not restrict its address inside a routed network, so allowing a
whole network also allows the devices on it. The same applies to the router's own address there.

## Local security

`knock up` runs as root. Its Unix socket checks the caller's UID through kernel peer
credentials, accepts only root and the user who enrolled the device, and only returns status.
It reads no input, so local users cannot re-enroll or reconfigure the device through it.

## Roadmap

1. Signed enrollment and direct connections (done)
2. NAT traversal, encrypted relay (done)
3. Signed policies, deny by default, reachability explanations (done)
4. Private names, networks behind devices (done)
5. Dashboard, OIDC sign-in (done)
6. Three-server clusters (done)

Also needed before production use: never signing two entries for one log position when a
command gives up or is interrupted, restoring a server from the admin's copy of the log, passphrase or hardware protection for the admin key,
adding and removing admin keys, WireGuard key rotation,
relay bandwidth limits per device, and an independent security review.
