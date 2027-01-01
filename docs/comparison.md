# knock-knock next to NetBird

NetBird is the closest product to this one. This page lists what it offers, where knock-knock
stands, and what to build next. Nothing here is taken from NetBird's code or design; the features
are compared, and each one we add has to fit our own rule: **the server is never trusted**.

Checked against NetBird's public documentation and release notes on 28 December 2026 (NetBird 0.86,
dashboard 2.104), and again in part on 31 December. By NetBird's own
[table](https://docs.netbird.io/about-netbird/self-hosted-vs-cloud), its free self-hosted edition has no
peer approval, no high availability, no provisioning from a directory (SCIM), no traffic events and no
event streaming; those come with a paid license or its cloud. They are compared here all the same. Here,
approval, three servers and events to a log system are part of the one version there is.

## Where knock-knock is already ahead

| | NetBird | knock-knock |
|---|---|---|
| Who decides membership and rules | The management server. Whoever controls it controls the network. | Admin signatures that every device checks. A compromised server cannot add a device, move an address or change a rule. |
| Audit trail | A list of events kept in the server's database | The signed, hash-chained log itself. The dashboard rebuilds Activity from signatures it checked, so a line cannot be added, altered or dropped unnoticed. |
| Dashboard | Served by the server | Runs on the admin's computer, because a page from the server could steal the admin key |
| Rule changes | Applied when saved. A draft mode (beta) collects changes and shows the requests it will send, not who gains or loses access | Previewed first: who gains and who loses what. Only exactly what was previewed can be applied. |
| "Why can A reach B?" | A graph of who reaches what through which policy, and an assistant in the hosted product | `knk explain`, the Why button, and Test a connection name the rule, from the same computation the devices enforce |
| "Who could reach B last month?" | The event list says what was changed | Rewind replays the signed log on the admin's computer and draws who could open what after any change, also for connections blocked since |
| Secrets while setting up | Setup keys and tokens are shown and pasted in the browser | A claim link, a recovery key or a passphrase is typed into a window of the operating system and never reaches the page |
| Default | A new account starts with a policy that allows everything | Nothing is allowed until a signed rule allows it |
| A server that hides a change | Not detectable | Devices compare signed log positions and warn |
| Direct paths | Trusted once ICE connects | Trusted only after receipts prove that real traffic arrives |
| DNS | Takes over the resolver, with servers the management server chooses | Device names are hosts entries, so a crash cannot leave a device without internet names. DNS servers are optional and signed, so no server can swap them |
| Access that ends | Peers added by signing in must log in again after a set time (24 hours by default), decided by the server; those added with a setup key do not | Devices expire and rules end at a signed time that every device checks with its own clock, also with the server down |
| Admins | Roles enforced by the management server | Roles in the signed log, enforced by every device. Activity names the key that signed each change. |
| Sensitive changes | One admin, or anyone who controls the server | Optional two-person rule: devices refuse the change unless two different admins signed |
| Losing a server | Devices keep running; managing needs the server back | Three servers, any one may fail, and the admin decides who is a server by signature |

## The dashboard

| NetBird has | knock-knock |
|---|---|
| Peers list with search and filters | Devices, with search, online filter and a detail panel: keys, announced addresses, connections in and out, history |
| Policies table: sources, direction, destinations, ports and a switch | Rules as a table: who, an arrow, where, what and a switch. A switch changes the draft only; the change is previewed with who gains and loses what, then signed. A rule that is off is kept in the signed rules |
| A card for a peer: status, user, MFA, what it can reach, how it is connected | A card for a device on the map and in the rules: status, owner, groups, what it can open, what opens it, and the path from this computer. No MFA line: signing in proves an address, see "Signing in" in the design |
| – | The map is a network diagram: a frame for each group, the server apart in its cloud, an arrow for each allowed connection |
| Groups page | Groups: members, the rules that use each group, groups that open nothing |
| Access control editor | Rules built as a sentence (who can open what on where, until when) or typed as text, with a preview of every change |
| Network map (Control Center) | Access map and grid, both from the same computation the devices enforce |
| Setup keys page | Invites |
| Networks and routes pages | Networks |
| Activity page | Activity, with search, filter and export |
| Settings | Settings, Servers |
| Sorting, paging and column choices in every table | Search and filters only. Fine up to a few hundred rows; missing beyond |
| Onboarding steps for a new account, ending in a ping test | A Start page before any network exists (start one, connect this computer, become an admin, take over with a recovery kit, or draw first), a Get started checklist, and step-by-step dialogs for adding a device, network, exit, DNS servers or admin. No ping test yet |
| Add Peer dialog with instructions per system | Add a device: this computer by a button, another by a link it pastes into its own knock, or by commands |
| An on/off switch on each policy | Turn off and Turn on beside each rule, previewed and signed like any change |
| Everything is done in the browser | So is everything here: networks, servers, admins, sign-in, the key's passphrase, the service on this computer. The commands remain |
| – | Overview that lists what needs attention; Find anything (Ctrl K); Test a connection; Rewind |
| – | Canvas: draw devices, groups and rules before a network exists, start from a blueprint, then build it step by step. A plan is a local drawing; whatever becomes real is previewed and signed like any other change |

### NetBird's front page

On 28 December 2026 NetBird's front page showed five uses, each with a mock of its dashboard. Where
knock-knock stands on each:

| NetBird shows | knock-knock |
|---|---|
| **Remote access:** policies by group | Done: rules by device, group, network or exit, with an end date and a switch |
| **Zero trust and identity:** single sign-on, MFA, posture checks | Partly. Signing in names an owner and shows the provider's groups to the admin; with Pocket ID people sign in with a passkey. Requirements cover the system, its version and the knock version. No MFA state of our own, no device management or location checks |
| **Sites and clouds:** routing peers with failover | Yes for networks: up to four devices lead to one network in a signed order, and each device moves to the next by itself within seconds. Not for exits, and no sharing of load |
| **AI security:** a gateway to model providers with budgets | Not planned. A different product |
| **Post-quantum networking:** ML-KEM, one setting | Not built. See row 15 below |
| **Logging:** Datadog, Elastic, Wazuh, generic HTTP | Done, and sent by a device that verified the events instead of by the server: those four, plus syslog and a file. Checked against stand-ins built from each service's documentation, not against the services |
| **Every platform:** Linux, Windows, macOS, iOS, Android | Linux and macOS. Windows and Android are built and being tested; the iPhone app is built and has not connected yet (row 3) |

## What NetBird has that knock-knock lacks

Ordered by how much it matters to people running a network. "Fits" says how it can be done
without trusting the server.

| # | Feature | Fits how |
|---|---|---|
| 1 | ~~Exit nodes~~ **Done** on Linux: `knk exit add`, `--exit-node`, `--use-exit`. Still missing: macOS as a client, IPv6 through the exit, choosing an exit without a restart, several devices behind one exit with failover (NetBird 0.86), and keeping an exit's users off its own local network | An exit needs a rule, the exit's consent and the user's. A rule for it never opens private networks. |
| 2 | ~~Devices that expire and must be approved again~~ **Done.** Still missing: ephemeral devices that vanish when offline, and expiry after a time without activity | Both depend on who is online, which only announcements show and a server can hide. An admin's computer could sign the removal. |
| 3 | **Windows, Android and iOS clients**, and a desktop tray app | **Windows, Android and iPhone apps are built.** Windows has run on a test machine with no person at it, Android in an emulator; neither on a real device yet. The iPhone app joins and leaves a network in a simulator, and its tunnel has never run, which takes a real iPhone. Still missing: Android TV, a tray app, an installer and signed releases. The phone app is the same Go code behind a thin shell. |
| 4 | **Posture checks**: OS version, client version, location, running processes, certificates | **Partly done.** A `require` line in the rules asks for a system, a least version of it and a least version of knock; each device signs what it runs and the others refuse one that falls short. It is the device's own word, and the docs say so. Not done: location, running processes, a certificate held in hardware. |
| 5 | ~~DNS: split DNS for company domains~~ **Done:** `knk dns set`. Still missing: servers per group, custom records, systemd-resolved | Signed entries, so a server cannot swap the resolver. Device names stay in the hosts file. |
| 6 | ~~Several admins with roles~~ **Done** (owner, manager, enroller). Still missing: service accounts and an API | An API is a second local program that holds a limited key, for example an enroller's. |
| 7 | ~~**Routes with failover** (several routers for one network)~~ **Done:** `knk route add office 192.168.1.0/24 nas bak`, `knk route through`, "Add a second" on the page. Still missing: **domain routes** | One signed route names its devices in an order; each device picks the first it can reach and that says it forwards. |
| 8 | **SSH built in**, with access tied to policy, people mapped to local users, and port forwarding | Host keys in the signed log remove the trust-on-first-use prompt. No server-side recording. |
| 9 | **Kernel WireGuard** on Linux | Already listed as a later optimization. |
| 10 | **IPv6** inside the network and for routes | Address range in genesis is IPv4 only today. |
| 11 | **Traffic events and flow logs**; ~~streaming events to a SIEM~~ **Streaming done:** `knk logs add` sends signed changes, refused traffic, alarms and connections from a device to Datadog, Elasticsearch, Wazuh, syslog, an HTTP endpoint or a file. Not tested against the real services. Still missing: flow logs of allowed traffic | The device that verified an event sends it, so the server cannot leave one out unnoticed or make one up. Flow summaries could be signed and uploaded, encrypted to the admin key so the server stores what it cannot read. |
| 12 | **Identity provider sync** (SCIM): groups from the directory, removal when a person leaves | **A first part is done:** when someone signs in, the provider's groups for them are shown to the admin who lets the device in, to press or leave (tested with a real Pocket ID). Nothing follows the directory afterwards. The rest runs on the admin's computer and signs group changes. Automatic removal means a key that is online somewhere; it needs the limited keys of item 6. |
| 13 | **Lazy connections** for very large networks | Connect on first packet. Matters above our present 500-device scope. |
| 14 | **Reverse proxy** for publishing a service to the internet; Kubernetes operator; Terraform provider; MDM and EDR integrations | Each is a separate program. None changes the trust model. |
| 15 | **Post-quantum key exchange.** Rosenpass is deprecated there; 0.85 has a built-in hybrid of X25519 and ML-KEM-1024, experimental and off by default. Tailscale has had ML-KEM-768 between devices that run 1.106 or later since 2 December 2026 | A preshared key per pair, rotated by a PQ exchange between the two devices. |
| 16 | **Metrics endpoint** on the client | Small. Local only. |
| 17 | **Reach a device from a browser** with no client installed (SSH, RDP, VNC in a browser tab) | Hard to do honestly: something has to end the tunnel for the browser. It could be the admin's own dashboard, never the server. |
| 18 | **Clients update themselves** (latest or a pinned version, optionally forced), and admins can ask a device for a **debug bundle** from the dashboard | Updates need a release key that is not the server's. Remote jobs are a large new power; leave out. |
| 19 | **People, not only devices:** approving users, removing a person's devices when they leave the directory, signing in again after a set time, a second factor, notifications by email | We have owners by sign-in and expiry, and **one action that removes every device a person signed in with**. Missing: doing that automatically (12), and notifications (30). |
| 20 | **More DNS:** own records and zones, extra names for a device, names for things behind a router | Signed records in the log. Small next to what exists. |
| 21 | **Exits chosen in the app,** and applied to a group automatically | Choosing without a restart is listed under 1. Automatic use contradicts "the user consents", so offer it as a default the user can see and refuse. |
| 22 | **Draft mode:** try a policy change on the map before it is live | **Done on the canvas:** rules that are drawn and not signed are shown as such, next to the ones in effect, and the canvas says what each device could then open. The table preview still comes before signing. |
| 23 | ~~Disable a rule without deleting it~~ **Done:** `off allow …` in the rules text, and Turn off beside each rule. | A rule that is off is in the signed policy and opens nothing. A device from before 0.2 stops at such a policy, so the preview names the devices that would. |
| 24 | **Device list details:** operating system, client version, last seen, where it connects from, sorting and paging | **Done, except paging.** System, its version and the knock version are in the signed announcement and on the Devices page, and every column sorts. |
| 25 | **Runs on routers and NAS boxes** (OpenWrt, pfSense, OPNsense, MikroTik, Synology, TrueNAS, Unraid), in Docker, on TV boxes | Packaging. A static Linux binary covers several already; none is tested. |
| 26 | **Several networks on one device** (profiles), and blocking all inbound connections on a device | Profiles: a state directory per network. Blocking inbound: a local flag the device enforces over any rule. Both small. |
| 27 | **Operating it:** backup and restore, monitoring dashboards, Helm and Ansible | Backup is the admin's copy of the log, which we have but cannot restore from yet (H). |
| 28 | **An AI gateway** (models, usage limits, guardrails), an assistant, and an MCP server | A different product. Not planned. |
| 29 | **A read-only role** (auditor), and one that may change networking only | A fourth role in the signed log that may sign nothing. Reading needs no key at all here: `knk dashboard` on a computer with a copy of the log could show everything and change nothing. |
| 30 | **Notifications to a webhook or to Slack** (a device waits, a router is down) | **Done, as workflows:** a device tells a chat (Slack's webhook format), a web address or a mailbox when a device joins or leaves, is about to expire, knocks where it may not, when access or admins change, or when a server looks dishonest. The same workflow can prepare a change for an admin to sign. Built by dragging blocks in the dashboard, or `knk workflows`. Missing: "a device waits", which only the server claims, and Teams. Tested against stand-ins. The device tells, never the server. |
| 31 | **Choosing among several routers:** ~~by an order~~ **done** with item 7. Still missing: direct before relayed, then by latency; and a router that keeps source addresses | The order is an admin's and is signed; a device does not reorder it by what it measures. |
| 32 | **Turning managed DNS off** for a group or one device | A local flag, like blocking inbound in item 26. |
| 33 | **Locked settings and enrolment through device management** (MDM) | Packaging, once there are releases (C). |
| 34 | **A local API of the client** for other programs, and a client that needs no root | The status socket exists; it is not documented as an interface. Rootless: wireguard-go with a userspace network stack. |
| 35 | **Copying a rule** as the start of a new one | A button. Small. |
| 36 | **The desktop app in several languages** and a light theme | The dashboard has light and dark. No translations. |
| 37 | **Many tenants for a service provider** | Not planned: every network here has its own keys by design. |

## What is missing before anyone else can use it

These are not features. They are what stands between the code and a person who wants to try it,
and most of them are smaller than any item above. Checked against the repository in December 2026.

| # | Gap | What it takes |
|---|---|---|
| A | ~~No license.~~ | **Done:** MIT. |
| B | ~~The repository is private.~~ | **Done:** public. |
| C | **No releases.** The programs are built with Go: `go build` in a copy of the repository, or `go install` with its address. | **The way to make them is built:** a tag becomes a draft on GitHub, and the computer with the release key builds the same again, compares, signs and publishes ([releasing.md](releasing.md)). Still missing: the release keys, and the first release. |
| D | **No install path.** No package and no container image for the server. | **Partly done:** `knk service install`, or Connect in the dashboard, keeps `knk up` running under systemd or launchd, and the dashboard can put a shortcut on the desktop. Packages for Debian and Fedora and their relatives can be made, with a service for `knock-server`, and a Homebrew formula. Still missing: a release that has them, the tap, a server image. |
| E | **No upgrade story.** A device that meets a newer kind of log entry stops and says "update every device first". | The version is now in the announcement and on the Devices page. The preview now warns before a rule is turned off while a device runs a knock too old to read that. `knk service update` has the service run a newer program, and puts the old one back if it does not work. Still missing: the same warning for every other newer kind of entry. |
| F | **Little documentation beyond the README and the design document.** | **Started:** a zero trust page that says what is covered and what is not, with a setup in ten steps; a guide with a section per task; screenshots in the README. Still missing: a threat model page for reviewers, a troubleshooting page. |
| G | ~~No security policy.~~ | **Done:** [SECURITY.md](../SECURITY.md), and private reports on GitHub. |
| H | **The production list in the design document is open:** ~~two entries for one log position~~ (done for one admin's computer), restoring a server from the admin's log, protecting the admin key, WireGuard key rotation, relay limits, an independent review. | In that order. The first two are correctness, the rest hardening. |
| I | **Thin testing outside Linux.** The macOS client and its service now run on a Mac on every change, but macOS DNS was never run in a test, IPv6 through an exit is blocked but untested, systemd-resolved is unsupported. | A test of DNS on the Mac, and resolved support, since most Linux desktops use it. |
| J | **The dashboard has no automated test in a browser.** It was checked by hand against made-up data. | A headless run against a real `knk dashboard` in the container tests. |
| K | ~~The command's name is taken. No website or logo.~~ | **Done:** the command is `knk`. It was `knock`, which Debian's `knockd` package and Homebrew's `knock` install as well: both are the port-knocking tool. |

## What other projects teach

Surveyed in December 2026 from each project's own documentation: Tailscale, Headscale, ZeroTier,
Nebula, Netmaker, Firezone, Twingate, OpenZiti, Pangolin, innernet, Defguard, EasyTier and
Cloudflare's mesh. Tailscale's Tailnet Lock is the closest thing to our trust model. Its white
paper says its goal is to stop a device being added without a signature; rules, DNS, routes and
removal stay with the control server. Ours signs all of those, and that is what to lead with.

Ideas worth taking, in order. "Server" says whether the idea works without trusting it.

| # | Idea | Seen in | Here today | Server |
|---|---|---|---|---|
| a | **Tests in the policy:** "laptop must reach nas", "guests must not reach nas". A change that breaks one cannot be signed. | Tailscale | **Done.** `check` lines in the signed policy; the admin's program refuses any change that breaks one. Devices do not enforce checks, so they stop mistakes, not a stolen key. | Not trusted |
| b | **A recovery kit at setup:** a second owner key kept offline, printed with the steps to remove a stolen key. | Tailscale (disablement secrets) | **Done.** `knk create` writes one; `knk recover` takes over with it; the dashboard reminds until the file has left the computer. | Not trusted |
| c | **Admin key on a security key or passkey,** device keys in the TPM or Secure Enclave | Tailscale, Defguard | **Partly.** `knk admin lock` puts the key file behind a passphrase. No security key, passkey or TPM yet. | Not trusted |
| d | **Pin the newest entry, not only the first.** Links already carry the network's first entry, so a new device cannot be given another network. They do not carry the latest one, so it can be given an old state. | Our own gap | Half done. | Not trusted |
| e | **Witnesses and gossip of the latest entry,** so that a server that withholds a change is noticed sooner | Our own list; Tailscale names withholding as out of scope | Devices compare positions already. No independent witness. | Detects, cannot force delivery |
| f | **Waiting work first:** devices to approve and proposals to sign at the top of the list, with a badge; sign from a phone by scanning a code | Tailscale | Knocks and proposals show on every page. No signing from a second device. | Not trusted |
| g | **A device list people can query:** owner, groups, expiry, version, last seen; typed filters; filters kept in the address | Tailscale | Search, an online filter, system and knock version, and sorting by any column. No saved filters. | Status is self-reported |
| h | **`knk doctor`:** one command that says why two devices cannot talk: rule, route, relay, clock, DNS | Cloudflare, Tailscale | **Done** for the server, expiry, rules, direction, offline peers, relay and refused traffic. It does not test the clock or DNS, and looks from one device only. | Not trusted |
| i | **Share one device with someone outside,** inbound only, ending by itself | Tailscale | **Done.** `knk share`: a guest under no rule, with one device and some services, that always expires. The guest still sees the other devices' names. | Not trusted |
| j | **Ask for access:** a person requests access, an admin signs a rule that ends in hours | Netmaker | Rules that end exist. No request. | Not trusted |
| k | **Events sent out by a device that checked them,** to a webhook or a log collector | Tailscale, NetBird | **Done.** `knk logs add`, or This computer in the dashboard: Datadog, Elasticsearch, Wazuh, syslog, an HTTP endpoint with a signature, or a file. Each change carries its hash and the name of the device that verified it. Also alarms that neither of them has: a peer with a contradicting history, a server that holds changes back. | Not trusted, while that device is online |
| l | **Signed updates** with a release key apart from the server, and a signed minimum version | Tailscale, NetBird | Missing (also E). | Not trusted |
| m | **Posture as a claim:** system version, disk encryption, in the announcement | Most of them | System, its version and the knock version, required by a line in the rules. No disk encryption. A changed client can lie, and we say so. | Partly |
| n | **Publish a web service,** with TLS ending on the device | Tailscale, Pangolin, NetBird | Missing. Certificates bring another party to trust. | Partly |
| o | **Templates for rules:** "family", "office with guests", "servers only" | ZeroTier | **Done.** Three, each with checks, in the dashboard and `knk policy template`. | Not trusted |

What they are criticised for, and we should avoid: a hosted control plane that must be trusted
(most of them), features held back for paid plans, policy languages that take days to learn, a
certificate authority run by hand (Nebula), and many moving parts (OpenZiti, Netmaker).

The gap none of this closes: every one of them except innernet runs on Windows and on phones.
We have Linux and macOS; Windows and phone apps are built and being tested (row 3).

## Nebula and innernet, looked at closely

Read on 28 December 2026: each project's README and release notes (Nebula 1.12.0, innernet 2.0.0)
and Nebula's example configuration, which documents every setting. Nothing was taken from their
code; what follows are ideas, each built here in our own way or left for later.

**How they differ from us.** Nebula has no control server: an authority that the operator runs by
hand signs each host's name, address and groups into a certificate, and each host enforces firewall
rules from its own configuration file. So a rule changes when files are pushed to hosts, a group
changes when a certificate is issued again, and a host is removed by handing every other host a
block list. innernet is WireGuard with a central server that is trusted completely; access goes by
address ranges, and two ranges may talk once they are "associated". Here one signed log holds the
members, the groups and the rules, every device checks it, and nothing has to be pushed anywhere.

| Idea | Seen in | Here |
|---|---|---|
| **A blocked connection answers at once** instead of leaving the program to time out | Nebula (`reject`, off by default, sent by the receiving host) | **Done, and by the sender's own device,** which has the same rules: nothing goes over the network for it, and a device that may not connect learns nothing new by trying. On by default. |
| **Ask who is behind an address** | Nebula (a local socket that names the host of an overlay address); innernet warns that an address alone is weak proof of who is asking | **Done:** `knk whois`, for people and with `--json` for programs: device, owner, groups, key, expiry, and what it may open here. |
| **An address is never given to a second device** | innernet (devices are disabled, never deleted) | **Done** while any unused address is left. Rules never went by addresses here; this is for the firewalls and logs around knock that do. |
| **Refuse packets that claim a network address but came from elsewhere** | innernet (advice: strict reverse path filter, bind to the interface) | **Half done.** `knk doctor` says when a Linux computer does not check this, and how to make it. Not done: knock dropping such packets itself, and the same on macOS and Windows. |
| **Turn a device off without removing it** | innernet | Already there: set its expiry to now, renew it later. It keeps its name, address and key. A switch for it in the Devices table would be a small addition. |
| **Reconnect with no server** | Nebula (fixed addresses per host), innernet 1.7 (state kept for a start without the server) | Already there: devices keep each other's signed addresses and reconnect while the server is down. `--endpoint` names a fixed address. |
| **Several routers for one network,** with failover and a share of the traffic each | Nebula (a list of gateways with weights) | **Built, without the shares.** One signed route names up to four devices in an order; each device asks them every two seconds whether they forward and uses the first that does. A share of the traffic each is not taken: hosts see the router's address, so one connection must stay with one router. |
| **Any device may relay,** chosen by the operator | Nebula (`am_relay`) | **Built.** An admin signs which devices are relays, so no server can add one, and the device agrees by how it is started (`knk up --relay`). A path through one is proven and given up like a direct path, a direct path always replaces it, and the servers' relay stays as the fallback. A relay that is shut down says so, and nothing is lost. Not taken: relays in a chain, and choosing the nearest. |
| **The authority's key in hardware** | Nebula (PKCS#11, and a key file locked with a passphrase) | Passphrase: done. Hardware: not built (idea c). |
| **A range of addresses for each group,** so that other firewalls can go by it | innernet (its whole model) | **Not built.** A group could have a signed range that its new devices get their addresses from. |
| **Say which addresses a device offers and accepts** for direct paths: not the ones of containers, only these networks, these first | Nebula (`local_allow_list`, `remote_allow_list`, `preferred_ranges`) | **Not built.** Small. Tunnels are left out by name on phones only. |
| **A rule that needs several groups at once** | Nebula (`groups`) | **Not built.** Small: `allow @ops+@oncall -> db`. |
| **Numbers for a monitoring system** | Nebula (Prometheus, Graphite) | **Not built** (row 16). |
| **Close tunnels nobody uses** | Nebula (`drop_inactive`) | **Not built** (row 13). Matters in large networks. |
| **A handshake that holds against quantum computers** | Nebula 1.12 has settings for one | **Not built** (row 15). |
| **The server's interface reachable only through the tunnel** | innernet | **Not taken.** A device must reach the server before it has a tunnel, and our server is not trusted anyway: what it could do with its interface is listed in the design document. |
| **Rules in a file on each host** | Nebula | **Not taken.** It is what makes a rule change mean pushing files. |

What to build from this next, in order: ~~several routers for one network with failover~~ (done); ~~a device
as a relay~~ (done); knock itself dropping packets that claim a network address from outside the tunnel;
then the small ones (a switch to pause a device, which addresses a device offers, a rule for
several groups at once, numbers for monitoring).

## What neither has, and we should

- ~~Two-person rule.~~ **Done:** `knk two-person rules,admins`.
- ~~Rules that end by themselves.~~ **Done:** `allow laptop -> db: tcp/5432 until 2027-01-10`.
- **Witnesses.** A device the admin chooses re-publishes the log's head somewhere the server does
  not control, which closes the remaining gap: a server that withholds changes from everyone.
- ~~Rewind.~~ **Done:** Access, then Rewind, in the dashboard. It replays the signed log up to any
  change and draws who could open what right after it. What devices said they ran that day is not
  kept, so requirements are left out of the picture.
- ~~Removing a person.~~ **Done by hand:** every device a person signed in with is removed in one
  step from the Devices page. Doing it automatically when the directory drops them is item 12.
- **Hardware-held admin key** (passkey or security key), so that malware on the admin's computer
  cannot copy it.
- ~~Automation that cannot act alone.~~ **Done:** workflows. When something happens that a device
  verified, a workflow tells a channel and prepares a change; an admin reviews and signs it, or
  does not. Automation elsewhere acts with the control plane's authority. Here it has none: it
  holds no key, and the server cannot start it or stop it.

## Suggested order

1. ~~Device expiry and rules that end.~~ Done.
2. ~~Several admin keys with limits, then the two-person rule.~~ Done.
3. ~~Exit nodes with signed DNS.~~ Done on Linux.
4. ~~License, public repository.~~ Done. Releases and an install path (C, D). Nothing else matters to
   other people until these exist. ~~The command's name (K).~~ Done.
5. ~~Two entries for one position.~~ Done. The other correctness item of H, then hardware protection for the admin key (a passphrase exists).
6. systemd-resolved (I), since without it DNS does nothing on most Linux desktops.
7. ~~Policy tests (a), the recovery kit (b), `knk doctor` (h), sharing one device (i), rule templates (o).~~ Done.
8. ~~Version in the announcement, then the device list details (24, g).~~ Done, except paging.
9. ~~Everything in the browser, turning a rule off (23), Rewind, removing a person.~~ Done.
10. ~~Route failover and the choice among routers (items 7 and 31)~~ Done. Then exit failover (1). ~~A device as a
    relay~~ Done; see "Nebula and innernet, looked at closely".
11. A read-only role (29). ~~Notifications (30), as workflows that tell and prepare.~~ ~~Events to a log system (11, k).~~ Done.
12. Windows client, then mobile (item 3).

The items already listed at the end of the design document (hardware admin key protection, WireGuard key
rotation, relay limits, an independent security review) still come before production use.
