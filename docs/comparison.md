# knock-knock next to NetBird

NetBird is the closest product to this one. This page lists what it offers, where knock-knock
stands, and what to build next. Nothing here is taken from NetBird's code or design; the features
are compared, and each one we add has to fit our own rule: **the server is never trusted**.

Checked against NetBird's public documentation and release notes in December 2026.

## Where knock-knock is already ahead

| | NetBird | knock-knock |
|---|---|---|
| Who decides membership and rules | The management server. Whoever controls it controls the network. | Admin signatures that every device checks. A compromised server cannot add a device, move an address or open a door. |
| Audit trail | A list of events kept in the server's database | The signed, hash-chained log itself. The dashboard rebuilds Activity from signatures it checked, so a line cannot be added, altered or dropped unnoticed. |
| Dashboard | Served by the server | Runs on the admin's computer, because a page from the server could steal the admin key |
| Rule changes | Applied when saved | Previewed first: who gains and who loses what. Only exactly what was previewed can be applied. |
| "Why can A reach B?" | Read the policies | `knock explain`, the Why button, and Test a connection name the rule |
| Default | A new account starts with a policy that allows everything | Nothing is allowed until a signed rule allows it |
| A server that hides a change | Not detectable | Devices compare signed log positions and warn |
| Direct paths | Trusted once ICE connects | Trusted only after receipts prove that real traffic arrives |
| DNS | Takes over the resolver, with servers the management server chooses | Device names are hosts entries, so a crash cannot leave a device without internet names. DNS servers are optional and signed, so no server can swap them |
| Access that ends | Peers can be made to log in again after a set time, decided by the server | Devices expire and rules end at a signed time that every device checks with its own clock, also with the server down |
| Admins | Roles enforced by the management server | Roles in the signed log, enforced by every device. Activity names the key that signed each change. |
| Sensitive changes | One admin, or anyone who controls the server | Optional two-person rule: devices refuse the change unless two different admins signed |
| Losing a server | Devices keep running; managing needs the server back | Three servers, any one may fail, and the admin decides who is a server by signature |

## The dashboard

| NetBird has | knock-knock |
|---|---|
| Peers list with search and filters | Devices, with search, online filter and a detail panel: keys, announced addresses, doors in and out, history |
| Groups page | Groups: members, the rules that use each group, groups that open nothing |
| Access control editor | Rules built as a sentence (who can open what on where, until when) or typed as text, with a preview of every change |
| Network map (Control Center) | Access map and grid, both from the same computation the devices enforce |
| Setup keys page | Invites |
| Networks and routes pages | Networks |
| Activity page | Activity, with search, filter and export |
| Settings | Settings, Servers |
| Sorting, paging and column choices in every table | Search and filters only. Fine up to a few hundred rows; missing beyond |
| Onboarding steps for a new account | A Get started checklist, and step-by-step dialogs for adding a device, network, exit, DNS servers or admin |
| – | Overview that lists what needs attention; Find anything (Ctrl K); Test a connection |
| – | Canvas: draw devices, groups and doors before a network exists, start from a blueprint, then build it step by step. A plan is a local drawing; whatever becomes real is previewed and signed like any other change |

## What NetBird has that knock-knock lacks

Ordered by how much it matters to people running a network. "Fits" says how it can be done
without trusting the server.

| # | Feature | Fits how |
|---|---|---|
| 1 | ~~Exit nodes~~ **Done** on Linux: `knock exit add`, `--exit-node`, `--use-exit`. Still missing: macOS as a client, IPv6 through the exit, choosing an exit without a restart | An exit needs a rule, the exit's consent and the user's. A rule for it never opens private networks. |
| 2 | ~~Devices that expire and must be approved again~~ **Done.** Still missing: ephemeral devices that vanish when offline, and expiry after a time without activity | Both depend on who is online, which only announcements show and a server can hide. An admin's computer could sign the removal. |
| 3 | **Windows, Android and iOS clients**, and a desktop tray app | The largest piece of work. wireguard-go runs on all of them. |
| 4 | **Posture checks**: OS version, client version, location, running processes, certificates | **Partly done.** A `require` line in the rules asks for a system, a least version of it and a least version of knock; each device signs what it runs and the others refuse one that falls short. It is the device's own word, and the docs say so. Not done: location, running processes, a certificate held in hardware. |
| 5 | ~~DNS: split DNS for company domains~~ **Done:** `knock dns set`. Still missing: servers per group, custom records, systemd-resolved | Signed entries, so a server cannot swap the resolver. Device names stay in the hosts file. |
| 6 | ~~Several admins with roles~~ **Done** (owner, manager, enroller). Still missing: service accounts and an API | An API is a second local program that holds a limited key, for example an enroller's. |
| 7 | **Routes with failover** (several routers for one network) and **domain routes** | Several signed routes for one prefix with an order; devices pick the first router they can reach. |
| 8 | **SSH built in**, with access tied to policy | Host keys in the signed log remove the trust-on-first-use prompt. No server-side recording. |
| 9 | **Kernel WireGuard** on Linux | Already listed as a later optimization. |
| 10 | **IPv6** inside the network and for routes | Address range in genesis is IPv4 only today. |
| 11 | **Traffic events and flow logs**; streaming events to a SIEM | Devices already count what was blocked. They can sign and upload flow summaries, encrypted to the admin key so the server stores what it cannot read. |
| 12 | **Identity provider sync** (SCIM): groups from the directory, removal when a person leaves | Runs on the admin's computer and signs group changes. Automatic removal means a key that is online somewhere; it needs the limited keys of item 6. |
| 13 | **Lazy connections** for very large networks | Connect on first packet. Matters above our present 500-device scope. |
| 14 | **Reverse proxy** for publishing a service to the internet; Kubernetes operator; Terraform provider; MDM and EDR integrations | Each is a separate program. None changes the trust model. |
| 15 | **Post-quantum key exchange** (Rosenpass) | A preshared key per pair, rotated by a PQ exchange between the two devices. |
| 16 | **Metrics endpoint** on the client | Small. Local only. |
| 17 | **Reach a device from a browser** with no client installed (SSH, RDP, VNC in a browser tab) | Hard to do honestly: something has to end the tunnel for the browser. It could be the admin's own dashboard, never the server. |
| 18 | **Clients update themselves**, and admins can run jobs on a device from the dashboard | Updates need a release key that is not the server's. Remote jobs are a large new power; leave out. |
| 19 | **People, not only devices:** approving users, removing a person's devices when they leave the directory, signing in again after a set time, a second factor, notifications by email | We have owners by sign-in and expiry. Missing: one action that removes everything a person owns, and notifications. |
| 20 | **More DNS:** own records and zones, extra names for a device, names for things behind a router | Signed records in the log. Small next to what exists. |
| 21 | **Exits chosen in the app,** and applied to a group automatically | Choosing without a restart is listed under 1. Automatic use contradicts "the user consents", so offer it as a default the user can see and refuse. |
| 22 | **Draft mode:** try a policy change on the map before it is live | **Done on the canvas:** doors that are drawn and not signed are shown as such, next to the ones in effect, and the canvas says what each device could then open. The table preview still comes before signing. |
| 23 | **Disable a rule without deleting it** | A `#off` marker in the rule text, signed like any other change. Small. |
| 24 | **Device list details:** operating system, client version, last seen, where it connects from, sorting and paging | **Done, except paging.** System, its version and the knock version are in the signed announcement and on the Devices page, and every column sorts. |
| 25 | **Runs on routers and NAS boxes** (OpenWrt, pfSense, OPNsense, MikroTik, Synology, TrueNAS, Unraid), in Docker, on TV boxes | Packaging. A static Linux binary covers several already; none is tested. |
| 26 | **Several networks on one device** (profiles), and blocking all inbound connections on a device | Profiles: a state directory per network. Blocking inbound: a local flag the device enforces over any rule. Both small. |
| 27 | **Operating it:** backup and restore, monitoring dashboards, Helm and Ansible | Backup is the admin's copy of the log, which we have but cannot restore from yet (H). |
| 28 | **An AI gateway** (models, usage limits, guardrails), an assistant, and an MCP server | A different product. Not planned. |

## What is missing before anyone else can use it

These are not features. They are what stands between the code and a person who wants to try it,
and most of them are smaller than any item above. Checked against the repository in December 2026.

| # | Gap | What it takes |
|---|---|---|
| A | **No license.** Without one nobody may legally use or change the code. | Choose one and add `LICENSE`. This is a decision, not work. |
| B | **The repository is private,** so the website can only describe the project. | Make it public once A is decided. |
| C | **No releases.** The only way to get the programs is `go build`. | Tagged releases with binaries for Linux and macOS (amd64, arm64), checksums and a signature. |
| D | **No install path.** No package, no service file, no container image for the server. | A systemd unit for `knock up` and `knock-server`, a Homebrew formula, a server image. |
| E | **No upgrade story.** A device that meets a newer kind of log entry stops and says "update every device first". | The version is now in the announcement and on the Devices page. Still missing: a dashboard warning before an admin signs something old devices cannot read. |
| F | **No documentation beyond the README and the design document.** | A guide per task, a threat model page for reviewers, a troubleshooting page. |
| G | **No security policy.** Nowhere to report a vulnerability. | `SECURITY.md` with a contact and what to expect. |
| H | **The production list in the design document is open:** two entries for one log position, restoring a server from the admin's log, protecting the admin key, WireGuard key rotation, relay limits, an independent review. | In that order. The first two are correctness, the rest hardening. |
| I | **Thin testing outside Linux.** macOS DNS and the macOS client were never run in a test, IPv6 through an exit is blocked but untested, systemd-resolved is unsupported. | A macOS job, and resolved support, since most Linux desktops use it. |
| J | **The dashboard has no automated test in a browser.** It was checked by hand against made-up data. | A headless run against a real `knock dashboard` in the container tests. |
| K | **No website, logo or name check.** | Website and logo: in progress. Still to do: check that the name is free to use. |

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
| b | **A recovery kit at setup:** a second owner key kept offline, printed with the steps to remove a stolen key. | Tailscale (disablement secrets) | **Done.** `knock create` writes one; `knock recover` takes over with it; the dashboard reminds until the file has left the computer. | Not trusted |
| c | **Admin key on a security key or passkey,** device keys in the TPM or Secure Enclave | Tailscale, Defguard | **Partly.** `knock admin lock` puts the key file behind a passphrase. No security key, passkey or TPM yet. | Not trusted |
| d | **Pin the newest entry, not only the first.** Links already carry the network's first entry, so a new device cannot be given another network. They do not carry the latest one, so it can be given an old state. | Our own gap | Half done. | Not trusted |
| e | **Witnesses and gossip of the latest entry,** so that a server that withholds a change is noticed sooner | Our own list; Tailscale names withholding as out of scope | Devices compare positions already. No independent witness. | Detects, cannot force delivery |
| f | **Waiting work first:** devices to approve and proposals to sign at the top of the list, with a badge; sign from a phone by scanning a code | Tailscale | Knocks and proposals show on every page. No signing from a second device. | Not trusted |
| g | **A device list people can query:** owner, groups, expiry, version, last seen; typed filters; filters kept in the address | Tailscale | Search, an online filter, system and knock version, and sorting by any column. No saved filters. | Status is self-reported |
| h | **`knock doctor`:** one command that says why two devices cannot talk: rule, route, relay, clock, DNS | Cloudflare, Tailscale | **Done** for the server, expiry, rules, direction, offline peers, relay and refused traffic. It does not test the clock or DNS, and looks from one device only. | Not trusted |
| i | **Share one device with someone outside,** inbound only, ending by itself | Tailscale | **Done.** `knock share`: a guest under no rule, with one device and some services, that always expires. The guest still sees the other devices' names. | Not trusted |
| j | **Ask for access:** a person requests a door, an admin signs a rule that ends in hours | Netmaker | Rules that end exist. No request. | Not trusted |
| k | **Events sent out by a device that checked them,** to a webhook or a log collector | Tailscale, NetBird | Export as JSON only. | Not trusted, while that device is online |
| l | **Signed updates** with a release key apart from the server, and a signed minimum version | Tailscale, NetBird | Missing (also E). | Not trusted |
| m | **Posture as a claim:** system version, disk encryption, in the announcement | Most of them | System, its version and the knock version, required by a line in the rules. No disk encryption. A changed client can lie, and we say so. | Partly |
| n | **Publish a web service,** with TLS ending on the device | Tailscale, Pangolin, NetBird | Missing. Certificates bring another party to trust. | Partly |
| o | **Templates for rules:** "family", "office with guests", "servers only" | ZeroTier | **Done.** Three, each with checks, in the dashboard and `knock policy template`. | Not trusted |

What they are criticised for, and we should avoid: a hosted control plane that must be trusted
(most of them), features held back for paid plans, policy languages that take days to learn, a
certificate authority run by hand (Nebula), and many moving parts (OpenZiti, Netmaker).

The gap none of this closes: every one of them except Nebula and innernet has Windows and phone
apps. We have Linux and macOS.

## What neither has, and we should

- ~~Two-person rule.~~ **Done:** `knock two-person rules,admins`.
- ~~Rules that end by themselves.~~ **Done:** `allow laptop -> db: tcp/5432 until 2027-01-10`.
- **Witnesses.** A device the admin chooses re-publishes the log's head somewhere the server does
  not control, which closes the remaining gap: a server that withholds changes from everyone.
- **Rewind.** Show who could open what on any past date, from the log. `trust.Walk` already replays it.
- **Hardware-held admin key** (passkey or security key), so that malware on the admin's computer
  cannot copy it.

## Suggested order

1. ~~Device expiry and rules that end.~~ Done.
2. ~~Several admin keys with limits, then the two-person rule.~~ Done.
3. ~~Exit nodes with signed DNS.~~ Done on Linux.
4. License, public repository, releases and an install path (A to D). Nothing else matters to
   other people until these exist.
5. The two correctness items of H, then hardware protection for the admin key (a passphrase exists).
6. systemd-resolved (I), since without it DNS does nothing on most Linux desktops.
7. ~~Policy tests (a), the recovery kit (b), `knock doctor` (h), sharing one device (i), rule templates (o).~~ Done.
8. Version in the announcement, then the device list details (24, g).
9. Route failover (item 7).
10. Windows client, then mobile (item 3).

The items already listed at the end of the design document (hardware admin key protection, WireGuard key
rotation, relay limits, an independent security review) still come before production use.
