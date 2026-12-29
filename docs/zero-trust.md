# Zero trust with knock-knock

Zero trust means that nothing is trusted for where it is. Being in the office, on the home Wi-Fi or
on the VPN opens nothing. Every device proves who it is, every connection has to be allowed by a
rule, and the rules give each device the least it needs.

knock-knock is built that way, and takes it one step further than most products: **the server that
runs the network is not trusted either.** This page says which parts of zero trust it covers, which
it does not, and how to set up a network that follows it.

## How it measures up

The usual reference is NIST's publication SP 800-207, "Zero Trust Architecture". It lists seven
things a zero trust network does. Here is each of them in plain words, with what knock-knock does
and where it stops.

| What zero trust asks | What knock-knock does | Standing |
|---|---|---|
| **1. Everything is a resource.** There is no trusted inside. | Every device has its own name and key. A printer or an office network behind a router is named too, and is shut like any device until a rule opens it. `*` in a rule does not include them. | Covered |
| **2. All traffic is protected, wherever it comes from.** | Devices talk to each other through WireGuard, also when they sit on the same Wi-Fi. When two devices cannot connect directly, a relay carries packets that it cannot read. | Covered |
| **3. Access is given to one resource at a time.** | A rule opens one service (such as `tcp/22`) on one device or group, in one direction. Each device checks every new connection against the rules it holds. Nobody signs in again for each connection. | Partly |
| **4. A policy decides, and looks at who asks, what for, and in what state.** | Signed rules name devices and groups; a device's owner is known when people sign in; a requirement asks for a system and a version; a rule or a device can have a last day. Rules do not look at the time of day, the place or a risk score. | Partly |
| **5. The state of every device is watched.** | Each device says which system and which knock it runs, and signs that. The Devices page shows it, and a `require` line makes the others refuse a device that falls short. This is the device's own word: no disk encryption or malware check, and no proof from hardware. | Partly |
| **6. Who you are and what you may do is checked strictly before access, and again later.** | WireGuard checks a device's key on every packet. Each device enforces the rules itself. An expired device is refused by the others' own clocks, and a removed device as soon as they hear of it. People sign in once, when a device is added: there is no second factor and no signing in again. | Partly |
| **7. What happens is collected and used.** | Every change is a signed entry that every device keeps, so the history cannot be edited. Rewind shows who could open what after any change. A device can send changes, refused connections and alarms to a log system, and its workflows can tell people and prepare a change for an admin to sign. Connections that were allowed are not recorded. | Mostly |

## One step further: the server is not trusted

Most zero trust products stop at their own controller. The devices trust nothing on the network,
but all of them obey one server that says who is a member and what the rules are. Whoever takes
over that server owns the network.

Here the server only passes messages on:

- **The decision** is an admin's signature, made on the admin's own computer with a key no server
  ever has.
- **The check** is done by every device. It keeps the whole list of signed changes and accepts a
  new one only if the signature is right and the admin's role allows it.
- **The enforcement** is done by every device too, with the rules it verified itself.

So a server that has been taken over cannot add a device, change a rule, swap a DNS server, rewrite
history or read traffic. What it still can do is listed in full under
[What a compromised server can do](design.md#what-a-compromised-server-can-do). The same thinking
is behind three more choices:

- The dashboard runs on the admin's computer and not on the server, because a page from the server
  could take the admin key.
- With the two-person rule, one stolen admin key is not enough for the changes you choose.
- A recovery kit kept offline removes a lost or stolen admin key.

## What it does not do

Zero trust is a large idea, and no product covers all of it. These parts are missing here:

- **A second factor, and signing in again.** Signing in happens once and names the owner of a
  device. After that the device's key is what counts.
- **Proof of a device's state.** A requirement stops the laptop nobody updated. It does not stop a
  device whose owner changed the program to lie.
- **Rules above the port.** A rule opens `tcp/5432` on the database server. It does not know
  database users or web addresses, and it does not look inside a connection it allowed.
- **Removal when a person leaves the directory.** Removing a person removes all of their devices in
  one step, but someone has to press the button.
- **A record of allowed traffic.** Refused connections are reported; allowed ones are not.
- **An independent security review.** Until there has been one, do not rely on knock-knock for
  anything that matters.

## Set up a zero trust network

Each step has the command; the dashboard and the canvas do the same with buttons.
`knock canvas` lets you draw all of it before anything exists.

1. **Start with nothing open.** This is how every network starts. Do not write
   `allow * -> *: any` to get going; allow single connections instead.

2. **Know every device, and whose it is.** Let people sign in when they add a device, and approve
   each one yourself. A name proves nothing; the code on the device's own screen does.

       knock sign-in set https://accounts.google.com CLIENT_ID --client-secret SECRET
       knock link            # the command to run on a new device
       knock approve         # or the dashboard

3. **Sort devices into groups by what they need,** not by where they are.

       knock group nas servers
       knock group kim-laptop staff

4. **Allow one thing at a time:** one service, in one direction.

       allow @staff -> @servers: tcp/443
       allow workstation -> nas: tcp/22

   `knock policy apply access.txt` shows who gains and who loses what before it signs, and
   `knock explain laptop nas tcp/22` names the rule behind any answer.

5. **Write down what must never happen.** No later change that breaks a check can be signed.

       check not @guests -> @servers

6. **Let in only devices that are up to date.**

       require @staff: knock 0.4+, system macos linux windows, macos 14+

7. **Give access that ends by itself** to guests, contractors and anything temporary.

       allow kim-laptop -> db: tcp/5432 until 2027-01-10
       knock invite --devices-expire 30d
       knock share nas tcp/22 --for 7d

8. **Protect the admin keys.** Put yours behind a passphrase, add a second owner, ask for two
   signatures on what matters, and keep the recovery kit offline.

       knock admin lock
       knock two-person rules,admins

9. **Keep watch.** Send what happens to your log system from a device that is always on, and look
   at Rewind when you need to know who could open what on a given day.

       sudo knock logs add elastic --url https://es.example:9200

   And let it tell you. Under Workflows in the dashboard, build "when a device knocks where it
   may not, tell the team chat and prepare its quarantine". A workflow never changes the network:
   it prepares, and an admin signs. That keeps the first rule of zero trust for automation too:
   nothing acts on trust, not even your own scripts.

10. **Remove what is no longer needed.** `knock revoke <name>` removes a device for good, and
    removing a person in the dashboard removes every device they signed in with.

When two devices do not talk and you expected them to, `knock doctor <name>` says which of these
is the reason.
