# Plan: bring back a lost server

All three parts are built: server and devices, the commands, and the dashboard. Meant for 0.9.0.

## The problem

A network with one server is the usual one. If that machine's disk dies, devices that are connected stay connected,
and nobody can change anything again: no new device, no new rule, and a stolen laptop cannot be removed. The only way
out is a new network that every device joins from the start.

Nothing is really lost, though. The admin's computer and every device have the complete signed history. The server was
never trusted, so an empty one should be able to take its place. What is missing is a command that does it, and a way for
devices to find out.

## What a person does

On the new machine, install `knock-server` and start it as the first time. It prints a claim link. On the admin's computer:

    knk server restore -        # paste the claim link

It says what it will do, asks, and prints what is left to do. If the new server has the address of the old one (the same
name, such as `vpn.example.com`, or the same IP address), nothing is left: devices change over by themselves within a minute
or so. If the address is new, each device needs the public link once, the same one that `knk link` shows:

    sudo knk join knock://...   # on a device of this network: only learns where the servers are now

The guide will therefore advise a name of your own in place of an IP address.

It also helps when a server was taken over: switch it off, then restore to a clean one.

## How a device knows that the new server is real

Today a device accepts a server only with the key from the link or from the signed list. That stays. The new server has a
new key, so the device refuses it at first, and then asks it one thing: who says that you are our server?

1. The device connects again with a key made for this one question, so a stranger at that address does not learn which
   device asks. It sends the network's ID mixed with the key that answered, which only a server that knows the network
   understands, and which is of no use at another server.
2. A server of that network answers with the network's first entry and the newest signed list of servers, and with nothing else.
   To any other ID it says no.
3. The device goes on only if all of this is true:
   - the first entry is the one that gives the network its ID;
   - the list is signed by an owner key from when the network was created (the only keys that may change servers today);
   - the list names exactly the address it called and the key that the server just proved to have;
   - the list is for a position in the history that the device does not have yet, so an old list does nothing.
4. Then it connects with its own key, at the address in the list, and gets the missing entries. Only when the list is in its place in that history,
   signed by someone who still is an owner, does the device save it. Until then it forgets everything if something is wrong.

A server learns nothing new by this, and nobody can move a device that is up to date who could not already sign a list of
servers. A device that is *behind* goes by what it knows, and until now the server's key in it protected it all the same. That
is the price for following without anybody touching the device. Whoever also controls the way from the device to the server
can use it in two cases, as long as the device has not heard of the change:

- **With the key of a founding owner who was removed,** they can move the device to a server of their own, for good, and
  decide its rules. It has to be joined again.
- **With the key of a server that was replaced at the same address,** they can show the history up to its replacement and hold
  back what came after. They cannot add anything. The device follows the right server as soon as it reaches that again.

## The one real danger: an old copy

The list of servers is a new entry on top of the history. If the admin's computer does not have the newest entry, for example
because a device joined with an invite an hour ago or another admin changed a rule, there are two different entries for the same
position. Devices that know the other one refuse the new history **for good** and have to be joined again. A trial showed this.

So `knk server restore` looks for the newest copy before it signs anything:

1. **Its own copy**, and the one of the device on the same computer, if it is one.
2. **What other devices said.** Each device announces how many entries it has, and the device on this computer keeps those
   announcements. If one has more, the command stops, names it, and says how to get its copy. Only the administrator can read the
   copy of the device here, so for that one it says the same. If the device is gone for good, `--anyway` goes on.
3. **A file from another device or admin:** `sudo knk history save FILE` there, `knk server restore - --from FILE` here. Every
   entry in it is checked. It has names, addresses and rules, and no keys. The longest copy wins. Two that contradict each
   other stop the command.
4. **If the computer cannot know,** because no device runs on it, it says from when its copy is and asks whether
   anybody changed something or joined since.

A change that this computer signed and never heard back about (`knk retry`) goes into the history first, before the new list,
or the person gives it up, as today. So this computer still never signs two entries for one position.

## When it refuses

| Situation | What it says |
|---|---|
| One of the listed servers still answers | Use `knk server add` and `remove`. Two living servers with two histories are the thing to avoid. |
| One of several servers still has the data | `knock-server --take-over` on that one loses less. |
| The admin key may not change servers (a manager, or an owner who was added later) | It names the owners who can, and the recovery kit. |
| The new server already has a network, or is older than 0.9.0 | It says which. |
| The clock is wrong | As for every signed change. |

If the command is cut off halfway, running it again with the same claim link sends the same signed entry again. A server
that has it already says yes.

## When the admin's computer is gone too

`knk recover -` takes over with the recovery kit, and gets the history from the server. Without a server it will take a file:
`knk recover - --from FILE`, with the history from any device. Then `knk server restore -` as above. This works with the kit
that `knk create` made. One made later holds an owner key that may not change servers; that is so today.

Invites and links from before have the old server's key in them and do not work any more, so the admin makes new ones. A
device that joins has no history yet that it could hold an answer against: whoever has the key of a server or a founder that
was removed could show it a history that ends before the removal. The link is all it has, so it stays tied to that key. (The
first version of this plan let such a device ask as well. A review of the code showed the attack.) A
kit from before gets the new server's key from the history in the file.

The computers of other admins do not follow by themselves. `knk server follow` says who signed for the new server, and asks.

## What changes in the code

| Where | What |
|---|---|
| `internal/server/server.go` | `POST /v1/restore`: claim code and the complete history. It checks every entry, that the list names this server alone, and that the caller may sign it, and stores all of it in one step. It is `handleClaim` with more entries; `plant` already puts a longer history into Raft. The history comes in parts of about half a megabyte, and only who has shown the claim code may send that much. |
| `internal/server/server.go` | `GET /v1/introduction?for=...`: the first entry and the newest list. It answers strangers, but only who knows the network's ID, and the answer costs less than the connection it comes through. A server that was removed has none. |
| `internal/api`, `internal/transport` | `Restore`, `Introduction`, and a connection that reports the server's key and does not pin it, for that one request only. |
| `internal/node/agent.go` | After "server key does not match": ask, check, follow. As often as it tries the server anyway: soon at first, then every 30 seconds. |
| `internal/node/join.go` | `join` with a link of the network that the device is in already. |
| `internal/trust/servers.go` | One function for the four checks above, next to `OpenServers`. |
| `cmd/knk/restore.go`, `history.go`, `recovery.go` | `server restore`, `server follow`, `--from`, the search for the newest copy, `history save`. |
| `cmd/knk/away.go`, `dashboard.go`, `web/setup.js` | The page works without a server, from this computer's own copy. Servers: "Bring the network back" with the same steps and the same refusals, and "An owner brought it back already" for other admins. The recovery kit takes a file. |
| Phones | Nothing of their own: they run the same code, and the link can be scanned. |

No new kind of entry, so older devices can read the history. They only cannot follow by themselves: a device with 0.8.0 or older keeps
looking for the old key until it is updated. `knk update` needs no server, so that works at any time.

## How it is tested

- **Unit:** each of the four checks fails alone (wrong network, signed by a removed owner, other address, other key, old
  position); a history with a changed, missing or foreign entry; a second restore; a wrong claim code; a cut-off request.
- **Hostile:** a server at the old address with an old list, with a list of another network, and with a list that is right
  and a history that is not. The device must stay where it was each time.
- **`test/e2e/restore.sh`**, in containers: delete the only server with its data; connected devices keep talking; restore at the same
  address, and devices follow; remove a device, and the others refuse it; the same at a new address with the link; a device
  that was off meanwhile; a device that knows more than the admin; kit and file without the admin's computer; the public 0.8.0 on
  one device, before and after its update; three servers lost at once.
- **By hand:** the dashboard, and the Android app in the emulator.

## Order

1. Server and devices: `restore`, `introduction`, and following. Nothing uses it yet, and devices should have it first.
2. The commands, the kit with a file, `restore.sh`, the guide and the design document.
3. The dashboard.

Each is a pull request of its own. 0.9.0 comes after the third.

Decided differently while building the dashboard: the button is there as soon as no server answers, and not only after a while. A wait
would not tell a server that restarts from one that is lost, and a person can. The page says so first, and nothing is signed before
the second step.

## Assumptions

- The new server starts alone, also if there were three. More are added afterwards with `knk server add`, as today.
- It can be forced while an old server still answers, with `--anyway` or a tick in the dashboard. That is for a machine that
  somebody else holds and you cannot switch off. The name then has to lead to the new server, and a device that is connected
  stays with the old one until knk is started again on it.
- Devices do not pass the new list on to each other. That would save the link for a new address, and it is a new kind of
  message between devices. It can come later without changing anything here.
- The server's key is not backed up. Restoring with the same key would be simpler for devices, but it helps only those who made a copy
  in time, it is wrong after a break-in, and a copy of the old server could come back with it.
