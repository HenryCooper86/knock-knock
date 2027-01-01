# Security

knock-knock decides who can reach what, so a mistake in it matters. It has had no independent security review
yet, and reports are very welcome.

## Report a problem

**[Report it privately on GitHub](https://github.com/HenryCooper86/knock-knock/security/advisories/new).** Only you and
the maintainer can see it. Please do not open an issue or a pull request for it, because everyone can read those.

It helps to say:

- what someone can do that they should not be able to, and what they need for it: a server they have taken
  over, an invite, a device in the network, or nothing at all
- how to make it happen, with the version (`knk version`) and the system
- what you think would fix it, if you know

Leave out real keys, `knock://` links and addresses of networks in use.

## What happens then

- You get an answer within a week.
- If it is a problem, it is fixed in private, and then published with the fix and your name, unless you would rather
  not be named.
- Please keep it to yourself until then, or for 90 days if it takes longer.

This is a small project. There is no reward in money.

## Which versions

The newest release, and `main`. There has been no release yet, so today that is `main`. Older versions get no
fixes: update instead.

## What counts

Anything that breaks a promise in the [design document](docs/design.md). Above all:

- A server adds a device, changes a rule, a key or an address, or reads what devices send each other.
- Someone reaches something that no rule opens for them, or still does after they were removed.
- An invite or a limited admin key does more than it should.
- Someone without an administrator's rights gets them on a computer through knock.
- A web page, or another user of the computer, gets into the dashboard or at a key.
- A release passes [the check](docs/releasing.md#check-a-release) and is not the real one.

**Known already.** A server that has been taken over can hide new changes, show devices different histories in
some cases, see names, addresses and times, and refuse to work. The design document lists
[what it can and cannot do](docs/design.md#what-a-compromised-server-can-do). A way to do more than that, or to stop one of
these, is news.

**Not a problem of knock-knock:** what someone can do who is the administrator of a device already, or has an
owner's key.

## When you try things

Use a network of your own; [the guide](docs/guide.md) makes one in a few minutes. Do not test on other people's networks,
and do not overload the website.
