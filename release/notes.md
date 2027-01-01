**The first release of knock-knock: a private network between your devices, with a server you do not have to trust.** Every device checks the signed rules itself, so a server that has been taken over cannot add a device, change a rule or redirect an address.

**It works, and it is not ready for production.** It has had no independent security review. Do not protect anything with it that matters yet.

## Install

| For | File |
| --- | --- |
| Mac | `brew install HenryCooper86/knock-knock/knk` |
| Debian, Ubuntu | `knk_0.6.0_amd64.deb`, or `arm64` |
| Fedora, Red Hat | `knk-0.6.0-1.x86_64.rpm`, or `aarch64`; install it with `dnf` |
| Windows | `knk_0.6.0_windows_amd64.zip`, or `arm64` |
| The server, on Linux | the same packages with the name `knock-server` |

The `.tar.gz` files have only the program. Then follow [the guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md): a server, a network and two devices take a few minutes.

**Check what you downloaded.** `SHA256SUMS` is signed with a key that is not on GitHub. [How to check it](https://github.com/HenryCooper86/knock-knock/blob/main/docs/releasing.md#check-a-release) takes two commands.

## What it does

- **Nothing is open unless a signed rule opens it,** and a change shows who gains and who loses what before you sign it.
- **Devices connect directly** through most home routers. When they cannot, a device of yours or the server carries the packets and cannot read them.
- **Names, whole networks behind one device, and exits** for a device's internet traffic.
- **Several admins with limits,** changes that need two of them, and access that ends on a date.
- **Sign-in** with Pocket ID or another OpenID Connect provider. You still approve each device.
- **Three servers** if one has to be able to fail.
- **A dashboard on your own computer,** not on the server. Everything can also be done in a terminal.

## Where it runs

- **Linux and Mac:** tested on every change.
- **Windows:** a preview. It is tested on GitHub's Windows machines only, and it is not signed by a publisher, so Windows warns when you first run it.
- **Android and iPhone:** not in this release. The apps are built, and have not run on real phones yet.

## If you built it from source before

- Since January 2027 the command is `knk`, not `knock`. `knock-server`, `knock://` links, your settings and the service keep their names.
- To move a device to this release, install it, then run `sudo knk service update`. The Linux package does that by itself. If the new version does not work there, the old one comes back.
- Update the servers first, one at a time, and the admin's computer last.

## Known limits

A server that has been taken over can still hide new changes, show devices different histories in some cases, see names, addresses and times, and refuse to work. [The full list](https://github.com/HenryCooper86/knock-knock/blob/main/docs/design.md#what-a-compromised-server-can-do)

Found a security problem? [Report it privately](https://github.com/HenryCooper86/knock-knock/blob/main/SECURITY.md).
