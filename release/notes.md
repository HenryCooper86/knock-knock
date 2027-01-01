**A server can now update itself, when you tell it to.** `sudo knock-server update` gets the newest release, checks that it is signed with the release key, asks, and installs it. If the new version does not keep running, the old one comes back.

**It works, and it is not ready for production.** It has had no independent security review. Do not protect anything with it that matters yet.

## Update

**Devices with 0.7.0:** `sudo knk update`. With Homebrew, `knk update` without `sudo`. On Windows, `knk update` in a terminal that you opened as an administrator.

**Servers, this one time by hand,** because the command comes with this release. Install the new package from the table below; it restarts the server. If you have several servers, do one after the other, and wait until `knk server list` says again that any one of them can fail.

**Devices with 0.6.0:** install the new version as you did the first time. On a Mac that is `brew upgrade HenryCooper86/knock-knock/knk`. On a Mac and on Windows, then run `knk service update` as an administrator, with `sudo` on a Mac.

Servers and devices with 0.7.0 and 0.8.0 work together, so the order does not matter.

## New

- **`knock-server update`** installs the newest release on the server you run it on. Before it changes anything, it also downloads the version that runs now, as the way back. `knock-server update --check` only says whether there is a newer one.
- **The network goes on meanwhile.** With three or more servers, it first makes sure that the others can carry on without this one. If they cannot, it says so and asks what to do.
- **You see which version each server runs,** in `knk server list` and on the dashboard's Servers page, and which ones are behind.
- **Nothing updates or looks for updates by itself,** and nobody can start an update from another computer.

[More in the guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md#1-start-a-server).

## Install

| For | File |
| --- | --- |
| Mac | `brew install HenryCooper86/knock-knock/knk` |
| Debian, Ubuntu | `knk_0.8.0_amd64.deb`, or `arm64` |
| Fedora, Red Hat | `knk-0.8.0-1.x86_64.rpm`, or `aarch64`; install it with `dnf` |
| Windows | `knk_0.8.0_windows_amd64.zip`, or `arm64` |
| The server, on Linux | the same packages with the name `knock-server` |

The `.tar.gz` files have only the program. New here? [The guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md) goes from nothing to a server, a network and two devices in a few minutes.

**Check what you downloaded.** `SHA256SUMS` is signed with a key that is not on GitHub. [How to check it](https://github.com/HenryCooper86/knock-knock/blob/main/docs/releasing.md#check-a-release) takes two commands.

## Where it runs

- **Linux and Mac:** tested on every change.
- **Windows:** a preview. It is tested on GitHub's Windows machines only, and it is not signed by a publisher, so Windows warns when you first run it.
- **Android and iPhone:** not in this release. The apps are built, and have not run on real phones yet.

## Known limits

- An update cannot notice that a newer release is being kept from it. Then it says that there is nothing to install.
- With one or two servers, nothing can be changed for the few seconds that the server restarts. Devices that are connected to each other stay connected.
- A server that has been taken over can still hide new changes, show devices different histories in some cases, see names, addresses and times, and refuse to work. [The full list](https://github.com/HenryCooper86/knock-knock/blob/main/docs/design.md#what-a-compromised-server-can-do)

Found a security problem? [Report it privately](https://github.com/HenryCooper86/knock-knock/blob/main/SECURITY.md).
