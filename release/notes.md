**A network can now come back when every server is lost.** Start a new server, and `knk server restore` or the dashboard puts your network on it, from the signed history that your computer has anyway. Devices keep their addresses, names and rules, and stay connected to each other meanwhile.

**It works, and it is not ready for production.** It has had no independent security review. Do not protect anything with it that matters yet.

## Update

**Devices with 0.7.0 or newer:** `sudo knk update`. With Homebrew, `knk update` without `sudo`. On Windows, `knk update` in a terminal that you opened as an administrator.

**Servers with 0.8.0:** `sudo knock-server update` on each, one after the other. Older servers do not have that command: install the new package from the table below.

**Devices with 0.6.0:** install the new version as you did the first time. On a Mac that is `brew upgrade HenryCooper86/knock-knock/knk`. On a Mac and on Windows, then run `knk service update` as an administrator, with `sudo` on a Mac.

Servers and devices with 0.8.0 and 0.9.0 work together, so the order does not matter. Update devices before you need it, though: one with an older version cannot change over to a new server. `knk update` works without a server, so it is not too late after a loss either.

## New

- **Bring the network back on a new server:** `knk server restore -`, or **Bring the network back** under Servers in the dashboard. It looks for the newest copy of the history first, says what it found, and asks. It stops if an old server still answers, or if a device knows more than your copy.
- **With the same address, devices change over by themselves.** They follow only a server that an owner signed for. With another address, each device needs one command. So give your server a name of your own, such as `vpn.example.com`.
- **The dashboard works while no server answers.** It shows what this computer knew last, and says what is not known now.
- **`knk history save`** saves the history from any device, for when your own copy is old or your computer is gone as well. The recovery kit takes that file too.
- **Other admins** run `knk server follow`, or use the button in their dashboard. It says who signed for the new server, and asks.

[More in the guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md#9-survive-the-loss-of-a-server).

## Fixed

- A change could be signed on top of changes that this computer had seen and not saved. If every server was lost at that moment, those were gone.

## Install

| For | File |
| --- | --- |
| Mac | `brew install HenryCooper86/knock-knock/knk` |
| Debian, Ubuntu | `knk_0.9.0_amd64.deb`, or `arm64` |
| Fedora, Red Hat | `knk-0.9.0-1.x86_64.rpm`, or `aarch64`; install it with `dnf` |
| Windows | `knk_0.9.0_windows_amd64.zip`, or `arm64` |
| The server, on Linux | the same packages with the name `knock-server` |

The `.tar.gz` files have only the program. New here? [The guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md) goes from nothing to a server, a network and two devices in a few minutes.

**Check what you downloaded.** `SHA256SUMS` is signed with a key that is not on GitHub. [How to check it](https://github.com/HenryCooper86/knock-knock/blob/main/docs/releasing.md#check-a-release) takes two commands.

## Where it runs

- **Linux and Mac:** tested on every change.
- **Windows:** a preview. It is tested on GitHub's Windows machines only, and it is not signed by a publisher, so Windows warns when you first run it.
- **Android and iPhone:** not in this release. The apps are built, and have not run on real phones yet.

## Known limits

- Bringing a network back cannot notice an old server that still runs where your computer does not reach it. Make sure that it is off, or there will be two networks. Not tried yet on Windows and in the phone apps.
- An update cannot notice that a newer release is being kept from it. Then it says that there is nothing to install.
- With one or two servers, nothing can be changed for the few seconds that the server restarts. Devices that are connected to each other stay connected.
- A server that has been taken over can still hide new changes, show devices different histories in some cases, see names, addresses and times, and refuse to work. [The full list](https://github.com/HenryCooper86/knock-knock/blob/main/docs/design.md#what-a-compromised-server-can-do)

Found a security problem? [Report it privately](https://github.com/HenryCooper86/knock-knock/blob/main/SECURITY.md).
