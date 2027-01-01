**`knk` can now update itself, when you tell it to.** `sudo knk update` gets the newest release, checks that it is signed with the release key, asks, and installs it. If the new version does not work on a device, the old one comes back.

**It works, and it is not ready for production.** It has had no independent security review. Do not protect anything with it that matters yet.

## Update from 0.6.0

`knk update` comes with this release, so this one still has to be installed by hand.

- **Debian, Ubuntu, Fedora, Red Hat:** install the new package from the table below. It gives the new version to the service by itself.
- **Mac:** `brew upgrade HenryCooper86/knock-knock/knk`, then `sudo knk service update`.
- **Windows:** put the new `knk.exe` in place of the old one. Then run `knk service update` in a terminal that you opened as an administrator.

Devices with 0.6.0 and 0.7.0 work together, so you can update them one after the other. Nothing changed in `knock-server` except its number.

## New

- **`knk update`** installs the newest release the way this `knk` was installed: as a package on Linux, with Homebrew on a Mac, or as the program itself. The service gets it too. `knk update --check` only says whether there is one.
- **It trusts only the release key,** which is built into `knk`. Somebody who takes over the GitHub account cannot have anything else installed with it. With Homebrew, use `knk update` from now on: `brew upgrade` does not check the signature.
- **Nothing updates or looks for updates by itself.** `knk status` says when another of your devices runs a newer version, which it knows from that device and not from the internet.

It does not update `knock-server`; install its newer package. [More in the guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md#3-add-each-device).

## Install

| For | File |
| --- | --- |
| Mac | `brew install HenryCooper86/knock-knock/knk` |
| Debian, Ubuntu | `knk_0.7.0_amd64.deb`, or `arm64` |
| Fedora, Red Hat | `knk-0.7.0-1.x86_64.rpm`, or `aarch64`; install it with `dnf` |
| Windows | `knk_0.7.0_windows_amd64.zip`, or `arm64` |
| The server, on Linux | the same packages with the name `knock-server` |

The `.tar.gz` files have only the program. New here? [The guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md) goes from nothing to a server, a network and two devices in a few minutes.

**Check what you downloaded.** `SHA256SUMS` is signed with a key that is not on GitHub. [How to check it](https://github.com/HenryCooper86/knock-knock/blob/main/docs/releasing.md#check-a-release) takes two commands.

## Where it runs

- **Linux and Mac:** tested on every change.
- **Windows:** a preview. It is tested on GitHub's Windows machines only, and it is not signed by a publisher, so Windows warns when you first run it.
- **Android and iPhone:** not in this release. The apps are built, and have not run on real phones yet.

## Known limits

- `knk update` cannot notice that a newer release is being kept from it. Then it says that there is nothing to install.
- A server that has been taken over can still hide new changes, show devices different histories in some cases, see names, addresses and times, and refuse to work. [The full list](https://github.com/HenryCooper86/knock-knock/blob/main/docs/design.md#what-a-compromised-server-can-do)

Found a security problem? [Report it privately](https://github.com/HenryCooper86/knock-knock/blob/main/SECURITY.md).
