# Releases

How to check what you downloaded, and how a release is made.

## What a signature promises

Every release has a list of checksums, `SHA256SUMS`, and a signature of that list, `SHA256SUMS.sig`. The
signature is made with a **release key** that is on no server: it is in the security chip of one computer, cannot be
copied out of it, and signs only after a fingerprint. A second one is for the day when that computer is gone: a file with a
passphrase, kept where it is not gone with it. GitHub builds the files, and the computer with the release key builds the same source
again. It signs only if every file is the same, byte for byte.

| Someone who | can | cannot |
| --- | --- | --- |
| takes over the account on GitHub | take releases away, put up other files, change this page, push to `main` and make it look tested | sign a release |
| takes over GitHub's build machines | change what is built there, and what is in the repository | get it signed: the second build would be different |
| steals the computer that signs | use whatever it is signed in to, GitHub too | sign without the fingerprint, or the passphrase of the second key |
| finds the file of the second key | guess its passphrase, as often as they like | sign without it |
| has that file and the passphrase | sign a release, and pass it on to people who check one by hand | have `knk update` or `knock-server update` offer it without the account on GitHub |
| controls that computer while a release is made | have something else signed | |
| controls a computer where the second key is made, tried or used | copy it with its passphrase, and sign from then on | |
| gets a bad change into `main` | have it released, if nobody notices it before the tag | |

The last three are not prevented. Looking at what is new before the tag is the only thing that stops a bad change:
everything after that makes sure that what was tagged is what people get. A signature says who released
the files and that they come from that source. It does not say that the source has no mistakes.

## Check a release

Put the archive, `SHA256SUMS` and `SHA256SUMS.sig` in one folder, with [`signers`](../internal/update/signers), which lists the
release keys. macOS, Windows and nearly every Linux come with `ssh-keygen`; it has to be from OpenSSH 8.2 (2020) or newer:

    ssh-keygen -Y verify -f signers -I release@knock-knock -n knock-release -s SHA256SUMS.sig < SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS      # on macOS: shasum -a 256 --check --ignore-missing SHA256SUMS

The first must say `Good "knock-release" signature for release@knock-knock`, the second `OK`. On Windows, run the first in
the Command Prompt, because PowerShell has no `<`, and compare what `certutil -hashfile <archive> SHA256` prints with the
list.

**The first time, compare the key.** The first command prints the key's fingerprint, `SHA256:...`. It must be one of those on
[knock.bionicloud.net](https://knock.bionicloud.net), which is not on GitHub. Whoever could change a release on GitHub
could change `signers` with it, and the check would still say "Good". From then on keep that `signers` and
use it for the next releases too. Only files named on the list are checked, so use nothing else that was with them.

The packages for Linux are on the same list, and have no signature of their own, so check them the same way before you
install them. `dnf` then says that it skipped its own check. On newer systems `rpm -i` refuses such a package; use
`dnf install ./<file>`.

**Homebrew** checks the source that it gets against the formula, and the formula is in a repository on GitHub. Whoever takes
over the account could change both. `knk update` checks the formula before Homebrew runs, so it needs nothing else. For the
first install, check the release as above; the formula is a file of it, `knk.rb`. Then look at the repository before
Homebrew does. It may have only these three files, since Homebrew could use any other one in place of the formula:

    git clone https://github.com/HenryCooper86/homebrew-knock-knock tap
    git -C tap ls-files                        # Formula/knk.rb, LICENSE and README.md
    diff knk.rb tap/Formula/knk.rb && echo same

`brew install` gets the repository once more, so this says what it was a moment before, and not what is installed.

To see that the files come from the source, build them yourself, with Git and the version of Go that `go.mod` names:

    git checkout v0.9.0
    go run ./release build dist
    cat dist/SHA256SUMS

GitHub also keeps a record of where it built each file: `gh attestation verify <file> -R HenryCooper86/knock-knock`.

## Once: make the release key

**In the security chip of a Mac** with Touch ID, which takes nothing else. Open the lid, then:

    sc_auth create-ctk-identity -l knock-release-1 -k p-256-ne -t bio
    mkdir -p ~/.ssh && cd ~/.ssh && ssh-keygen -w /usr/lib/ssh-keychain.dylib -K -N ""      # press Enter when it asks for a PIN
    mv id_ecdsa_sk_rk_knock-release-1 knock-release-1
    mv id_ecdsa_sk_rk_knock-release-1.pub knock-release-1.pub

`-ne` means that the key cannot leave the chip, and `bio` that it asks for a fingerprint each time. The files are of no use
without the chip. Whoever can add a fingerprint to that Mac can sign, so its password protects the key too.

**Or in a security key** that can do FIDO2, which also works on other systems. On a Mac, first `brew install openssh`,
because the one Apple ships cannot use it:

    ssh-keygen -t ed25519-sk -O application=ssh:knock-release -O verify-required -C "release key 1" -f ~/.ssh/knock-release-1

Then add a line for the key to `internal/update/signers`:

    release@knock-knock namespaces="knock-release" sk-... AAAA... release key 1

and put its fingerprint (`ssh-keygen -lf ~/.ssh/knock-release-1.pub`) on the website, where people are told to compare
it. Nobody else can see from a signature that a finger was there; that protects you, and proves nothing to others.

**`knk update` and `knock-server update` know only the keys that were in `signers` when that program was built.** So a new key first needs a release that
has it in `signers` and is signed with an old key. Devices and servers that skip that release refuse the ones after it, and have to be updated by
hand. That is a reason to have a second key in `signers` before it is needed. `publish` asks once more if the version before
would refuse the release.

## Once: make a second key

The first key cannot be copied, so it is gone with its computer. A second one, for that day, is a file with a passphrase. It has to be
somewhere that is not gone with it: on a USB stick that is kept in another place, or in the folder of a cloud drive. Open a terminal
in the folder of the repository, and name the file, here on a stick that is called `STICK`:

    go run ./release key "/Volumes/STICK/knock-release-2"

On a Mac, a window may ask first whether Terminal may use the files there, and nothing goes on until you answer it.
The command says that there is no such key and asks whether to make one. Then it asks for a new passphrase twice, and once more to sign a
test. If that works, it adds the key to `internal/update/signers` and prints its fingerprint. Put that into `site/index.html` next to the
first, make a pull request of both files, and publish the website once it is merged. The key counts from the first
release that has it in `signers`, which the first key has to sign.

- **The passphrase** is all that protects the file, and whoever has the file can guess as often as they like. Take six random words or more.
  Keep them away from the file, and not only on this computer: when you need them, it is gone. If one account holds both,
  whoever gets into that account has the key.
- **Copy both files to a second place.** A stick can break, or lose what is on it after years in a drawer, and what is deleted from a
  cloud drive is gone from every computer.
- **Once a year, run the same command again.** It says whether the key still works. If it says that there is no such key, answer
  no: it is the wrong place, or the file is gone.
- **Sign with it only when the first key is gone.** Whoever controls a computer where it is made, tried or used can copy the file and the
  passphrase, and sign from then on. The first key cannot be taken away like that.
- **The key alone is not enough on that day.** You also need to get into the account on GitHub and the server of the website with
  nothing from this computer. Keep what that takes, such as recovery codes, where you keep the passphrase.

## Once: make the tap

Homebrew finds formulas that are not its own in a repository named `homebrew-…`, a tap. Make a public one,
`HenryCooper86/homebrew-knock-knock`, with [`release/homebrew/README.md`](../release/homebrew/README.md) as its `README.md`
and the [license](../LICENSE). It gets its formula with the first release. People then install with
`brew install HenryCooper86/knock-knock/knk`.

## Each release

1. Set the version in `internal/version/version.go` and write what is new in `release/notes.md`, in a pull request like
   any other. Every program takes the version from there, also with `go install`. The phone apps have their own, in
   `android/app/build.gradle.kts` and `ios/Knock.xcodeproj`. If `.github/workflows/release.yml` has changed since the last
   release, rehearse it once that is merged: `gh workflow run release.yml`, look at the draft named `rehearsal`, and
   delete it with `gh release delete rehearsal`.
2. When it is merged and its tests have passed on `main`, **look at everything that is new** since the last release, also in
   `release/`, which gets to use the key. Then tag exactly that:

       git switch main && git pull
       go run ./cmd/knk version         # the number for the tag
       git log -p v0.8.0..main
       git tag v0.9.0
       git push origin v0.9.0

   A version's tag cannot be moved or deleted on GitHub. If it was a mistake, use the next number.

3. GitHub builds a draft, which is not public yet, with the notes on it.
   If that fails halfway, look for a draft it left and delete that before you run it again. Otherwise there are two
   for the same tag.
4. On the same computer, which has the tag from you and not from GitHub, and has the release key:

       git switch --detach v0.9.0
       export SSH_SK_PROVIDER=/usr/lib/ssh-keychain.dylib      # only for a key in the chip of a Mac
       go run ./release publish v0.9.0 --key ~/.ssh/knock-release-1

   It refuses to run from any other source than the tag's. It makes sure that the tag is the same on GitHub and part of
   `main`, and that the tests passed. It builds everything again, compares it with the draft, lists what is new and
   asks. Then it signs, publishes, and looks at the public files once more.

5. Give Homebrew the new formula. Take `knk.rb` from the release and check it as above, then put it into the tap as
   `Formula/knk.rb`, commit and push. Add no other file to it: `knk update` refuses a tap with anything but the formula,
   `LICENSE` and `README.md`. Never rewrite what is there either, as with a forced push; correct a mistake with another commit. Homebrew builds with its own Go, so that has to be at least the version in `go.mod`:
   `brew info go` says which it is.

A release that is public cannot be changed any more: GitHub locks its files and its tag. If something is wrong with
it, say so in its notes, and make the next one. Do not delete it: before a server that runs it is updated, it gets this release once more
as its way back, and it refuses to update without one. A number is never used twice.

If it says that GitHub's files are different, do not publish. Either the two builds used different versions of Go, or
somebody changed something.

## If a release key is lost or stolen

- **Lost,** as when its computer breaks: leave its line in `internal/update/signers`, because the releases it signed need it. Make a
  new key on the new computer as above, with the next number in every name, and add it to `signers` and to the website. Say there that it is new: people who kept the
  old `signers` have to compare the fingerprint again. Then sign the next release with the second key,
  `--key "/Volumes/STICK/knock-release-2"`, and the ones after it with the new key. Without a second key, `knk update` and
  `knock-server update` refuse every later release, so people have to install the next one by hand.
- **Somebody else has the file of the second key,** or may have it: its passphrase gives you time, and no more than that. Do for it what follows here, with the next release.
- **Stolen:** take its line out of `internal/update/signers` at once, and say where people will see it that they should delete that line
  from the `signers` they kept, and show the whole line, because theirs still accepts it. Every `knk` and `knock-server` from before accepts it
  too when it updates, until it is updated by hand. The releases it signed no longer pass then, so make a new
  one with another key.
