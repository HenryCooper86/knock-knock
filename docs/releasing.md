# Releases

There has been no release yet. This page says how one is made and how anyone can check it.

## What a signature promises

Every release has a list of checksums, `SHA256SUMS`, and a signature of that list, `SHA256SUMS.sig`. The
signature is made with a **release key** that is on no server: it is in a hardware key that a person has
to touch. GitHub builds the files, and the computer with the release key builds the same source
again. It signs only if every file is the same, byte for byte.

| Someone who | can | cannot |
| --- | --- | --- |
| takes over the account on GitHub | take releases away, put up other files, change this page, push to `main` and make it look tested | sign a release |
| takes over GitHub's build machines | change what is built there, and what is in the repository | get it signed: the second build would be different |
| steals the computer that signs | use whatever it is signed in to, GitHub too | sign without the hardware key and its PIN |
| controls that computer while a release is made | have something else signed | |
| gets a bad change into `main` | have it released, if nobody notices it before the tag | |

The last two are not prevented. Looking at what is new before the tag is the only thing that stops a bad change:
everything after that makes sure that what was tagged is what people get. A signature says who released
the files and that they come from that source. It does not say that the source has no mistakes.

## Check a release

Put the archive, `SHA256SUMS` and `SHA256SUMS.sig` in one folder, with [`signers`](../release/signers), which lists the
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
over the account could change both. The formula is a file of the release too, `knk.rb`, so once you have checked that one,
compare:

    diff knk.rb "$(brew --repository HenryCooper86/knock-knock)/Formula/knk.rb" && echo same

To see that the files come from the source, build them yourself, with Git and the version of Go that `go.mod` names:

    git checkout v0.6.0
    go run ./release build dist
    cat dist/SHA256SUMS

GitHub also keeps a record of where it built each file: `gh attestation verify <file> -R HenryCooper86/knock-knock`.

## Once: make the release keys

This takes two hardware keys that can do FIDO2. One is for use, the other is the spare and lies somewhere
else. On a Mac, first `brew install openssh`, because the one Apple ships cannot use them. For each:

    ssh-keygen -t ed25519-sk -O application=ssh:knock-release -O verify-required -C "release key 1" -f ~/.ssh/knock-release-1

`verify-required` asks for the hardware key's PIN each time, besides the touch. The file it makes is of no use without
the hardware key. Then add one line for each to `release/signers`, **both before the first release**:

    release@knock-knock namespaces="knock-release" sk-ssh-ed25519@openssh.com AAAA... release key 1

and put the fingerprints (`ssh-keygen -lf ~/.ssh/knock-release-1.pub`) on the website, where people are told to compare
them. Nobody else can see from a signature that the PIN and the touch were given; that protects you, and proves nothing to
others.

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
       git log -p v0.5.0..main          # for the first release, all of it: git log -p main
       git tag v0.6.0
       git push origin v0.6.0

   A version's tag cannot be moved or deleted on GitHub. If it was a mistake, use the next number.

3. GitHub builds a draft, which is not public yet, with the notes on it.
   If that fails halfway, look for a draft it left and delete that before you run it again. Otherwise there are two
   for the same tag.
4. On the same computer, which has the tag from you and not from GitHub, and has the release key:

       git switch --detach v0.6.0
       go run ./release publish v0.6.0 --key ~/.ssh/knock-release-1

   It refuses to run from any other source than the tag's. It makes sure that the tag is the same on GitHub and part of
   `main`, and that the tests passed. It builds everything again, compares it with the draft, lists what is new and
   asks. Then it signs, publishes, and looks at the public files once more.

5. Give Homebrew the new formula. Take `knk.rb` from the release and check it as above, then put it into the tap as
   `Formula/knk.rb`, commit and push. Homebrew builds with its own Go, so that has to be at least the version in `go.mod`:
   `brew info go` says which it is.

A release that is public cannot be changed any more: GitHub locks its files and its tag. If something is wrong with
it, say so in its notes, or delete it, and make the next one. A number is never used twice.

If it says that GitHub's files are different, do not publish. Either the two builds used different versions of Go, or
somebody changed something.

## If a release key is lost or stolen

- **Lost:** use the spare, make a new one and add it. Leave the line of the lost one: the releases it signed
  need it, and nobody can use it without the PIN.
- **Stolen:** take its line out of `release/signers` at once, and say where people will see it that they should delete that line
  from the `signers` they kept, because theirs still accepts it. The releases it signed no longer pass then, so make a new
  one with the spare.
