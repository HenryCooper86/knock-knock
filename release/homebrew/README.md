# Homebrew tap for knock-knock

The command `knk` of [knock-knock](https://github.com/HenryCooper86/knock-knock), a private network between your
devices whose server you need not trust, for a Mac. Releases have packages for Linux.

    brew install HenryCooper86/knock-knock/knk

The full name tells Homebrew to trust this formula and nothing else here. Homebrew builds `knk` from the source of the
release, which takes about a minute. Then follow
[the guide](https://github.com/HenryCooper86/knock-knock/blob/main/docs/guide.md).

`Formula/knk.rb` is a file of the release, and on its signed list of checksums. So you can see whether anyone changed it:
[how to check a release](https://github.com/HenryCooper86/knock-knock/blob/main/docs/releasing.md#check-a-release).
Do not change it here; it is made in the main repository.
