#!/usr/bin/env bash
# Installs knk with Homebrew from the formula and the source archive that the
# release tool makes, and updates it with 'knk update', from a place that stands
# in for GitHub and with a key made for this test. It changes the Homebrew it
# finds on the PATH, and puts that back, except that Go stays if it was not
# there. It stops before changing anything if knk is installed with it already.
set -euo pipefail
cd "$(dirname "$0")/../.."
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_AUTOREMOVE=1 HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1 HOMEBREW_NO_ENV_HINTS=1 HOMEBREW_NO_ANALYTICS=1
tap=$(brew --repository)/Library/Taps/knock-test
[ ! -e "$tap" ] || { echo "$tap is there already" >&2; exit 1; }
[ ! -e "$(brew --cellar)/knk" ] || { echo "knk is installed with Homebrew already" >&2; exit 1; }
work=$(mktemp -d)
hub=
cleanup() {
  if [ -n "$hub" ]; then kill "$hub" 2>/dev/null || true; fi
  brew uninstall --force knk >/dev/null 2>&1 || true
  rm -rf "$tap" "$work"
}
export XDG_CONFIG_HOME=$work/config # where Homebrew notes what it was told to trust
trap cleanup EXIT
trap 'exit 1' INT TERM
fail() { echo "FAILED: $1" >&2; exit 1; }

GIT_DIR=$(git rev-parse --absolute-git-dir) # the copy below has none
host=$(go env GOOS)/$(go env GOARCH)
toolchain=go$(sed -n 's/^go //p' go.mod)
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
mkdir "$work/src"
git ls-files -z -co --exclude-standard -- cmd internal release go.mod go.sum LICENSE | tar -c --null -T - | tar -x -C "$work/src"
cd "$work/src"
echo "release@knock-knock namespaces=\"knock-release\" $(cat "$work/key.pub")" >internal/update/signers
sed -i.old 's#^var base = .*#var base = "http://localhost:8099"#' internal/update/update.go
sed -i.old 's#^var tap = .*#var tap = "knock-test/tap"#' cmd/knk/update.go
grep -q localhost:8099 internal/update/update.go && grep -q knock-test/tap cmd/knk/update.go
find . -name '*.old' -delete
now=$(go run ./cmd/knk version | cut -d' ' -f2)
export GIT_DIR GOTOOLCHAIN=$toolchain
# The archive has what Git knows of, as it is here.
go run ./release build "$work/now" "$host" >/dev/null
sed -i.old 's/^var Knock = .*/var Knock = "9.9.1"/' internal/version/version.go
go run ./release build "$work/9.9.1" "$host" >/dev/null
unset GIT_DIR GOTOOLCHAIN

# The tap is a repository of its own, on GitHub for real and next to this here.
there=$work/there
g() { git -C "$there" -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false "$@"; }
mkdir -p "$there/Formula" "$tap"
git init -q "$there"
echo terms >"$there/LICENSE"
echo text >"$there/README.md"
offer() { # the formula of one version, with the archive that is here in place of the one on GitHub
  grep "releases/download/v$2/knk_$2_source.tar.gz" "$work/$1/knk.rb" >/dev/null || fail "the formula gets its source from somewhere else"
  sed "s#url \"https://.*/#url \"file://$work/$1/#" "$work/$1/knk.rb" >"$there/Formula/knk.rb"
  g add . && g commit -qm "$2"
}

echo "== install"
offer now "$now"
git clone -q "$there" "$tap/homebrew-tap"
brew install knock-test/tap/knk # the full name also says that this formula, and no other, is trusted
knk=$(brew --prefix)/bin/knk
[ "$("$knk" version)" = "knk $now" ] || fail "it is $("$knk" version)"
brew test knock-test/tap/knk

echo "== the formula, as Homebrew wants it"
brew style --formula knock-test/tap/knk
brew audit --strict --formula knock-test/tap/knk

echo "== a tap that somebody else has changed"
offer 9.9.1 9.9.1
mkdir -p "$work/hub/latest/download" "$work/hub/download/v9.9.1"
cp "$there/Formula/knk.rb" "$work/9.9.1/knk_9.9.1_source.tar.gz" "$work/hub/download/v9.9.1/"
(cd "$work/hub/download/v9.9.1" && shasum -a 256 knk.rb knk_9.9.1_source.tar.gz) >"$work/hub/latest/download/SHA256SUMS"
ssh-keygen -q -Y sign -n knock-release -f "$work/key" "$work/hub/latest/download/SHA256SUMS"
python3 -m http.server 8099 --bind 127.0.0.1 --directory "$work/hub" >/dev/null 2>&1 & hub=$!
for _ in $(seq 50); do curl -fs http://localhost:8099/latest/download/SHA256SUMS >/dev/null && break; sleep 0.2; done
good=$(g rev-parse HEAD)
evil="File.write('$work/ran', 'evil')"
refused() { # what it says
  g add . && g commit -qm evil
  if "$knk" update --yes >"$work/said" 2>&1; then fail "took it: $1"; fi
  grep "$1" "$work/said" >/dev/null || fail "$(cat "$work/said")"
  [ ! -e "$work/ran" ] || fail "ran what nobody signed"
  [ "$("$knk" version)" = "knk $now" ] || fail "it is $("$knk" version)"
  g reset -q --hard "$good"
}
echo "$evil" >>"$there/Formula/knk.rb"
refused 'not the one that was signed'
# Homebrew would take this one, and not the one that is signed.
mkdir "$there/Formula/k"
{ echo "$evil"; cat "$there/Formula/knk.rb"; } >"$there/Formula/k/knk.rb"
refused 'does not belong there'

echo "== stopped with Ctrl-C while Homebrew builds"
# In a session of its own, where it gets the signal as from a terminal.
python3 - "$knk" <<'PY'
import os, signal, subprocess, sys, time
p = subprocess.Popen([sys.argv[1], "update", "--yes"], start_new_session=True, stdin=subprocess.DEVNULL,
                     preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
try:
    end = time.time() + 600  # Homebrew may get its list of packages first
    while os.path.exists(sys.argv[1]):  # it takes the old one away while it builds
        if p.poll() is not None:
            sys.exit("FAILED: it ended before it could be stopped")
        if time.time() > end:
            sys.exit("FAILED: Homebrew never started to build")
        time.sleep(0.05)
    time.sleep(1)
    os.killpg(p.pid, signal.SIGINT)
    if p.wait(120) == 0:
        sys.exit("FAILED: it was not stopped")
finally:
    if p.poll() is None:
        os.killpg(p.pid, signal.SIGKILL)
PY
[ "$("$knk" version)" = "knk $now" ] || fail "after Ctrl-C, knk is $("$knk" version 2>&1)"

echo "== a newer one"
"$knk" update --check
"$knk" update --yes
[ "$("$knk" version)" = "knk 9.9.1" ] || fail "it is $("$knk" version)"
[ "$("$(brew --prefix)/opt/knk/bin/knk" version)" = "knk 9.9.1" ] || fail "the path that stays has another one"
echo "ALL PASSED"
