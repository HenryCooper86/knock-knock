#!/usr/bin/env bash
# Installs knk with Homebrew from the formula and the source archive that the
# release tool makes, and updates it. It changes the Homebrew it finds on the
# PATH, and puts that back, except that Go stays if it was not there. It stops
# before changing anything if knk is installed with it already.
set -euo pipefail
cd "$(dirname "$0")/../.."
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_AUTOREMOVE=1 HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1 HOMEBREW_NO_ENV_HINTS=1 HOMEBREW_NO_ANALYTICS=1
tap=$(brew --repository)/Library/Taps/knock-test
[ ! -e "$tap" ] || { echo "$tap is there already" >&2; exit 1; }
[ ! -e "$(brew --cellar)/knk" ] || { echo "knk is installed with Homebrew already" >&2; exit 1; }
work=$(mktemp -d)
cleanup() {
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
mkdir "$work/src"
git ls-files -z -co --exclude-standard -- cmd internal release go.mod go.sum LICENSE | tar -c --null -T - | tar -x -C "$work/src"
sed -i.old 's/^var Knock = .*/var Knock = "9.9.1"/' "$work/src/internal/version/version.go"
GIT_DIR=$GIT_DIR GOTOOLCHAIN=$toolchain go run ./release build "$work/now" "$host" >/dev/null
(cd "$work/src" && GIT_DIR=$GIT_DIR GOTOOLCHAIN=$toolchain go run ./release build "$work/9.9.1" "$host" >/dev/null)
now=$(go run ./cmd/knk version | cut -d' ' -f2)

mkdir -p "$tap/homebrew-tap/Formula"
offer() { # the formula of one version, with the archive that is here in place of the one on GitHub
  grep "releases/download/v$2/knk_$2_source.tar.gz" "$work/$1/knk.rb" >/dev/null || fail "the formula gets its source from somewhere else"
  sed "s#url \"https://.*/#url \"file://$work/$1/#" "$work/$1/knk.rb" >"$tap/homebrew-tap/Formula/knk.rb"
}

echo "== install"
offer now "$now"
brew install knock-test/tap/knk # the full name also says that this formula, and no other, is trusted
knk=$(brew --prefix)/bin/knk
[ "$("$knk" version)" = "knk $now" ] || fail "it is $("$knk" version)"
brew test knock-test/tap/knk

echo "== the formula, as Homebrew wants it"
brew style --formula knock-test/tap/knk
brew audit --strict --formula knock-test/tap/knk

echo "== a newer one"
offer 9.9.1 9.9.1
brew upgrade knk
[ "$("$knk" version)" = "knk 9.9.1" ] || fail "it is $("$knk" version)"
[ "$("$(brew --prefix)/opt/knk/bin/knk" version)" = "knk 9.9.1" ] || fail "the path that stays has another one"
echo "ALL PASSED"
