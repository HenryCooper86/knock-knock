#!/usr/bin/env bash
# Runs the real programs on a Mac itself: a server, and this computer as a
# device that launchd runs as a service, with a real network interface; then
# updates the service, also to a knk that does not work. It changes the
# computer it runs on, so it is for a machine made for tests where sudo asks
# for no password, and it stops before changing anything on a Mac that has
# knock already. Run it with KNOCK_TEST_SERVICE=1.
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "${KNOCK_TEST_SERVICE:-}" = 1 ] || { echo "this changes the computer it runs on; set KNOCK_TEST_SERVICE=1 on a machine made for tests" >&2; exit 1; }
[ "$(uname)" = Darwin ] || { echo "this is for a Mac" >&2; exit 1; }
sudo -n true
unit=/Library/LaunchDaemons/net.bionicloud.knock.plist
own="/Library/Application Support/knock-knock"
state=/var/lib/knock-knock
for p in "$unit" "$own" "$state"; do if sudo test -e "$p"; then echo "$p is there already: this Mac is a device, and this test would take its place" >&2; exit 1; fi; done
work=$(mktemp -d)
server=
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then tail -40 /var/log/knock-knock.log "$work/server.txt" 2>/dev/null || true; fi
  sudo "$work/knk" service remove >/dev/null 2>&1 || true
  if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi
  sudo rm -rf "$own" "$state" /var/log/knock-knock.log
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
export KNOCK_ADMIN_DIR=$work/admin
fail() { echo "FAILED: $1" >&2; exit 1; }
wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }

version=github.com/HenryCooper86/knock-knock/internal/version.Knock
printf 'package main\n\nimport "os"\n\nfunc init() {\n\tif len(os.Args) > 1 && os.Args[1] == "up" {\n\t\tprintln("broken on purpose")\n\t\tos.Exit(1)\n\t}\n}\n' >"$work/broken.go"
printf '{"Replace": {"%s/cmd/knk/broken.go": "%s/broken.go"}}' "$PWD" "$work" >"$work/overlay.json"
export CGO_ENABLED=0
go build -o "$work/" ./cmd/...
go build -ldflags "-X $version=9.9.1" -o "$work/newer" ./cmd/knk
go build -ldflags "-X $version=9.9.2" -o "$work/newest" ./cmd/knk
go build -overlay "$work/overlay.json" -ldflags "-X $version=9.9.3" -o "$work/broken" ./cmd/knk

"$work/knock-server" --data "$work/server" --listen 127.0.0.1:8443 --advertise 127.0.0.1:8443 >"$work/server.txt" 2>&1 & server=$!
wait_for "claim link" grep knock:// "$work/server.txt"
grep -o 'knock://[^ ]*' "$work/server.txt" | "$work/knk" create - >/dev/null
"$work/knk" invite 2>/dev/null | grep -o 'knock://.*' | sudo "$work/knk" join - --name mac

runs() { sudo "$work/knk" status --json | grep "\"knock\": \"$1\"" >/dev/null && sudo "$work/knk" status | grep 'Server: connected' >/dev/null; }
same() { # the choices, and that nothing is left over
  for word in --relay --port 41999; do grep -F -- "<string>$word</string>" "$unit" >/dev/null || fail "the choices changed: $(cat "$unit")"; done
  [ "$(sudo ls -A "$own")" = knock ] || fail "left behind: $(sudo ls -la "$own")"
}

echo "== install"
sudo "$work/knk" service install --relay --port 41999
first=$("$work/knk" version | cut -d' ' -f2)
wait_for "the service to run" runs "$first"
same
ifconfig | grep 'inet 100.80.0.1' || fail "this Mac does not have its address"

echo "== the service starts again by itself"
# The brackets keep it from finding this very command.
sudo pkill -9 -f "$own/[k]nock up" ||
  fail "the service does not run from $own"
wait_for "the service to come back" runs "$first"

echo "== a newer knk"
sudo "$work/newer" service update
runs 9.9.1 || fail "it does not run the newer one"
same

echo "== the terminal is gone as soon as it starts"
sudo sh -c "'$work/newest' service update >/dev/null 2>&1 & sleep 1; kill -HUP \$!; wait \$!" || true
wait_for "the newest to run" runs 9.9.2
same

echo "== one that does not work"
if sudo "$work/broken" service update; then fail "said that a broken one works"; fi
runs 9.9.2 || fail "the one before does not run again"
same
sudo grep 'broken on purpose' /var/log/knock-knock.log >/dev/null || fail "the broken one was never started"

echo "== a service that was taken out of launchd by hand"
sudo launchctl bootout system/net.bionicloud.knock
sudo "$work/newer" service update --downgrade
runs 9.9.1 || fail "it does not run"
same

echo "== remove"
sudo "$work/knk" service remove
if sudo launchctl print system/net.bionicloud.knock >/dev/null 2>&1; then fail "launchd still has the service"; fi
if sudo test -e "$unit"; then fail "$unit is still there"; fi
echo "ALL PASSED"
