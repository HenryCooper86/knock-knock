#!/usr/bin/env bash
# Installs the packages for Debian and Fedora with the tools of each system, in
# containers that run a real systemd: starts a server and a device from them,
# updates both, also while the device is stopped and to a knk that does not work,
# and removes them. Needs Docker. Cleans up only what it creates.
set -euo pipefail
cd "$(dirname "$0")/../.."
debian=${KNOCK_E2E_DEBIAN:-debian:13-slim}
fedora=${KNOCK_E2E_FEDORA:-fedora:45}
id=knock-packages-$$
bin=$(mktemp -d)
cleanup() {
  docker rm -f $id-debian $id-fedora >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
GOTOOLCHAIN=go$(sed -n 's/^go //p' go.mod)
GIT_DIR=$(git rev-parse --absolute-git-dir) # the copies below have none
export GOTOOLCHAIN GIT_DIR
# The same source under another version, as the next release would be.
copy() {
  mkdir "$bin/$1-src"
  git ls-files -z -co --exclude-standard -- cmd internal release go.mod go.sum LICENSE | tar -c --null -T - | tar -x -C "$bin/$1-src"
  sed -i.old "s/^var Knock = .*/var Knock = \"$1\"/" "$bin/$1-src/internal/version/version.go"
}
copy 9.9.1
copy 9.9.2
copy 9.9.3
printf 'package main\n\nimport "os"\n\nfunc init() {\n\tif len(os.Args) > 1 && os.Args[1] == "up" {\n\t\tprintln("broken on purpose")\n\t\tos.Exit(1)\n\t}\n}\n' >"$bin/9.9.3-src/cmd/knk/broken.go"
pids=()
go run ./release build "$bin/now" "linux/$arch" >/dev/null & pids+=($!)
for v in 9.9.1 9.9.2 9.9.3; do (cd "$bin/$v-src" && go run ./release build "$bin/$v" "linux/$arch" >/dev/null) & pids+=($!); done
image() { # name, what to start from, how to get systemd
  docker image inspect "$1" >/dev/null 2>&1 || printf 'FROM %s\nRUN %s\n' "$2" "$3" | docker build -q -t "$1" - >/dev/null
}
image knock-knock-systemd-test "$debian" 'apt-get update && apt-get install -y --no-install-recommends systemd && rm -rf /var/lib/apt/lists/*' & pids+=($!)
image knock-knock-systemd-fedora-test "$fedora" 'dnf install -y systemd && dnf clean all' & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done

try() { # a system, its image, the end of a package's name, and how to install and remove
  local system=$1 image=$2 kind=$3 install=$4 remove=$5 c=$id-$1
  a() { docker exec "$c" "$@"; }
  fail() { echo "FAILED on $system: $1" >&2; a journalctl -u knock -u knock-server -n 40 --no-pager >&2 || true; exit 1; }
  wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
  get() { a sh -c "$install /k/$1/*$kind"; }
  device() { a knk status --json | grep "\"knock\": \"$1\"" >/dev/null && a knk status | grep 'Server: connected' >/dev/null; }
  server() { # it runs, as someone who is not root, and from the file that is there now
    a systemctl is-active --quiet knock-server || fail "the server does not run"
    a sh -c 'p=/proc/$(systemctl show -p MainPID --value knock-server); [ "$(stat -c %u $p)" != 0 ] && [ "$(sha256sum <$p/exe)" = "$(sha256sum </usr/bin/knock-server)" ]' || fail "the server runs as root, or from an old file"
  }
  docker run -d -v "$bin:/k:ro" --name "$c" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp "$image" /lib/systemd/systemd >/dev/null
  wait_for "systemd" sh -c "docker exec $c systemctl is-system-running | grep -E 'running|degraded'"

  echo "== install"
  get now
  now=$(a knk version | cut -d' ' -f2)
  if a systemctl start knock-server; then fail "started without an address"; fi
  a journalctl -u knock-server --no-pager | grep -- '--advertise is required' >/dev/null || fail "does not say why it did not start"
  a systemctl stop knock-server
  a cp -p /etc/knock-server.conf /tmp/settings
  a sed -i 's/^ADVERTISE=.*/ADVERTISE=localhost:8443/; s/^LISTEN=/#&/' /etc/knock-server.conf
  a systemctl start knock-server
  a journalctl -u knock-server --no-pager | grep 'listening.*:8443 ' >/dev/null || fail "without a port in the settings it is not 8443"
  a systemctl stop knock-server
  a cp -p /tmp/settings /etc/knock-server.conf

  echo "== the server, on the data of one that root ran by hand, and a port below 1024"
  a sh -c 'rm -rf /var/lib/knock-server /var/lib/private/knock-server; timeout 2 knock-server --advertise localhost:443 --listen :443 >/tmp/by-hand 2>&1 || true'
  a sh -c 'sed -i "s/^ADVERTISE=.*/ADVERTISE=localhost:443/; s/^LISTEN=.*/LISTEN=:443/" /etc/knock-server.conf'
  a systemctl enable --now knock-server
  server
  link=$(a journalctl -u knock-server --no-pager -o cat | grep -o 'knock://[^ ]*' | tail -1)
  [ "$link" = "$(a grep -o 'knock://[^ ]*' /tmp/by-hand)" ] || fail "the server did not go on with the data that was there"
  a sh -c '[ "$(stat -Lc %a /var/lib/knock-server)" = 700 ]' || fail "others can look at the server's data"

  writes=$(a sh -c 'p=$(systemctl show -p MainPID --value knock-server); nsenter -t $p -m -S $(stat -c %u /proc/$p) -G $(stat -c %g /proc/$p) sh -c "find / -path /proc -prune -o -type d -writable -print 2>/dev/null"' || true)
  grep -x /var/lib/private/knock-server <<<"$writes" >/dev/null || fail "could not see what the server may write to: $writes"
  if grep -vE '^(/var/lib/private/knock-server|/tmp|/var/tmp)(/|$)' <<<"$writes"; then fail "the server may write to more than its own folder"; fi

  echo "== a device"
  docker exec -i "$c" knk create - <<<"$link" >/dev/null
  a knk invite 2>/dev/null | grep -o 'knock://.*' | docker exec -i "$c" knk join - --name a
  a knk service install --relay --port 41999
  wait_for "the device to connect" device "$now"

  echo "== newer packages"
  get 9.9.1
  server
  wait_for "the device to run the newer knk" device 9.9.1
  a grep '^ADVERTISE=localhost:443$' /etc/knock-server.conf >/dev/null || fail "the settings are gone"
  a grep -F -- 'up --relay --port 41999' /etc/systemd/system/knock.service >/dev/null || fail "the device's choices are gone"

  echo "== taking over, by hand"
  a systemctl stop knock-server
  a knock-server --take-over
  a systemctl start knock-server
  server
  wait_for "the device to connect again" device 9.9.1

  echo "== a newer knk while the device is stopped"
  a systemctl stop knock
  get 9.9.2
  if a systemctl is-active knock; then fail "the package started a service that was stopped"; fi
  a knk service update
  wait_for "the device to run the newer knk" device 9.9.2

  echo "== a knk that does not work"
  get 9.9.3 || fail "the package could not be installed"
  [ "$(a knk version)" = "knk 9.9.3" ] || fail "the command is not the new one"
  wait_for "the knk before to run again" device 9.9.2
  a journalctl -u knock --no-pager | grep "broken on purpose" >/dev/null || fail "the broken one was never started"
  server

  echo "== remove, also what a broken-off update leaves"
  a touch /opt/knock-knock/knock.before
  a sh -c "$remove knk knock-server"
  if a systemctl is-active knock knock-server; then fail "something still runs"; fi
  left=$(a sh -c 'ls -d /opt/knock-knock /usr/bin/knk /usr/bin/knock-server /usr/lib/systemd/system/knock-server.service /etc/systemd/system/knock.service /etc/systemd/system/multi-user.target.wants/knock* /usr/share/doc/knk /usr/share/doc/knock-server 2>/dev/null' || true)
  [ -z "$left" ] || fail "left behind: $left"
  a sh -c 'ls /var/lib/knock-knock/* /var/lib/knock-server/server.db >/dev/null && grep -r localhost:443 /etc/knock-server.conf*' || fail "keys or settings are gone"
  if [ "$system" = debian ]; then
    a dpkg --purge knk knock-server
    a sh -c 'ls /var/lib/knock-knock/* /var/lib/knock-server/server.db >/dev/null && ! ls /etc/knock-server.conf 2>/dev/null' || fail "purging took the keys, or left the settings"
  fi
  echo "PASSED on $system"
}
(try debian knock-knock-systemd-test .deb 'apt-get install -y' 'apt-get remove -y') >"$bin/debian.txt" 2>&1 & first=$!
(try fedora knock-knock-systemd-fedora-test .rpm 'dnf install -y --disablerepo="*"' 'dnf remove -y') >"$bin/fedora.txt" 2>&1 & second=$!
code=0
wait $first || code=1
wait $second || code=1
cat "$bin/debian.txt" "$bin/fedora.txt"
[ $code = 0 ] || { echo "FAILED"; exit 1; }
echo "ALL PASSED"
