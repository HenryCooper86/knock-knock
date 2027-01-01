#!/usr/bin/env bash
# Updates knk with 'knk update', and a server with 'knock-server update', on
# Debian and Fedora, in containers that run a real systemd: from a place that
# stands in for GitHub, with releases signed by a key made for this test. Tries
# every way that they can have been installed there, releases that are not real,
# and one that does not work. Then updates a network of three servers while it
# is being changed. Needs Docker and ssh-keygen. Cleans up only what it creates.
set -euo pipefail
cd "$(dirname "$0")/../.."
debian=${KNOCK_E2E_DEBIAN:-debian:13-slim}
fedora=${KNOCK_E2E_FEDORA:-fedora:45}
id=knock-update-$$
bin=$(mktemp -d)
cleanup() {
  docker rm -f $id-debian $id-fedora $id-s1 $id-s2 $id-s3 >/dev/null 2>&1 || true
  docker network rm $id >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
GOTOOLCHAIN=go$(sed -n 's/^go //p' go.mod)
GIT_DIR=$(git rev-parse --absolute-git-dir) # the copies below have none
export GOTOOLCHAIN GIT_DIR
for k in ours other; do ssh-keygen -q -t ed25519 -N '' -C $k -f "$bin/$k"; done
# The same source under other versions, with this test's key and place.
copy() {
  mkdir "$bin/$1-src"
  git ls-files -z -co --exclude-standard -- cmd internal release go.mod go.sum LICENSE | tar -c --null -T - | tar -x -C "$bin/$1-src"
  sed -i.old "s/^var Knock = .*/var Knock = \"$1\"/" "$bin/$1-src/internal/version/version.go"
  sed -i.old 's#^var base = .*#var base = "http://localhost:8099"#' "$bin/$1-src/internal/update/update.go"
  grep -q localhost:8099 "$bin/$1-src/internal/update/update.go"
  echo "release@knock-knock namespaces=\"knock-release\" $(cat "$bin/ours.pub")" >"$bin/$1-src/internal/update/signers"
}
for v in 9.9.0 9.9.1 9.9.2; do copy $v; done
# The server's settings and its unit change too, as they might one day.
for v in 9.9.1 9.9.2; do
  echo "# New in $v." >>"$bin/$v-src/release/linux/knock-server.conf"
  sed -i.old "s/^Description=.*/& $v/" "$bin/$v-src/release/linux/knock-server.service"
done
printf 'package main\n\nimport "os"\n\nfunc init() {\n\tif len(os.Args) > 1 && os.Args[1] == "up" {\n\t\tprintln("broken on purpose")\n\t\tos.Exit(1)\n\t}\n}\n' >"$bin/9.9.2-src/cmd/knk/broken.go"
# This one starts, and ends a moment later.
printf 'package main\n\nimport (\n\t"os"\n\t"time"\n)\n\nfunc init() {\n\tif len(os.Args) > 1 && os.Args[1] == "--data" {\n\t\ttime.AfterFunc(3*time.Second, func() {\n\t\t\tprintln("broken on purpose")\n\t\t\tos.Exit(1)\n\t\t})\n\t}\n}\n' >"$bin/9.9.2-src/cmd/knock-server/broken.go"
mkdir -p "$bin/hub/download" "$bin/place"
# The place, or with the name of a file somebody else who has locked it.
cat >"$bin/place/main.go" <<'GO'
package main

import (
	"fmt"
	"net/http"
	"os"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) == 1 {
		panic(http.ListenAndServe("localhost:8099", http.FileServer(http.Dir("/hub"))))
	}
	f, err := os.OpenFile(os.Args[1], os.O_RDWR, 0)
	if err == nil {
		err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK})
	}
	if err != nil {
		panic(err)
	}
	os.WriteFile("/tmp/holder", fmt.Append(nil, os.Getpid()), 0o600)
	time.Sleep(time.Hour)
}
GO
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$bin/serve" "$bin/place/main.go"
pids=()
for v in 9.9.0 9.9.1 9.9.2; do (
  cd "$bin/$v-src" && go run ./release build "$bin/hub/download/v$v" "linux/$arch" >/dev/null
  ssh-keygen -q -Y sign -n knock-release -f "$bin/ours" "$bin/hub/download/v$v/SHA256SUMS" 2>/dev/null
) & pids+=($!); done
image() { # name, what to start from, how to get systemd
  docker image inspect "$1" >/dev/null 2>&1 || printf 'FROM %s\nRUN %s\n' "$2" "$3" | docker build -q -t "$1" - >/dev/null
}
image knock-knock-systemd-test "$debian" 'apt-get update && apt-get install -y --no-install-recommends systemd && rm -rf /var/lib/apt/lists/*' & pids+=($!)
image knock-knock-systemd-fedora-test "$fedora" 'dnf install -y systemd && dnf clean all' & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
# The newest one, signed by somebody else.
cp -R "$bin/hub/download/v9.9.1" "$bin/forged"
rm "$bin/forged/SHA256SUMS.sig"
ssh-keygen -q -Y sign -n knock-release -f "$bin/other" "$bin/forged/SHA256SUMS" 2>/dev/null

try() { # a system, its image, the end of a package's name, and how to install and remove
  local system=$1 image=$2 kind=$3 install=$4 remove=$5 c=$id-$1
  a() { docker exec "$c" "$@"; }
  fail() { echo "FAILED on $system: $1" >&2; a journalctl -u knock -u knock-server -n 30 --no-pager >&2 || true; exit 1; }
  wait_for() { local what=$1; shift; for _ in $(seq ${tries:-150}); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
  device() { a knk status --json | grep "\"knock\": \"$1\"" >/dev/null && a knk status | grep 'Server: connected' >/dev/null; }
  is() { [ "$(a "${2:-knk}" version)" = "knk $1" ] || fail "${2:-knk} is $(a "${2:-knk}" version), want $1"; }
  latest() { a sh -c "rm -rf /hub/latest && mkdir /hub/latest && ln -s $1 /hub/latest/download"; }
  refused() { # what it says, and how it is called
    local says=$1 out; shift
    if out=$(a "$@" 2>&1); then fail "did not refuse: $out"; fi
    grep -F -- "$says" <<<"$out" >/dev/null || fail "says: $out"
  }
  docker run -d -v "$bin:/k:ro" --name "$c" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp "$image" /lib/systemd/systemd >/dev/null
  wait_for "systemd" sh -c "docker exec $c systemctl is-system-running | grep -E 'running|degraded'"
  a cp -R /k/hub /hub
  docker exec -d "$c" /k/serve
  a sh -c "$install /hub/download/v9.9.0/*$kind" >/dev/null 2>&1
  a sed -i 's/^ADVERTISE=.*/ADVERTISE=localhost:8443/' /etc/knock-server.conf
  a systemctl enable --now knock-server 2>/dev/null
  a journalctl -u knock-server --no-pager -o cat | grep -o 'knock://[^ ]*' | docker exec -i "$c" knk create - >/dev/null
  a knk invite 2>/dev/null | grep -o 'knock://.*' | docker exec -i "$c" knk join - --name a >/dev/null
  a knk service install --relay --port 41999 >/dev/null
  wait_for "the device to connect" device 9.9.0

  echo "== nothing newer"
  latest /hub/download/v9.9.0
  a knk update --yes | grep 'nothing to install' >/dev/null || fail "does not say that there is nothing"

  echo "== releases that are not real"
  latest /k/forged
  refused 'not signed with a key that this program knows' knk update --yes
  latest /hub/download/v9.9.1
  a sh -c "mkdir /kept && cp -a /hub/download/v9.9.1/*$kind /hub/download/v9.9.1/*.tar.gz /kept/ && for f in /hub/download/v9.9.1/knk*; do echo evil >>\$f; done"
  refused 'is not the file that was signed' knk update --yes
  a sh -c 'cp -a /kept/* /hub/download/v9.9.1/'
  is 9.9.0
  device 9.9.0 || fail "the service changed"

  echo "== the package, and the terminal is gone in the middle"
  a knk update --check | grep 'To install it: sudo knk update' >/dev/null || fail "does not say how"
  if docker exec -u 1000 "$c" knk update --yes >/dev/null 2>&1; then fail "somebody who is not root could"; fi
  a sh -c 'echo n | knk update' >/dev/null 2>&1 && fail "installed it although the answer was no"
  is 9.9.0
  a sh -c 'knk update --yes >/tmp/said 2>&1 & p=$!; i=0; while [ ! -e /opt/knock-knock/knock.before ] && [ $i -lt 300 ]; do i=$((i+1)); sleep 0.05; done; [ -e /opt/knock-knock/knock.before ] || exit 9; kill -HUP $p; wait $p' || fail "the update ended with $?: $(a cat /tmp/said)"
  a grep 'knk is 9.9.1 now' /tmp/said >/dev/null || fail "said: $(a cat /tmp/said)"
  is 9.9.1
  device 9.9.1 || fail "the service does not run the newer one"
  a grep -F -- 'up --relay --port 41999' /etc/systemd/system/knock.service >/dev/null || fail "the device's choices are gone"

  echo "== a package with a knk that does not work"
  latest /hub/download/v9.9.2
  refused 'the service does not run it' knk update --yes
  device 9.9.1 || fail "the one before does not run again"

  echo "== just the program"
  # Removing the package also takes the service and its program away.
  a sh -c "$remove knk" >/dev/null 2>&1
  a sh -c 'mkdir -p /opt/tools && tar -xzf /hub/download/v9.9.0/knk_*_linux_*.tar.gz -C /tmp && cp /tmp/knk_*/knk /opt/tools/real-knk && ln -s /opt/tools/real-knk /usr/local/bin/knk'
  a knk service install --relay --port 41999 >/dev/null
  wait_for "the device to connect" device 9.9.0
  refused 'so this knk stays as it is too' knk update --yes
  is 9.9.0
  device 9.9.0 || fail "the one before does not run again"
  latest /hub/download/v9.9.1
  a knk update --yes
  is 9.9.1
  a test -L /usr/local/bin/knk || fail "the link was replaced, and not what it leads to"
  device 9.9.1 || fail "the service does not run the newer one"
  a sh -c '[ "$(ls -A /opt/tools)" = real-knk ] && [ "$(ls -A /opt/knock-knock)" = knock ]' || fail "left behind: $(a ls -A /opt/tools /opt/knock-knock)"

  echo "== while the service is stopped"
  a sh -c 'cp /tmp/knk_*/knk /opt/tools/real-knk && knk service update --downgrade && systemctl stop knock' >/dev/null
  a knk update --yes | grep 'stopped and stays so' >/dev/null || fail "does not say that the service is stopped"
  is 9.9.1
  if a systemctl is-active knock >/dev/null; then fail "started a service that was stopped"; fi
  a knk service update >/dev/null
  wait_for "the device to run the newer knk" device 9.9.1

  echo "== without a service, by somebody who is not root"
  a knk service remove >/dev/null
  a sh -c 'mkdir /home/someone && cp /tmp/knk_*/knk /home/someone/ && chown -R 1000 /home/someone'
  docker exec -u 1000 "$c" /home/someone/knk update --yes >/dev/null
  is 9.9.1 /home/someone/knk
  a sh -c '[ "$(ls -A /home/someone)" = knk ]' || fail "left behind: $(a ls -A /home/someone)"

  echo "== the server: what it refuses"
  runs() { # the service runs this one, and it is the one that is installed
    a systemctl is-active --quiet knock-server && [ "$(a sh -c '/proc/$(systemctl show -p MainPID --value knock-server)/exe --version; knock-server --version' | sort -u)" = "knock-server $1" ]
  }
  latest /hub/download/v9.9.0
  a knock-server update --yes | grep 'nothing to install' >/dev/null || fail "does not say that there is nothing for the server"
  latest /k/forged
  refused 'not signed with a key that this program knows' knock-server update --yes
  latest /hub/download/v9.9.1
  a knock-server update --check | grep 'To install it: sudo knock-server update' >/dev/null || fail "does not say how to update the server"
  if docker exec -u 1000 "$c" knock-server update --yes >/dev/null 2>&1; then fail "somebody who is not root could update the server"; fi
  a sh -c 'echo n | knock-server update' >/dev/null 2>&1 && fail "updated the server although the answer was no"
  a mv /hub/download/v9.9.0 /hub/away
  refused 'there would be no way back' knock-server update --yes
  a mv /hub/away /hub/download/v9.9.0
  if [ "$kind" = .deb ]; then
    docker exec -d "$c" /k/serve /var/lib/dpkg/lock-frontend
    wait_for "somebody else to install something" a test -e /tmp/holder
    refused 'nothing was changed' knock-server update --yes
    a sh -c 'kill $(cat /tmp/holder)'
  fi
  a sh -c 'mkdir -p /run/systemd/system/knock-server.service.d /opt/other && cp /usr/bin/knock-server /opt/other/ && printf "[Service]\nExecStart=\nExecStart=/opt/other/knock-server --data /var/lib/knock-server --advertise localhost:8443\n" >/run/systemd/system/knock-server.service.d/other.conf && systemctl daemon-reload && systemctl restart knock-server'
  refused 'the service runs /opt/other/knock-server' knock-server update --yes
  a sh -c 'rm -r /run/systemd/system/knock-server.service.d /opt/other && systemctl daemon-reload && systemctl restart knock-server'
  runs 9.9.0 || fail "the server is not the one it was"

  echo "== a server that ends a moment after it started"
  settings=$(a cat /etc/knock-server.conf)
  latest /hub/download/v9.9.2
  if [ "$kind" = .deb ]; then # and somebody else installs something when it goes back
    docker exec -d "$c" sh -c 'rm -f /tmp/holder; knock-server update --yes >/tmp/said 2>&1; echo "ended with $?" >>/tmp/said'
    wait_for "the one that does not work" sh -c "docker exec $c knock-server --version | grep 9.9.2 && ! docker exec $c sh -c 'ls -d /var/cache/knk-update-*'"
    docker exec -d "$c" /k/serve /var/lib/dpkg/lock-frontend
    tries=400 wait_for "it to try again" a grep 'Trying again' /tmp/said
    a sh -c 'kill $(cat /tmp/holder)'
    tries=400 wait_for "it to go back" a grep 'ended with' /tmp/said
    a grep 'this server is knock-server 9.9.0 again' /tmp/said >/dev/null && a grep 'ended with 1' /tmp/said >/dev/null || fail "said: $(a cat /tmp/said)"
  else
    refused 'this server is knock-server 9.9.0 again' knock-server update --yes
  fi
  runs 9.9.0 || fail "the server before does not run again"
  [ "$(a cat /etc/knock-server.conf)" = "$settings" ] || fail "going back changed the server's settings"
  a systemctl show -p Description --value knock-server | grep '9\.9' >/dev/null && fail "the unit is not the one from before"

  echo "== the server, and the terminal is gone in the middle"
  latest /hub/download/v9.9.1
  a sh -c 'knock-server update --yes >/tmp/said 2>&1 & p=$!; i=0; while ! ls -d /var/cache/knk-update-* >/dev/null 2>&1 && [ $i -lt 600 ]; do i=$((i+1)); sleep 0.05; done; kill -HUP $p; kill -INT $p; wait $p' || fail "the server's update ended with $?: $(a cat /tmp/said)"
  a grep 'knock-server is 9.9.1 now' /tmp/said >/dev/null || fail "said: $(a cat /tmp/said)"
  runs 9.9.1 || fail "the newer server does not run"
  [ "$(a cat /etc/knock-server.conf)" = "$settings" ] || fail "the server's settings changed"
  a systemctl show -p Description --value knock-server | grep '9\.9\.1' >/dev/null || fail "the unit is not the new one"
  a sh -c '! ls -d /var/cache/knk-update-* 2>/dev/null' || fail "left behind in /var/cache"
  a knk server list | grep 'and runs knock 9.9.1' >/dev/null || fail "the list says: $(a knk server list)"

  echo "== a server that fails already, one that is stopped, and one without the package"
  if [ "$kind" = .deb ]; then a sh -c 'dpkg --force-confold -i /hub/download/v9.9.0/knock-server_*.deb' >/dev/null 2>&1; else a sh -c 'rpm -U --oldpackage --nosignature /hub/download/v9.9.0/knock-server-*.rpm' >/dev/null 2>&1; fi
  runs 9.9.0 || fail "could not go back for the test"
  a knk server list | grep 'runs an older knock than 9.9.1' >/dev/null || fail "does not say that the server is behind: $(a knk server list)"
  a sh -c 'cp -p /etc/knock-server.conf /tmp/settings && sed -i "s/^LISTEN=.*/LISTEN=nowhere/" /etc/knock-server.conf && systemctl restart --no-block knock-server'
  wait_for "the server to fail" sh -c "docker exec $c systemctl show -p ActiveState --value knock-server | grep activating"
  refused 'still fails, as it did before' knock-server update --yes
  a sh -c 'cp -p /tmp/settings /etc/knock-server.conf && systemctl restart knock-server'
  runs 9.9.1 || fail "the server that failed is not new"
  if [ "$kind" = .deb ]; then a sh -c 'dpkg --force-confold -i /hub/download/v9.9.0/knock-server_*.deb' >/dev/null 2>&1; else a sh -c 'rpm -U --oldpackage --nosignature /hub/download/v9.9.0/knock-server-*.rpm' >/dev/null 2>&1; fi
  a systemctl stop knock-server
  a knock-server update --yes | grep 'was not running before' >/dev/null || fail "does not say that the server is stopped"
  if a systemctl is-active knock-server >/dev/null; then fail "started a server that was stopped"; fi
  [ "$(a knock-server --version)" = "knock-server 9.9.1" ] || fail "the stopped server is not new"
  a sh -c 'mkdir /opt/server && tar -xzf /hub/download/v9.9.0/knock-server_*_linux_*.tar.gz -C /tmp && cp /tmp/knock-server_*/knock-server /opt/server/'
  a /opt/server/knock-server update --yes | grep 'until you restart it' >/dev/null || fail "does not say that it has to be restarted"
  a sh -c '[ "$(/opt/server/knock-server --version)" = "knock-server 9.9.1" ] && [ "$(ls -A /opt/server)" = knock-server ]' || fail "left behind: $(a ls -A /opt/server)"
  echo "PASSED on $system"
}

three() { # servers of one network, each on a machine of its own
  in_() { local s=$1; shift; docker exec "$id-$s" "$@"; }
  fail() { echo "FAILED with three servers: $1" >&2; for s in s1 s2 s3; do echo "--- $s"; in_ $s journalctl -u knock-server -n 20 --no-pager || true; done >&2; exit 1; }
  wait_for() { local what=$1; shift; for _ in $(seq 300); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
  docker network create $id >/dev/null
  for s in s1 s2 s3; do
    docker run -d -v "$bin:/k:ro" --name $id-$s --network $id --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp knock-knock-systemd-test /lib/systemd/systemd >/dev/null
  done
  for s in s1 s2 s3; do
    wait_for "systemd" sh -c "docker exec $id-$s systemctl is-system-running | grep -E 'running|degraded'"
    in_ $s sh -c 'cp -R /k/hub /hub && mkdir /hub/latest && ln -s /hub/download/v9.9.1 /hub/latest/download && dpkg -i /hub/download/v9.9.0/*.deb' >/dev/null 2>&1
    docker exec -d $id-$s /k/serve
    in_ $s sed -i "s/^ADVERTISE=.*/ADVERTISE=$id-$s:8443/" /etc/knock-server.conf
    in_ $s systemctl enable --now knock-server 2>/dev/null
  done
  claim() { in_ $1 journalctl -u knock-server --no-pager -o cat | grep -o 'knock://[^ ]*'; }
  claim s1 | docker exec -i $id-s1 knk create - >/dev/null
  for s in s2 s3; do claim $s | docker exec -i $id-s1 knk server add - --yes >/dev/null; done
  wait_for "the three to settle" sh -c "docker exec $id-s1 knk server list | grep 'Any 1 of 3'"
  [ "$(in_ s1 knk server list | grep -c '9\.9\.0$')" = 3 ] || fail "the list says: $(in_ s1 knk server list)"

  echo "== three servers, and one of them is down"
  in_ s3 systemctl stop knock-server
  in_ s1 knock-server update --yes >"$bin/one" 2>&1 & local one=$!
  printf 'y\nn\n' | docker exec -i $id-s2 knock-server update >"$bin/two" 2>&1 & local two=$!
  if wait $one; then fail "updated one that the network needs: $(cat "$bin/one")"; fi
  if wait $two; then fail "updated one that the network needs, although the answer was no: $(cat "$bin/two")"; fi
  for f in one two; do grep 'The network cannot go on while this server restarts' "$bin/$f" >/dev/null || fail "said: $(cat "$bin/$f")"; done
  grep 'leave out --yes' "$bin/one" >/dev/null || fail "said: $(cat "$bin/one")"
  grep 'all the same' "$bin/two" >/dev/null || fail "said: $(cat "$bin/two")"

  echo "== one after the other, while the network is being changed"
  in_ s3 systemctl start knock-server
  docker exec -d $id-s1 sh -c 'while [ ! -e /tmp/enough ]; do if knk invite >/dev/null 2>/tmp/why; then echo ok; else echo "failed: $(cat /tmp/why)"; fi >>/tmp/changes; sleep 0.2; done; echo end >>/tmp/changes'
  for s in s1 s2 s3; do in_ $s knock-server update --yes >"$bin/said" 2>&1 || fail "$s said: $(cat "$bin/said")"; done
  in_ s1 touch /tmp/enough
  wait_for "the changes to end" in_ s1 grep '^end$' /tmp/changes
  echo "$(in_ s1 grep -c '^ok' /tmp/changes) changes were made meanwhile"
  if in_ s1 grep '^failed' /tmp/changes; then fail "the network could not be changed for a moment"; fi
  wait_for "the three to settle" sh -c "docker exec $id-s1 knk server list | grep 'Any 1 of 3'"
  [ "$(in_ s1 knk server list | grep -c '9\.9\.1$')" = 3 ] || fail "the list says: $(in_ s1 knk server list)"
  echo "PASSED with three servers"
}
(try debian knock-knock-systemd-test .deb 'apt-get install -y' 'apt-get remove -y') >"$bin/debian.txt" 2>&1 & first=$!
(try fedora knock-knock-systemd-fedora-test .rpm 'dnf install -y --disablerepo="*"' 'dnf remove -y') >"$bin/fedora.txt" 2>&1 & second=$!
(three) >"$bin/three.txt" 2>&1 & third=$!
code=0
wait $first || code=1
wait $second || code=1
wait $third || code=1
cat "$bin/debian.txt" "$bin/fedora.txt" "$bin/three.txt"
[ $code = 0 ] || { echo "FAILED"; exit 1; }
echo "ALL PASSED"
