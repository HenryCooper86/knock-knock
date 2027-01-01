#!/usr/bin/env bash
# Updates knk with 'knk update' on Debian and Fedora, in containers that run a
# real systemd: from a place that stands in for GitHub, with releases signed by
# a key made for this test. Tries every way that knk can have been installed
# there, releases that are not real, and one that does not work. Needs Docker
# and ssh-keygen. Cleans up only what it creates.
set -euo pipefail
cd "$(dirname "$0")/../.."
debian=${KNOCK_E2E_DEBIAN:-debian:13-slim}
fedora=${KNOCK_E2E_FEDORA:-fedora:45}
id=knock-update-$$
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
printf 'package main\n\nimport "os"\n\nfunc init() {\n\tif len(os.Args) > 1 && os.Args[1] == "up" {\n\t\tprintln("broken on purpose")\n\t\tos.Exit(1)\n\t}\n}\n' >"$bin/9.9.2-src/cmd/knk/broken.go"
mkdir -p "$bin/hub/download" "$bin/place"
printf 'package main\n\nimport "net/http"\n\nfunc main() { panic(http.ListenAndServe("localhost:8099", http.FileServer(http.Dir("/hub")))) }\n' >"$bin/place/main.go"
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
  wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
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
  refused 'not signed with a key that this knk knows' knk update --yes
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
