#!/usr/bin/env bash
# Runs knock as a real systemd service in a Linux container: installs it,
# updates it, and updates it to one that does not start. Needs Docker, and a
# container with more rights than the other tests. Cleans up only what it creates.
set -euo pipefail # so no "grep -q" at the end of a pipe: it stops reading early, which can fail the rest
cd "$(dirname "$0")/../.."
image=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
debian=${KNOCK_E2E_DEBIAN:-debian:13-slim}
id=knock-service-$$
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then docker logs --tail 15 $id-srv 2>&1 || true; docker exec $id-a journalctl -u knock -n 40 --no-pager 2>&1 || true; fi
  docker rm -f $id-srv $id-a >/dev/null 2>&1 || true
  docker network rm $id >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
sys=knock-knock-systemd-test
docker image inspect $sys >/dev/null 2>&1 || printf 'FROM %s\nRUN apt-get update && apt-get install -y --no-install-recommends systemd && rm -rf /var/lib/apt/lists/*\n' "$debian" | docker build -q -t $sys - >/dev/null

arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
export CGO_ENABLED=0 GOOS=linux GOARCH=$arch
version=github.com/HenryCooper86/knock-knock/internal/version.Knock
# One that can update the service, and cannot run as one.
printf 'package main\n\nimport "os"\n\nfunc init() {\n\tif len(os.Args) > 1 && os.Args[1] == "up" {\n\t\tprintln("broken on purpose")\n\t\tos.Exit(1)\n\t}\n}\n' >"$bin/broken.go"
printf '{"Replace": {"%s/cmd/knk/broken.go": "%s/broken.go"}}' "$PWD" "$bin" >"$bin/overlay.json"
go build -o "$bin/" ./cmd/... & pids=($!)
go build -ldflags "-X $version=9.9.1" -o "$bin/newer" ./cmd/knk & pids+=($!)
go build -ldflags "-X $version=9.9.2" -o "$bin/newest" ./cmd/knk & pids+=($!)
go build -overlay "$bin/overlay.json" -ldflags "-X $version=9.9.3" -o "$bin/broken" ./cmd/knk & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done

docker network create $id >/dev/null
docker run -d --network $id -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin --name $id-srv "$image" knock-server --data /data --advertise $id-srv:8443 >/dev/null
docker run -d --network $id -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin --name $id-a --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp $sys /lib/systemd/systemd >/dev/null
a() { docker exec $id-a "$@"; }
wait_for() { local what=$1; shift; for _ in $(seq 300); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what" >&2; return 1; }
runs() { a knk status --json | grep "\"knock\": \"$1\"" >/dev/null && a knk status | grep 'Server: connected' >/dev/null; }
same() { # the choices, and that nothing is left over
  a grep -F 'ExecStart=/opt/knock-knock/knock up --relay --port 41999' /etc/systemd/system/knock.service >/dev/null || { echo "FAILED: the choices changed"; a cat /etc/systemd/system/knock.service; exit 1; }
  [ "$(a ls -A /opt/knock-knock)" = knock ] || { echo "FAILED: left behind:"; a ls -la /opt/knock-knock; exit 1; }
}

wait_for "systemd" sh -c "docker exec $id-a systemctl is-system-running | grep -E 'running|degraded'"
wait_for "claim link" sh -c "docker logs $id-srv 2>&1 | grep knock://"
docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*' | docker exec -i $id-a knk create - >/dev/null
a knk invite 2>/dev/null | grep -o 'knock://.*' | docker exec -i $id-a knk join - --name a

echo "== install"
if a knk service update 2>/dev/null; then echo "FAILED: updated a service that is not there"; exit 1; fi
a knk service install --relay --port 41999
first=$(a knk version | cut -d' ' -f2)
wait_for "the service to run" runs "$first"
same

echo "== a newer knk"
a /k/newer status | grep 'service update'
a /k/newer service update | tee /dev/stderr | grep "it ran $first" >/dev/null
runs 9.9.1 || { echo "FAILED: it does not run the newer one"; exit 1; }
same
a /k/newer service update | grep already

echo "== the terminal is gone as soon as it starts"
docker exec $id-a sh -c '/k/newest service update >/dev/null 2>&1 & sleep 1; kill -HUP $!; wait $!' || true
wait_for "the newest to run" runs 9.9.2
same

echo "== one that does not start, and another update meanwhile"
docker exec $id-a /k/broken service update >"$bin/said" 2>&1 & first=$!
wait_for "the broken one to be in place" a cmp -s /k/broken /opt/knock-knock/knock
if a /k/newer service update --downgrade; then echo "FAILED: two updates at once"; exit 1; fi
if wait $first; then echo "FAILED: said that a broken one works"; exit 1; fi
cat "$bin/said"
runs 9.9.2 || { echo "FAILED: the one before does not run again"; exit 1; }
same
a journalctl -u knock --no-pager | grep 'broken on purpose' >/dev/null || { echo "FAILED: the broken one was never started"; exit 1; }

echo "== an older one"
if a /k/newer service update; then echo "FAILED: went back without being asked"; exit 1; fi
if a /k/newer status | grep 'service update'; then echo "FAILED: suggested to go back"; exit 1; fi
a /k/newer service update --downgrade
runs 9.9.1 || { echo "FAILED: it does not run the older one"; exit 1; }
same

echo "== no room on the disk for two"
a sh -c 'mkdir /tmp/save && cp -a /opt/knock-knock/. /tmp/save/ && systemctl stop knock && mount -t tmpfs -o size=$(( $(stat -c %s /tmp/save/knock) * 9 / 4 )) tmpfs /opt/knock-knock && cp -a /tmp/save/. /opt/knock-knock/ && systemctl start knock'
wait_for "the service to run again" runs 9.9.1
if a /k/broken service update; then echo "FAILED: said that a broken one works"; exit 1; fi
runs 9.9.1 || { echo "FAILED: the one before does not run again"; exit 1; }
same

echo "== remove"
a knk service remove
wait_for "the service to be gone" sh -c "! docker exec $id-a systemctl is-active knock"
echo "ALL PASSED"
