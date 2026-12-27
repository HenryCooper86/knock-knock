#!/usr/bin/env bash
# Runs the real programs in Linux containers with real network interfaces:
# server + three devices. Needs Docker. Cleans up only what it creates.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
id=knock-e2e-$$
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in srv a b c; do echo "--- $c"; docker logs --tail 20 $id-$c 2>&1 || true; docker exec $id-$c cat /tmp/up.log 2>/dev/null || true; done; fi
  docker rm -f $id-srv $id-a $id-b $id-c >/dev/null 2>&1 || true
  docker network rm $id >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$bin/" ./cmd/...

docker network create $id >/dev/null
common=(-d --network $id -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin)
docker run "${common[@]}" --name $id-srv "$image" knock-server --data /data --advertise $id-srv:8443 >/dev/null & pids=($!)
for c in a b c; do
  docker run "${common[@]}" --name $id-$c --cap-add NET_ADMIN --device /dev/net/tun "$image" sleep 600 >/dev/null & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
in_() { local c=$1; shift; docker exec "$id-$c" "$@"; }
wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what" >&2; return 1; }
up() { docker exec -d $id-$1 sh -c 'exec knock up >/tmp/up.log 2>&1'; }

wait_for "claim link" sh -c "docker logs $id-srv 2>&1 | grep -q knock://"
claim=$(docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*')
echo "$claim" | docker exec -i $id-a knock create -
echo 'allow * -> *: any' | docker exec -i $id-a knock policy apply - --yes

echo "== invite: a and b"
for c in a b; do
  link=$(in_ a knock invite 2>/dev/null | grep -o 'knock://.*')
  echo "$link" | docker exec -i $id-$c knock join - --name $c
  up $c
done
if in_ b knock join "$link" --name b2 2>/dev/null; then echo "FAILED: enrolled twice"; exit 1; fi

echo "== approval: c"
link=$(in_ a knock link | grep -o 'knock://.*')
docker exec -d $id-c sh -c "knock join $link --name c >/tmp/join.log 2>&1"
wait_for "fingerprint" in_ c grep -q approve /tmp/join.log
fp=$(in_ c grep -o 'approve .*' /tmp/join.log | cut -d' ' -f2)
in_ a knock pending
if in_ a knock approve AAAA-BBBB-CCCC-DDDD 2>/dev/null; then echo "FAILED: approved a wrong fingerprint"; exit 1; fi
in_ a knock approve "$fp"
wait_for "c enrolled" in_ c grep -q Enrolled /tmp/join.log
up c
in_ a knock devices

echo "== traffic over real interfaces"
wait_for "a->b" in_ a ping -c1 -W1 100.80.0.2
wait_for "b->c" in_ b ping -c1 -W1 100.80.0.3
wait_for "c->a" in_ c ping -c1 -W1 100.80.0.1
in_ a ping -c3 -i0.2 -s1200 100.80.0.2 | tail -2

echo "== status is limited to root and the operator"
in_ a knock status
if docker exec -u nobody $id-a knock status; then echo "FAILED: nobody read the status"; exit 1; fi

echo "== revoke c"
in_ a knock revoke c
wait_for "a to drop c" sh -c "! docker exec $id-a knock status | grep -q '^c '"
if in_ c ping -c2 -W1 100.80.0.1 >/dev/null; then echo "FAILED: revoked device still connects"; exit 1; fi

echo "== server down: tunnel survives, and so does a device restart"
docker stop -t 2 $id-srv >/dev/null
in_ a ping -c1 -W2 100.80.0.2 >/dev/null
in_ b pkill knock; sleep 1; up b
wait_for "b reconnects without the server" in_ b ping -c1 -W1 100.80.0.1

echo "== server back"
docker start $id-srv >/dev/null
in_ a knock invites
wait_for "a reconnects to the server" sh -c "docker exec $id-a knock status | grep -q 'Server: connected'"

echo "== losing the interface stops the agent instead of leaving it half alive"
in_ b ip link del knock0
wait_for "b to exit" sh -c "! docker exec $id-b pgrep knock"
in_ b grep "interface was closed" /tmp/up.log
echo "ALL PASSED"
