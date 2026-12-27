#!/usr/bin/env bash
# Runs three real servers and two devices in Linux containers, then loses
# servers in every way that matters. Needs Docker. Cleans up only what it creates.
# Its two parts, "failures" and "repairs", run at the same time unless one is named.
set -euo pipefail # so no "grep -q" at the end of a pipe: it stops reading early, which can fail the rest
cd "$(dirname "$0")/../.."
part=${1:-}
if [ -z "$part" ]; then
  out=$(mktemp -d)
  trap 'rm -rf "$out"' EXIT
  "$0" failures >"$out/1" 2>&1 & one=$!
  "$0" repairs >"$out/2" 2>&1 & two=$!
  code=0
  wait $one || code=1
  wait $two || code=1
  cat "$out/1" "$out/2"
  exit $code
fi
image=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
id=knock-$part-$$
all=(s1 s2 s3 s4 a b)
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in "${all[@]}"; do echo "--- $c"; docker logs --tail 15 $id-$c 2>&1 || true; docker exec $id-$c tail -15 /tmp/up.log 2>/dev/null || true; done; fi
  docker rm -f "${all[@]/#/$id-}" >/dev/null 2>&1 || true
  docker rmi $id-image >/dev/null 2>&1 || true
  docker network rm $id >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
# The firewall is for a device that cannot use UDP.
net=knock-knock-nat-test
docker image inspect $net >/dev/null 2>&1 || printf 'FROM %s\nRUN apk add --no-cache iptables\n' "$image" | docker build -q -t $net - >/dev/null
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$bin/" ./cmd/...

docker network create $id >/dev/null
common=(-d --network $id -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin)
pids=()
for s in s1 s2 s3 s4; do
  docker run "${common[@]}" --name $id-$s "$image" knock-server --data /data --advertise $id-$s:8443 >/dev/null & pids+=($!)
done
for c in a b; do
  docker run "${common[@]}" --name $id-$c --cap-add NET_ADMIN --device /dev/net/tun $net sleep 900 >/dev/null & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
in_() { local c=$1; shift; docker exec "$id-$c" "$@"; }
wait_for() { local what=$1; shift; for _ in $(seq 200); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what" >&2; return 1; }
claim() { wait_for "$1's claim link" sh -c "docker logs $id-$1 2>&1 | grep -q knock://"; docker logs $id-$1 2>&1 | grep -o 'knock://[^ ]*'; }
active() { in_ a knock server list | awk '$2=="active"{print $1}' | sed "s/^$id-//;s/:.*//"; }
state() { in_ a knock server list | grep "$id-$1:"; }
now() { date +%s; }
started=$(now)
add() { claim $1 | docker exec -i $id-a knock server add - --yes; }

claim s1 | docker exec -i $id-a knock create -
echo 'allow * -> *: any' | docker exec -i $id-a knock policy apply - --yes
early=$(in_ a knock invite 2>/dev/null | grep -o 'knock://.*') # names only the first server

echo "== three servers"
in_ a knock server list
add s2
add s3 | tee /dev/stderr | grep "Any 1 of 3" >/dev/null
if claim s2 | docker exec -i $id-b env KNOCK_ADMIN_DIR=/tmp/x knock create - 2>/dev/null; then echo "FAILED: claimed a server twice"; exit 1; fi
echo "$early" | docker exec -i $id-a knock join - --name a
in_ a knock invite 2>/dev/null | grep -o 'knock://.*' | docker exec -i $id-b knock join - --name b
# a cannot use UDP, so its traffic needs the relay, through whichever server each reached.
in_ a sh -c 'iptables -A OUTPUT -p udp ! -d 127.0.0.0/8 -j DROP; iptables -A INPUT -p udp ! -s 127.0.0.0/8 -j DROP'
for c in a b; do docker exec -d $id-$c sh -c 'exec knock up >/tmp/up.log 2>&1'; done
wait_for "a->b" in_ a ping -c1 -W1 100.80.0.2
in_ a knock status | sed -n 2,5p

if [ $part = failures ]; then
echo "== the active server loses power"
dead=$(active)
docker kill -s KILL $id-$dead >/dev/null
t=$(now)
wait_for "changes to work again" in_ a knock group b servers
echo "changes work again after about $(( $(now) - t )) s"
wait_for "the relay to work again" in_ a ping -c1 -W1 100.80.0.2
echo "relayed traffic works again after about $(( $(now) - t )) s"
wait_for "the failure to show" sh -c "docker exec $id-a knock server list | grep $id-$dead: | grep -q 'cannot be reached'"
in_ a knock server list
in_ a knock invite 2>/dev/null | grep "$id-s3" >/dev/null # links name every server
docker start $id-$dead >/dev/null
wait_for "the old one to catch up" sh -c "docker exec $id-a knock server list | grep $id-$dead: | grep -q standby"

echo "== the active server is cut off but keeps running"
cut=$(active)
docker network disconnect $id $id-$cut
wait_for "changes to work again" in_ a knock group b none
[ "$(active)" != "$cut" ] || { echo "FAILED: the server that was cut off is still active"; exit 1; }
docker network connect $id $id-$cut
wait_for "it to catch up" sh -c "docker exec $id-a knock server list | grep $id-$cut: | grep -q standby"
wait_for "a->b" in_ a ping -c1 -W1 100.80.0.2

echo "== the active server freezes, with its connections open"
cold=$(active)
docker pause $id-$cold >/dev/null
t=$(now)
wait_for "changes to work again" in_ a knock group b web
echo "changes work again after about $(( $(now) - t )) s"
wait_for "the relay to work again" in_ a ping -c1 -W1 100.80.0.2
echo "relayed traffic works again after about $(( $(now) - t )) s"
wait_for "devices to hear of changes" sh -c "docker exec $id-b knock status | grep -q 'Server: connected' && ! docker exec $id-b knock status | grep 'Server:' | grep -q $id-$cold:"
echo "devices hear of changes again after about $(( $(now) - t )) s"
docker unpause $id-$cold >/dev/null
wait_for "it to step back" sh -c "docker exec $id-a knock server list | grep $id-$cold: | grep -q standby"

echo "== an orderly restart"
docker stop -t 8 $id-$(active) >/dev/null &
in_ a knock group b servers
wait
for s in s1 s2 s3; do docker start $id-$s >/dev/null; done
wait_for "all to work" sh -c "docker exec $id-a knock server list | grep -q 'Any 1 of 3'"

else
echo "== replace a server"
gone=$(active)
docker rm -f $id-$gone >/dev/null
wait_for "the server to be removed" in_ a knock server remove $id-$gone:8443
add s4
wait_for "all to work" sh -c "docker exec $id-a knock server list | grep -q 'Any 1 of 3'"
wait_for "devices to follow" sh -c "docker exec $id-b knock status | grep -q 'Server: connected'"

echo "== lose two of three for good"
left=s4
for s in s1 s2 s3; do docker rm -f $id-$s >/dev/null 2>&1 || true; done
in_ a ping -c1 -W2 100.80.0.2 >/dev/null 2>&1 && { echo "FAILED: this traffic should have needed a server"; exit 1; }
if in_ a timeout 40 knock group b none 2>/tmp/$id.err; then echo "FAILED: changed the network without a majority"; exit 1; fi
cat /tmp/$id.err; rm -f /tmp/$id.err
docker stop -t 5 $id-$left >/dev/null
docker commit $id-$left $id-image >/dev/null
docker rm -f $id-$left >/dev/null
docker run "${common[@]}" --name $id-$left $id-image sh -c "knock-server --data /data --take-over && exec knock-server --data /data --advertise $id-$left:8443" >/dev/null
wait_for "the last server to take over" in_ a knock group b none
for s in $(in_ a knock server list | awk '/cannot be reached/{print $1}'); do in_ a knock server remove $s >/dev/null; done
in_ a knock server list
wait_for "a->b" in_ a ping -c1 -W1 100.80.0.2
in_ a knock revoke b
wait_for "a to drop b" sh -c "! docker exec $id-a knock status | grep -q '^b '"
fi
echo "ALL PASSED in $(( $(now) - started )) s"
