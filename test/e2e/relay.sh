#!/usr/bin/env bash
# Tests a device as a relay, through real Linux NAT routers in containers. Needs Docker.
# Two devices sit behind NATs that use a random port per destination, so they
# cannot reach each other directly. A third has a public address.
#   - a device carries only once an admin made it a relay and it was started to
#   - traffic then goes through it, and goes on when the server is stopped
#   - a device that can be reached directly is not sent to through a relay
#   - a relay that is shut down says so and the server carries again at once;
#     one that is cut off is given up within seconds; when it is back, it carries
#   - a relay that is taken away is used no longer
set -euo pipefail
cd "$(dirname "$0")/../.."
base=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
image=knock-knock-nat-test
id=knock-relay-$$
tmp=$(mktemp -d)
cleanup() {
  ids=$(docker ps -aq --filter "name=^$id-") && [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1
  nets=$(docker network ls -q --filter "name=^$id-") && [ -n "$nets" ] && docker network rm $nets >/dev/null 2>&1
  rm -rf "$tmp"
}
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
mkdir "$tmp/bin"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$tmp/bin/" ./cmd/... &
printf 'FROM %s\nRUN apk add -q --no-cache iptables\n' "$base" | docker build -q -t $image - >/dev/null
wait $!

wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what"; return 1; }
ex() { local c=$1; shift; docker exec "$id-$c" "$@"; }
start() { docker run -d --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
    -v "$tmp/bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin --name "$id-$1" --network "$id-$2" $image "${@:3}" >/dev/null; }
ip_on() { docker inspect -f "{{(index .NetworkSettings.Networks \"$id-$2\").IPAddress}}" "$id-$1"; }
# path <device> <peer>: how the device reaches the peer, as 'knock status'
# says it: "direct", "through r" for the relay, "through a" server, or "-".
path() { ex $1 knock status | awk -v p="$2" '$1 == p { print ($4 == "direct" ? $4 : $4 " " $5) }'; }
path_is() { [ "$(path $1 $2)" = "$3" ]; }
# says <device> <text>: whether its status has the text. The status is read to
# its end first: a grep that stops at the first match would end the pipe
# early, and with pipefail that fails the step now and then.
says() { local out; out=$(ex $1 knock status); grep -q "$2" <<<"$out"; }
up() { docker exec -d $id-$1 sh -c "exec knock up ${2:-} >>/tmp/up.log 2>&1"; }
down() { ex $1 pkill -x knock; wait_for "$1 to stop" sh -c "! docker exec $id-$1 pgrep -x knock"; }
# router <name> <lan> <device>: puts the device behind a NAT.
router() {
  start $1 wan sleep 900
  docker network connect "$id-$2" "$id-$1"
  local out; out=$(ex $1 ip -o -4 addr | grep "$(ip_on $1 wan)/" | awk '{print $2}')
  ex $1 iptables -t nat -A POSTROUTING -o $out -j MASQUERADE --random-fully
  # Like the internet, do not carry packets to private addresses.
  ex $1 iptables -A FORWARD -o $out ! -d "$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$id-wan")" -j DROP
  ex $1 iptables -A FORWARD -i $out -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
  ex $1 iptables -A INPUT -i $out -p udp -j DROP
  start $3 $2 sleep 900
  ex $3 ip route replace default via "$(ip_on $1 $2)"
}
trap 'c=$?; [ $c -eq 0 ] || for d in a b r; do echo "--- $d"; ex $d knock status || true; ex $d tail -25 /tmp/up.log || true; done; cleanup' EXIT

docker network create "$id-wan" >/dev/null
# Internal networks keep the Docker host from routing around the NAT.
for n in la lb; do docker network create --internal "$id-$n" >/dev/null; done
start srv wan sleep 900
addr=$(ip_on srv wan):8443
serve() { docker exec -d $id-srv sh -c "exec knock-server --data /data --advertise $addr >>/tmp/log 2>&1"; }
serve
router ra la a & p1=$!
router rb lb b
wait $p1
for d in c r; do start $d wan sleep 900; done
if ex a ping -c1 -W1 "$(ip_on b lb)" >/dev/null; then echo "FAILED: test networks are not isolated"; exit 1; fi
wait_for "server" ex srv grep -q knock:// /tmp/log
ex srv grep -o 'knock://.*' /tmp/log | docker exec -i $id-a knock create - >/dev/null
for d in a b c r; do
  ex a knock invite 2>/dev/null | docker exec -i $id-$d knock join - --name $d >/dev/null
done
# The relay is no party to any rule: it opens nothing and nothing opens it.
printf 'allow a -> b: any\nallow b -> a: any\nallow a -> c: any\n' | docker exec -i $id-a knock policy apply - --yes >/dev/null
for d in a b c r; do up $d; done
wait_for "first ping" ex a ping -c1 -W1 100.80.0.2
sleep 8 # long enough for a direct path to appear if it could
path_is a b "through a" || { echo "FAILED: the path between two hard NATs is '$(path a b)', not through a server"; exit 1; }
echo "two hard NATs: $(path a b) server"

echo "== a device carries only once an admin made it a relay, and it agreed"
ex a knock relay add r --yes | tail -2
wait_for "r to learn that it was made a relay" sh -c "docker exec $id-r knock status | grep -q 'was not started to be one'"
sleep 6
path_is a b "through a" || { echo "FAILED: sent through a device that did not agree: '$(path a b)'"; exit 1; }
ex a ping -c5 -i0.2 -W1 100.80.0.2 | grep ' 0% packet loss'
echo "not started with --relay: still $(path a b) server"

echo "== started with --relay, it carries"
down r
up r --relay
began=$(date +%s)
wait_for "a path through the relay" path_is a b "through r"
wait_for "the path back through the relay" path_is b a "through r"
echo "through the relay after $(($(date +%s) - began)) s"
ex a ping -c20 -i0.2 -W1 100.80.0.2 | grep ' 0% packet loss'
ex r knock status | grep 'This device is a relay'
says r 'In the last half minute for 2 of them' || { echo "FAILED: the relay does not say whom it carries for"; ex r knock status; exit 1; }
says r 'Devices with no access to or from this one: 3' || { echo "FAILED: the relay is connected to devices"; ex r knock status; exit 1; }
ex a knock status | grep 'Relays it can send through'
ex a knock doctor b | grep 'Connected through r'

echo "== a device that can be reached directly is reached directly"
wait_for "a ping to the public device" ex a ping -c1 -W1 100.80.0.3
wait_for "a direct path to the public device" path_is a c direct
echo "the public device: $(path a c)"

echo "== with the server stopped, traffic goes on"
ex srv pkill -x knock-server
wait_for "a to notice" sh -c "docker exec $id-a knock status | grep -q 'Server: not connected'"
sleep 3
ex a ping -c40 -i0.25 -W1 100.80.0.2 | grep ' 0% packet loss'
path_is a b "through r" || { echo "FAILED: the path is '$(path a b)' without the server"; exit 1; }
# Long enough for WireGuard to want new keys, which it gets through the relay too.
serve
wait_for "the server to be back" sh -c "docker exec $id-a knock status | grep -q 'Server: connected'"
wait_for "b to be back at the server" sh -c "docker exec $id-b knock status | grep -q 'Server: connected'"

echo "== a relay that is shut down says so, and the server carries again at once"
ex a ping -c40 -i0.25 -W2 100.80.0.2 >"$tmp/ping" & p=$!
sleep 2
down r
wait $p || true
grep loss "$tmp/ping"
lost=$(grep -o '[0-9]*% packet loss' "$tmp/ping" | cut -d% -f1)
[ "$lost" -le 5 ] || { echo "FAILED: $lost% lost when the relay was shut down"; exit 1; }
wait_for "the path to go back to a server" path_is a b "through a"

echo "== when it is back, it carries again"
up r --relay
began=$(date +%s)
wait_for "the path through the relay again" path_is a b "through r"
echo "through the relay again after $(($(date +%s) - began)) s"
ex a ping -c10 -i0.2 -W1 100.80.0.2 | grep ' 0% packet loss'

echo "== a relay that is cut off says nothing, and is given up within seconds"
ex a ping -c60 -i0.25 -W2 100.80.0.2 >"$tmp/ping" & p=$!
sleep 2
ex r pkill -9 -x knock
wait $p || true
grep loss "$tmp/ping"
lost=$(grep -o '[0-9]*% packet loss' "$tmp/ping" | cut -d% -f1)
[ "$lost" -le 40 ] || { echo "FAILED: $lost% lost when the relay was cut off"; exit 1; }
wait_for "the path to go back to a server" path_is a b "through a"
ex a ping -c10 -i0.2 -W1 100.80.0.2 | grep ' 0% packet loss'
ex r ip link del knock0 2>/dev/null || true # what a clean stop would have removed
up r --relay
wait_for "the path through the relay a third time" path_is a b "through r"
ex a ping -c10 -i0.2 -W1 100.80.0.2 | grep ' 0% packet loss'

echo "== a relay that is taken away is used no longer"
ex a ping -c30 -i0.25 -W2 100.80.0.2 >"$tmp/ping" & p=$!
sleep 2
ex a knock relay remove r --yes | tail -1
wait $p || true
grep ' 0% packet loss' "$tmp/ping" || { echo "FAILED: packets were lost when the relay was taken away"; cat "$tmp/ping"; exit 1; }
wait_for "the path to leave the relay" path_is a b "through a"
! says r 'This device is a relay' || { echo "FAILED: it still says it is a relay"; exit 1; }
ex a knock relay list
ex a knock status | sed -n '1,8p'
echo "ALL PASSED"
