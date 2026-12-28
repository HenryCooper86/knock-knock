#!/usr/bin/env bash
# Tests several devices that lead to one network, in Linux containers. Needs Docker.
#   a: a device    r1, r2: devices that forward to the LAN, tried in that order
#   h: a LAN host without knock
set -euo pipefail # so no "grep -q" at the end of a pipe: it stops reading early, which can fail the rest
cd "$(dirname "$0")/../.."
base=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
image=knock-knock-nat-test
id=knock-failover-$$
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in a r1 r2; do echo "--- $c"; docker exec $id-$c knock status 2>&1 || true; docker exec $id-$c tail -8 /tmp/up.log 2>/dev/null || true; done; fi
  docker rm -f $id-srv $id-a $id-r1 $id-r2 $id-h >/dev/null 2>&1 || true
  docker network rm $id $id-lan >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$bin/" ./cmd/... & build=$!
printf 'FROM %s\nRUN apk add -q --no-cache iptables\n' "$base" | docker build -q -t $image - >/dev/null
wait $build
docker network create $id >/dev/null
docker network create --internal $id-lan >/dev/null
start() { docker run -d --cap-add NET_ADMIN --device /dev/net/tun -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin --name $id-$1 --network "$2" "${@:3}" >/dev/null; }
start srv $id $image knock-server --data /data --advertise $id-srv:8443 & pids=($!)
start a $id $image sleep 900 & pids+=($!)
start h $id-lan $image sleep 900 & pids+=($!)
# A router needs to be able to turn on forwarding, as a normal machine can.
# Docker prevents that in two ways; AppArmor is the second, on Ubuntu and Debian.
for r in r1 r2; do start $r $id --sysctl net.ipv4.ip_forward=0 --security-opt systempaths=unconfined --security-opt apparmor=unconfined $image sleep 900 & pids+=($!); done
for p in "${pids[@]}"; do wait "$p"; done
docker network connect $id-lan $id-r1
docker network connect $id-lan $id-r2

in_() { local c=$1; shift; docker exec "$id-$c" "$@"; }
sh_() { docker exec "$id-$1" sh -c "$2"; }
fail() { echo "FAILED: $*"; exit 1; }
wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
up() { docker exec -d $id-$1 sh -c "exec knock up ${2:-} >>/tmp/up.log 2>&1"; wait_for "$1 to connect" sh -c "docker exec $id-$1 knock status | grep -q 'Server: connected'"; }
stop() { in_ $1 pkill ${2:-} -x knock; wait_for "$1 to stop" sh -c "! docker exec $id-$1 pgrep -x knock"; }
apply() { printf "$1\n" | docker exec -i $id-a knock policy apply - --yes; }
tcp() { sh_ $1 "nc -w 1 $2 $3 </dev/null" 2>/dev/null | grep hello >/dev/null; }
lan_ip() { docker inspect -f "{{(index .NetworkSettings.Networks \"$id-lan\").IPAddress}}" $id-$1; }
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' $id-lan)
H=$(lan_ip h)
# through says which device a's traffic for the office goes to now.
through() { in_ a knock status | grep -E "^ +office .*through $1 " >/dev/null; }
# state says how a sees one of the devices that lead there.
state() { in_ a knock status | grep -E "^ +$1 +$2" >/dev/null; }
# carried_by says that a connection from a reaches the LAN host through the
# first device named and not the second. The host counts what arrives from
# each, since a router hides who is behind it.
count() { in_ h iptables -L INPUT -v -n -x | awk -v s="$(lan_ip $1)" '$8 == s { print $1 }'; }
carried_by() { in_ h iptables -Z INPUT; tcp a $H 8080 || return 1; [ "$(count $1)" -gt 0 ] && [ "$(count $2)" = 0 ]; }
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }

wait_for "server" sh -c "docker logs $id-srv 2>&1 | grep -q knock://"
docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*' | docker exec -i $id-a knock create - >/dev/null
for d in a r1 r2; do
  in_ a knock invite 2>/dev/null | docker exec -i $id-$d knock join - --name $d >/dev/null
done
docker exec -d $id-h sh -c "while :; do echo hello | nc -l -p 8080; done"
for r in r1 r2; do in_ h iptables -A INPUT -p tcp --dport 8080 -s "$(lan_ip $r)" -j ACCEPT; done
# The Docker host would otherwise carry packets between the two networks.
in_ a ip route del default
sleep 0.3
tcp a $H 8080 && fail "test networks are not isolated"

echo "== a network can be given several devices, in an order"
up a & up r1 --router & up r2 --router & wait
# The first time, it says what older servers and devices would make of it, and asks.
(in_ a knock route add office $subnet r1 r2 </dev/null 2>&1 || true) | grep "nothing was changed" >/dev/null || fail "added several devices without asking"
in_ a knock route add office $subnet r1 r2 --yes | grep "reached through r1, then r2"
in_ a knock route list | grep "office.*r1, then r2"
apply 'allow a -> office: tcp/8080' | tail -1
(in_ a knock route add desk $H r2 2>&1 || true) | grep "other devices or in another order" >/dev/null || fail "a network inside it may be led to by other devices"

echo "== a device uses the first, and keeps an eye on the second"
wait_for "a to reach the office" tcp a $H 8080
through r1 || fail "not through the first"
wait_for "the second to be ready" state r2 ready
carried_by r1 r2 || fail "the first did not carry it"
in_ a knock status | grep -A3 "Networks behind"
in_ r2 knock status | grep "office.*forwarding"

echo "== when the first crashes, traffic moves to the second by itself"
t=$(date +%s%N)
stop r1 -9
wait_for "the office to be reached again" tcp a $H 8080
took=$(ms $t)
echo "   reached again after ${took} ms"
[ "$took" -lt 15000 ] || fail "moving took ${took} ms"
through r2 || fail "not through the second"
state r1 "it does not answer" || fail "the first is not shown as silent"
carried_by r2 r1 || fail "the second did not carry it"

echo "== when the first is back and has stayed, traffic moves back"
t=$(date +%s%N)
up r1 --router
wait_for "the first to be ready" state r1 ready
through r2 || fail "moved back at once"
wait_for "traffic to move back" through r1
back=$(ms $t)
echo "   moved back after ${back} ms"
[ "$back" -ge 9000 ] || fail "moved back after only ${back} ms"
wait_for "the office through the first" carried_by r1 r2

echo "== a first that is stopped says so, and traffic moves at once"
t=$(date +%s%N)
stop r1
wait_for "the office to be reached again" tcp a $H 8080
took=$(ms $t)
echo "   reached again after ${took} ms"
[ "$took" -lt 4000 ] || fail "a router that was stopped was waited for, ${took} ms"
state r1 "it was stopped" || state r1 "it does not answer" || fail "the first is not shown as stopped"
wait_for "traffic through the second" through r2

echo "== a first that runs but does not forward is passed over"
up r1
wait_for "the first to say so" state r1 "it is on, but not forwarding"
sleep 12
through r2 || fail "moved to a device that does not forward"
tcp a $H 8080 || fail "the office is not reached"
in_ r1 knock status | grep -- "--router" >/dev/null || fail "the first does not say how to forward"

echo "== an admin can change the order"
in_ a knock route through office r2 r1 --yes | grep "now reached through r2, then r1"
in_ a knock route list | grep "office.*r2, then r1"
stop r1; up r1 --router
wait_for "both to be ready" state r1 ready
sleep 12
through r2 || fail "left the new first"

echo "== a network inside another changes with it"
in_ a knock route add desk $H r2 r1 --yes | grep "reached through r2, then r1" # the rule for the office covers it, so it asks
in_ a knock route through office r1 r2 --yes | grep "desk shares addresses with it"
in_ a knock route list | grep "desk.*r1, then r2"
wait_for "traffic to follow the order" through r1

echo "== removing a device leaves the network to the other"
in_ a knock revoke r2 | grep "office was reached through it as well"
in_ a knock route list | grep "office.*r1$"
wait_for "the office through the one that is left" carried_by r1 r2
echo "ALL PASSED"
