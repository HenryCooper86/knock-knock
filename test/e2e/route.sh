#!/usr/bin/env bash
# Tests names and networks behind a device in Linux containers. Needs Docker.
#   a: a device    r: a device that forwards to the LAN
#   h: a LAN host without knock    c: a device that is also on the LAN
set -euo pipefail # so no "grep -q" at the end of a pipe: it stops reading early, which can fail the rest
cd "$(dirname "$0")/../.."
base=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
image=knock-knock-nat-test
id=knock-route-$$
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in a r c; do echo "--- $c"; docker exec $id-$c knock status 2>&1 || true; docker exec $id-$c tail -8 /tmp/up.log 2>/dev/null || true; done; fi
  docker rm -f $id-srv $id-a $id-r $id-h $id-c >/dev/null 2>&1 || true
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
start a $id $image sleep 600 & pids+=($!)
start h $id-lan $image sleep 600 & pids+=($!)
start c $id $image sleep 600 & pids+=($!)
# The router needs to be able to turn on forwarding, as a normal machine can.
# Docker prevents that in two ways; AppArmor is the second, on Ubuntu and Debian.
start r $id --sysctl net.ipv4.ip_forward=0 --security-opt systempaths=unconfined --security-opt apparmor=unconfined $image sleep 600 & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
docker network connect $id-lan $id-r
docker network connect $id-lan $id-c

in_() { local c=$1; shift; docker exec "$id-$c" "$@"; }
sh_() { docker exec "$id-$1" sh -c "$2"; }
fail() { echo "FAILED: $*"; exit 1; }
wait_for() { local what=$1; shift; for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
up() { docker exec -d $id-$1 sh -c "exec knock up ${2:-} >>/tmp/up.log 2>&1"; wait_for "$1 to connect" sh -c "docker exec $id-$1 knock status | grep -q 'Server: connected'"; }
stop() { in_ $1 pkill ${2:-} -x knock; wait_for "$1 to stop" sh -c "! docker exec $id-$1 pgrep -x knock"; }
apply() { printf "$1\n" | docker exec -i $id-a knock policy apply - --yes; }
tcp() { sh_ $1 "nc -w 1 $2 $3 </dev/null" 2>/dev/null | grep hello >/dev/null; }
clean() { ! in_ r iptables-save | grep KNOCK && in_ r iptables -S FORWARD | grep -x -- "-P FORWARD ACCEPT" >/dev/null && [ "$(in_ r cat /proc/sys/net/ipv4/ip_forward)" = 0 ]; }
lan_ip() { docker inspect -f "{{(index .NetworkSettings.Networks \"$id-lan\").IPAddress}}" $id-$1; }
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' $id-lan)
H=$(lan_ip h)
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$id\").IPAddress}}" $id-$1; }
S=$(ip_of srv)
lan_out() { in_ h ping -c1 -W1 $S >/dev/null; } # only possible through r

wait_for "server" sh -c "docker logs $id-srv 2>&1 | grep -q knock://"
docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*' | docker exec -i $id-a knock create - >/dev/null
sh_ a 'cp /etc/hosts /tmp/hosts'
for d in a r c; do
  in_ a knock invite 2>/dev/null | docker exec -i $id-$d knock join - --name $d >/dev/null
done
for d in a h; do for p in 8080 9090; do docker exec -d $id-$d sh -c "while :; do echo hello | nc -l -p $p; done"; done; done
# The Docker host would otherwise carry packets between the two networks.
in_ a ip route del default
sleep 0.3
tcp a $H 8080 && fail "test networks are not isolated"
tcp c $H 8080 || fail "the LAN host does not answer"
up a & up r & up c & wait
in_ a knock route add web $H r
in_ a knock route add office $subnet r | grep stands

echo "== rules for every device do not include networks behind them"
apply 'allow * -> *: any' | tail -1
wait_for "names" in_ a ping -c1 -W1 r.home.internal
in_ a ping -c1 -W1 r | grep loss
tcp a $H 8080 && fail "* includes a route"

echo "== a device does not forward unless started with --router"
apply 'allow a -> web: tcp/8080\nallow c -> office: any\nallow a -> r: icmp'
wait_for "the route" sh -c "docker exec $id-a ip route | grep -q '$H dev knock0'"
wait_for "the hint" sh -c "docker exec $id-r knock status | grep -- --router"
tcp a $H 8080 && fail "forwards without --router"
clean || fail "changed the router's system"
stop r; up r --router

echo "== only what a rule allows gets through"
wait_for "a to reach web by name" tcp a web 8080
tcp a web.home.internal 8080 || fail "full name"
tcp a $H 9090 && fail "a port without a rule"
in_ a ping -c1 -W1 $H >/dev/null && fail "ping without a rule"
in_ a knock explain a web tcp/8080
in_ a knock status | grep -A2 "Networks behind"
in_ r knock status | grep "forwarding"
in_ a knock status | grep "a -> web.*9090"

echo "== the LAN cannot reach devices, or use the router for anything else"
in_ h ip route add 100.80.0.0/16 via "$(lan_ip r)"
in_ h ip route add $S via "$(lan_ip r)"
in_ srv ip route add $subnet via "$(ip_of r)"
tcp h 100.80.0.1 8080 && fail "a LAN host opened a connection to a device"
in_ h ping -c1 -W1 100.80.0.1 >/dev/null && fail "a LAN host pinged a device"
lan_out && fail "the router forwards for the LAN"

echo "== a device on the LAN itself keeps using it directly"
in_ c knock status | grep "own network"
sh_ c "ip route | grep -q '$subnet dev knock0'" && fail "the route replaced the local network"
tcp c $H 9090 || fail "c lost its own network"

echo "== after a crash nothing stays open"
stop r -9
[ "$(in_ r cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "expected forwarding to be left on"
lan_out && fail "a crashed router forwards for the LAN"
up r
wait_for "the leftovers to be removed" clean
stop r; up r --router
wait_for "a to reach web again" tcp a web 8080

echo "== a crash and a firewall reload together still leave nothing open"
stop r -9
sh_ r 'iptables -F; iptables -X; iptables -t nat -D POSTROUTING -j KNOCK-POSTROUTING; iptables -t nat -F KNOCK-POSTROUTING; iptables -t nat -X KNOCK-POSTROUTING' # Docker's own NAT rules stay
up r --router
wait_for "the firewall" sh -c "docker exec $id-r iptables -S FORWARD | grep -qx -- '-P FORWARD DROP'"
lan_out && fail "forwards for the LAN after a reload"

echo "== a closed terminal and unrelated firewall rules do not prevent cleanup"
in_ r iptables -A FORWARD -s 203.0.113.9 -j DROP
stop r -HUP
clean || fail "not cleaned up after the terminal closed"
in_ r iptables -F FORWARD

echo "== with a container engine present, only its traffic stays open"
up r --router
wait_for "forwarding" sh -c "docker exec $id-r grep -q 1 /proc/sys/net/ipv4/ip_forward"
# Some engines put their rules last. That must work as well.
sh_ r "iptables -N FLANNEL-FWD; iptables -A FORWARD -j FLANNEL-FWD; iptables -A FLANNEL-FWD -s $H -j ACCEPT; iptables -A FLANNEL-FWD -d $H -j ACCEPT"
lan_out || fail "blocks the engine while running"
stop r
[ "$(in_ r cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "turned off forwarding under a container engine"
lan_out || fail "blocks the engine after stopping"
in_ r iptables -F FLANNEL-FWD
lan_out && fail "forwards for others after stopping"
sh_ r 'iptables -D FORWARD -j FLANNEL-FWD; iptables -X FLANNEL-FWD'

echo "== a failed firewall update is reported and repaired"
up r --router
wait_for "a to reach web again" tcp a web 8080
sh_ r 'mv $(command -v iptables-restore) /tmp/restore-moved'
in_ a knock route add lab 198.51.100.0/24 r >/dev/null
wait_for "the problem to show" sh -c "docker exec $id-r knock status | grep 'lab.*iptables-restore'"
sh_ r 'mv /tmp/restore-moved /usr/sbin/iptables-restore'
in_ a knock group a ops >/dev/null # any change makes the router try again
wait_for "the repair" sh -c "docker exec $id-r iptables -S KNOCK-FORWARD | grep -q 198.51.100.0/24"

echo "== a route that something else owns is left alone"
gw=$(ip_of srv)
stop a; in_ a ip route add $H via $gw metric 100; up a
wait_for "the explanation" sh -c "docker exec $id-a knock status | grep 'web.*another route'"
sh_ a "ip route | grep '$H dev knock0'" && fail "took over an existing route"
in_ a ip route del $H; in_ a knock group a none >/dev/null
wait_for "the route once it is free" sh -c "docker exec $id-a ip route | grep -q '$H dev knock0'"

echo "== withdrawing and stopping undo everything"
apply 'allow a -> r: icmp' | tail -1
wait_for "the route to go" sh -c "! docker exec $id-a ip route | grep -q '$H'"
sh_ a 'grep -q web /etc/hosts' && fail "the name stayed"
in_ a knock route remove web
stop r; stop a
clean || fail "the router was not restored"
# Prove that the checks above could have failed.
sh_ r 'echo 1 >/proc/sys/net/ipv4/ip_forward'
lan_out || fail "the test of forwarding for the LAN proves nothing"
sh_ a 'cmp /etc/hosts /tmp/hosts' || fail "the hosts file was not restored"
echo "ALL PASSED"
