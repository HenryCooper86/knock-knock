#!/usr/bin/env bash
# Tests exits and signed DNS servers in Linux containers. Needs Docker.
#   a: a device that sends its internet traffic through the exit
#   g: the device that is the exit    c: a device that uses neither
#   w: a host on "the internet" (203.0.113.0/24), which also answers DNS
#   p: a host on a private network that only g is on
set -euo pipefail
cd "$(dirname "$0")/../.."
base=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
image=knock-knock-exit-test
id=knock-exit-$$
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in a g c; do echo "--- $c"; docker exec $id-$c knock status 2>&1 || true; docker exec $id-$c tail -8 /tmp/up.log 2>/dev/null || true; done; fi
  # What a's name lookups say, through knock and from the server Docker gave it.
  if [ $code -ne 0 ]; then docker exec $id-a sh -c "cat /etc/resolv.conf; for s in '' 127.0.0.11; do echo \"--- nslookup $id-srv. \$s\"; nslookup $id-srv. \$s; done" 2>&1 || true; fi
  if [ -n "${KNOCK_E2E_KEEP:-}" ]; then echo "kept: $id"; return; fi # for looking around after a failure
  docker rm -f $id-srv $id-a $id-g $id-c $id-w $id-p >/dev/null 2>&1 || true
  docker network rm $id $id-wan $id-priv >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$bin/" ./cmd/... & build=$!
printf 'FROM %s\nRUN apk add -q --no-cache iptables dnsmasq iproute2\n' "$base" | docker build -q -t $image - >/dev/null
wait $build
docker network create $id >/dev/null
docker network create --internal --subnet 203.0.113.0/24 $id-wan >/dev/null
docker network create --internal --subnet 10.77.0.0/24 $id-priv >/dev/null
start() { docker run -d --cap-add NET_ADMIN --device /dev/net/tun -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin --name $id-$1 --network "$2" "${@:3}" >/dev/null; }
# Devices need to change settings under /proc, as a normal machine can. Docker
# prevents that in two ways; AppArmor is the second, on Ubuntu and Debian.
free=(--security-opt systempaths=unconfined --security-opt apparmor=unconfined)
start srv $id $image knock-server --data /data --advertise $id-srv:8443 & pids=($!)
# The strictest reverse path check, which answers to the tunnel's own packets must pass.
start a $id "${free[@]}" --sysctl net.ipv4.conf.all.rp_filter=1 --sysctl net.ipv4.conf.default.rp_filter=1 $image sleep 900 & pids+=($!)
start g $id "${free[@]}" --sysctl net.ipv4.ip_forward=0 $image sleep 900 & pids+=($!)
start c $id $image sleep 900 & pids+=($!)
start w $id-wan $image sleep 900 & pids+=($!)
start p $id-priv $image sleep 900 & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
docker network connect $id-wan $id-g
docker network connect $id-priv $id-g

in_() { local c=$1; shift; docker exec "$id-$c" "$@"; }
sh_() { docker exec "$id-$1" sh -c "$2"; }
fail() { echo "FAILED: $*"; exit 1; }
wait_for() { local what=$1; shift; for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
up() { docker exec -d $id-$1 sh -c "exec knock up ${2:-} >>/tmp/up.log 2>&1"; wait_for "$1 to connect" sh -c "docker exec $id-$1 knock status | grep -q 'Server: connected'"; }
stop() { in_ $1 pkill ${2:-} -x knock; wait_for "$1 to stop" sh -c "! docker exec $id-$1 pgrep -x knock"; }
apply() { printf "$1\n" | docker exec -i $id-a knock policy apply - --yes; }
tcp() { sh_ $1 "nc -w 1 $2 $3 </dev/null" 2>/dev/null | grep hello >/dev/null; }
# nslookup also asks for an IPv6 address and fails if that has no answer. The
# dot makes it ask for the name as it is: where the host has a search domain,
# as CI machines do, it would otherwise ask only for the name inside that.
name() { { sh_ $1 "nslookup ${2%.}. 2>&1" || true; } | grep -F "Address: $3" >/dev/null; }
ip_on() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" $id-$1; }
W=$(ip_on w $id-wan); P=$(ip_on p $id-priv); S=$(ip_on srv $id)
untouched() { ! in_ $1 ip rule | grep -E '2750[01]' && ! in_ $1 iptables-save | grep KNOCK && in_ $1 cmp /etc/resolv.conf /tmp/resolv && [ -z "$(in_ $1 ip route show table 27502 2>/dev/null)" ]; }

wait_for "server" sh -c "docker logs $id-srv 2>&1 | grep -q knock://"
docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*' | docker exec -i $id-a knock create - >/dev/null
for d in a g c; do
  in_ a knock invite 2>/dev/null | docker exec -i $id-$d knock join - --name $d >/dev/null
  sh_ $d 'cp /etc/resolv.conf /tmp/resolv'
done
for d in w p; do for port in 8080 9090; do docker exec -d $id-$d sh -c "while :; do echo hello | nc -l -p $port; done"; done; done
docker exec -d $id-w dnsmasq -k --no-resolv --no-hosts --address=/web.corp.example/203.0.113.77 --address=/other.example/198.51.100.7
# The Docker host would otherwise carry packets between the networks.
in_ a ip route del default; in_ c ip route del default
sleep 0.3
tcp a $W 8080 && fail "test networks are not isolated"
tcp g $W 8080 || fail "the internet host does not answer"
tcp g $P 8080 || fail "the private host does not answer"

echo "== nothing happens until all three agree"
up a & up g & up c & wait
in_ a knock exit add internet g | grep "now an exit"
in_ a knock route list | grep "the internet"
apply 'allow a, c -> internet: tcp/8080, udp/53, tcp/53\nallow a -> g: icmp' | tail -1
wait_for "the hint on the exit" sh -c "docker exec $id-g knock status | grep -- --exit-node"
sleep 1
untouched a || fail "an admin changed a device that did not ask for an exit"
[ "$(in_ g cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || fail "an admin made a device forward"
stop g; up g --router
wait_for "the hint on the exit" sh -c "docker exec $id-g knock status | grep -- --exit-node"
[ "$(in_ g cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || fail "--router made a device an exit"
stop g; up g --exit-node
stop a; up a "--use-exit internet"

echo "== the internet is reached through the exit, and only what the rule allows"
wait_for "a to reach the internet through g" tcp a $W 8080
in_ a ip route get $W | grep knock0
in_ a knock status | grep "Internet through internet: leaves at g"
tcp a $W 9090 && fail "a port without a rule"
in_ a ping -c1 -W1 $W >/dev/null && fail "ping without a rule"
tcp c $W 8080 && fail "a device that did not ask uses the exit"
untouched c || fail "a device that did not ask was changed"

echo "== an exit is not a way into private networks"
tcp a $P 8080 && fail "reached a private network behind the exit"
tcp a 100.80.0.2 8080 && fail "the rule for the exit opened the exit device"
in_ g knock status | grep "not the internet" || fail "the refusal is not reported"
apply 'allow a -> internet: any\nallow a -> g: icmp' | tail -1
sleep 1
tcp a $W 9090 || fail "any does not include the port"
tcp a $P 8080 && fail "any reached a private network behind the exit"

echo "== the device's own connections stay outside, with a strict reverse path check"
[ "$(in_ a cat /proc/sys/net/ipv4/conf/all/rp_filter)" = 1 ] || fail "the test does not check strictly"
in_ a ip route get $S | grep eth0 || fail "the local network goes through the exit"
in_ a ip route get $S mark 0x6b6e | grep eth0
in_ a ip route get 198.51.100.1 mark 0x6b6e | grep knock0 && fail "marked packets enter the tunnel"
in_ a knock group c ops >/dev/null # a change has to arrive over the control connection
wait_for "the control connection to carry a change" sh -c "docker exec $id-a knock devices | grep -q ops"
in_ a ping -c1 -W1 100.80.0.2 | grep loss
sleep 8
in_ a knock status | grep "Server: connected" || fail "lost the server while using the exit"
in_ a knock status | grep "^g .*direct" || fail "no direct path to the exit under a strict reverse path check"

echo "== signed DNS servers"
in_ a knock status | grep "DNS questions still go" || fail "no warning about DNS outside the exit"
in_ a knock dns set corp.example $W | grep "Devices now ask"
wait_for "a to ask the signed server" name a web.corp.example 203.0.113.77
grep -q "nameserver 100.80.0.1" <(in_ a cat /etc/resolv.conf) || fail "resolv.conf does not point at the device itself"
name a $id-srv $S || fail "other names stopped working"
name c other.example 198.51.100.7 && fail "the test proves nothing: the usual server knows the name"
in_ a knock dns set . $W | grep "every other name"
wait_for "every other name to go to the signed server" name a other.example 198.51.100.7
name a $id-srv $S || fail "the network's own server can no longer be found"
in_ a knock status | grep "DNS questions still go" && fail "the warning stayed"
in_ a knock status | grep -A2 "DNS servers signed" | grep "every other name"
# A device without an exit uses only the domain, and cannot reach this server.
wait_for "c to take the domain" sh -c "docker exec $id-c grep -q 'nameserver 100.80.0.3' /etc/resolv.conf"
name c other.example 198.51.100.7 && fail "a device without an exit took the servers for every name"
name c $id-srv $S || fail "c lost its usual names"
# Another device cannot use this one's forwarder.
apply 'allow a -> internet: any\nallow * -> *: any' | tail -1
wait_for "a ping" in_ c ping -c1 -W1 100.80.0.1
{ sh_ c "nslookup web.corp.example 100.80.0.1 2>&1" || true; } | grep -F 203.0.113.77 && fail "answered another device's DNS question"
stop c; up c --no-dns
in_ c cmp /etc/resolv.conf /tmp/resolv || fail "--no-dns left resolv.conf changed"

echo "== withdrawing the rule cuts the internet off instead of going around the exit"
apply 'allow a -> g: icmp' | tail -1
wait_for "the explanation" sh -c "docker exec $id-a knock status | grep 'NOT WORKING: no rule lets'"
tcp a $W 8080 && fail "withdrawn exit still works"
in_ a ip route get $W | grep knock0 || fail "traffic goes around the exit"
apply 'allow a -> internet: any\nallow a -> g: icmp' | tail -1
wait_for "the exit again" tcp a $W 8080

echo "== an exit that stops agreeing stops forwarding"
stop g; up g
sleep 1
tcp a $W 8080 && fail "forwards without --exit-node"
stop g; up g --exit-node
wait_for "the exit again" tcp a $W 8080

echo "== stopping restores everything, also after a crash"
stop a
untouched a || fail "stopping left changes"
up a "--use-exit internet"
wait_for "the exit again" tcp a $W 8080
stop a -9
in_ a ip rule | grep 27501 || fail "expected leftovers of a crash"
up a
wait_for "the leftovers to be removed" sh -c "! docker exec $id-a ip rule | grep -q 2750"
in_ a iptables-save | grep KNOCK-MARK && fail "the mark rules stayed"
in_ a grep -q "nameserver 100.80.0.1" /etc/resolv.conf || fail "the domain should still be in use"
in_ a knock dns remove corp.example >/dev/null
in_ a knock dns remove . >/dev/null
wait_for "resolv.conf to be restored" in_ a cmp /etc/resolv.conf /tmp/resolv
stop a; stop g
[ "$(in_ g cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || fail "the exit was not restored"
in_ g iptables-save | grep KNOCK && fail "the exit left firewall rules"
echo "ALL PASSED"
