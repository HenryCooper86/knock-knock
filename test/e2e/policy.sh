#!/usr/bin/env bash
# Tests access rules with real connections in Linux containers. Needs Docker.
#   a: group ops    b: group servers    c: no group
set -euo pipefail # so no "grep -q" at the end of a pipe: it stops reading early, which can fail the rest
cd "$(dirname "$0")/../.."
image=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
id=knock-policy-$$
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in a b c; do echo "--- $c"; docker exec $id-$c knock status 2>&1 || true; docker exec $id-$c tail -5 /tmp/up.log 2>/dev/null || true; done; fi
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
sh_() { docker exec "$id-$1" sh -c "$2"; }
fail() { echo "FAILED: $*"; exit 1; }
wait_for() { local what=$1; shift; for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; fail "$what"; }
up() { docker exec -d $id-$1 sh -c 'exec knock up >>/tmp/up.log 2>&1'; }
apply() { echo "$1" | docker exec -i $id-a knock policy apply - --yes; }
tcp() { sh_ $1 "nc -w 1 $2 $3 </dev/null" 2>/dev/null | grep hello >/dev/null; }
A=100.80.0.1 B=100.80.0.2

wait_for "server" sh -c "docker logs $id-srv 2>&1 | grep -q knock://"
docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*' | docker exec -i $id-a knock create - >/dev/null
for d in a b c; do
  g=none; [ $d = b ] && g=servers
  in_ a knock invite --groups $g 2>/dev/null | docker exec -i $id-$d knock join - --name $d >/dev/null
  up $d
  for p in 8080 9090; do docker exec -d $id-$d sh -c "while :; do echo hello | nc -l -p $p; done"; done
done
wait_for "c to connect" sh -c "docker exec $id-c knock status | grep -q 'Server: connected'"
in_ a knock group a ops

echo "== nothing is allowed without a policy"
in_ a knock status | grep "No policy"
in_ a ping -c1 -W1 $B >/dev/null && fail "ping without a policy"
tcp a $B 8080 && fail "tcp without a policy"

echo "== rules by group"
apply 'allow @ops -> @servers: tcp/8080, udp/5353, icmp   # operations'
wait_for "a to reach b:8080" tcp a $B 8080
tcp a $B 9090 && fail "a port without a rule"
tcp b $A 8080 && fail "the rule works backwards"
tcp c $B 8080 && fail "a device outside the group"
in_ c knock status | grep "no access to or from this one: 2"

echo "== a shut door says no at once"
# Without an answer nc would wait its five seconds; a ping would wait for one that never comes.
# The same for UDP, where the answer is the message a firewall sends.
refused() { local t; t=$(date +%s); sh_ $1 "echo hello | nc ${4:-} -w 5 $2 $3" >/dev/null 2>&1; [ $(($(date +%s) - t)) -lt 3 ]; }
refused a $B 9090 || fail "a port without a rule kept a waiting"
refused c $B 8080 || fail "a device with no door kept c waiting"
refused c $B 5353 -u || fail "a UDP port that may not be opened kept c waiting"
wait_for "a to still reach b:8080" tcp a $B 8080
in_ a knock status | grep -A3 "Recently blocked"
in_ a ping -c2 -i0.2 -W1 -s 4000 $B | grep loss # needs fragments
docker exec -d $id-b sh -c 'echo answer | nc -u -l -p 5353'
sleep 0.3
sh_ a "echo query | nc -u -w 1 $B 5353" | grep answer

echo "== who an address is"
in_ a knock whois $B | grep "b ($B) is a device of home"
in_ a knock whois b --json | tr -d ' \n' | grep '"groups":\["servers"\]'
in_ a knock whois $A | grep "is this device"
nobody=$(in_ a knock whois 100.80.0.99 2>&1) && fail "an address nobody has is somebody"
echo "$nobody" | grep "nothing in home goes by 100.80.0.99"

echo "== explanations"
in_ a knock explain a b tcp/8080
in_ a knock explain c b tcp/8080 | grep Denied
in_ a knock policy show
echo 'allow @ops -> @servers: icmp' | docker exec -i $id-a knock policy check -

echo "== an open connection survives restarting either device"
docker exec -d $id-b sh -c "pkill -f 'nc -l -p 9090'"
apply 'allow @ops -> @servers: tcp/7070, icmp' >/dev/null
docker exec -d $id-b sh -c 'while :; do date +%s; sleep 0.2; done | nc -l -p 7070'
docker exec -d $id-a sh -c "sleep 0.5; sleep 600 | nc $B 7070 >/tmp/stream"
lines() { sh_ a 'wc -l </tmp/stream'; }
grows() { local n; n=$(lines); sleep 1; [ "$(lines)" -gt "$n" ]; }
wait_for "the stream" grows
for d in b a; do
  in_ $d pkill -x knock; sleep 0.5; up $d
  wait_for "the stream after restarting $d" grows
done

echo "== withdrawing access cuts it off"
apply 'allow @ops -> @servers: icmp'
wait_for "the policy to arrive" sh -c "! docker exec $id-b knock status --json | tr -d ' \n' | grep -q 'tcp/7070\",\"out'"
sleep 1; grows && fail "the open connection continued"
in_ a ping -c1 -W1 $B >/dev/null || fail "what is still allowed broke"

echo "== a new device does not inherit a removed one's access"
apply 'allow c -> b: icmp' >/dev/null
wait_for "c to reach b" in_ c ping -c1 -W1 $B
in_ a knock revoke c >/dev/null
in_ c pkill -x knock; in_ c rm -rf /var/lib/knock-knock
in_ a knock invite 2>/dev/null | docker exec -i $id-c knock join - --name c
up c
wait_for "c to connect" sh -c "docker exec $id-c knock status | grep -q 'Server: connected'"
in_ c ping -c2 -W1 $B >/dev/null && fail "the new c has the old one's access"
echo "ALL PASSED"
