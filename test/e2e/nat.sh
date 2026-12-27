#!/usr/bin/env bash
# Tests NAT traversal through real Linux NAT routers in containers. Needs Docker.
# Each layout has its own networks, so they run at the same time.
#   easy    both devices behind ordinary NAT: direct; then UDP is blocked and unblocked
#   hard    both behind NAT that uses a random port per destination: relay
#   public  one behind hard NAT, one with a public address: direct
set -euo pipefail
cd "$(dirname "$0")/../.."
base=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
image=knock-knock-nat-test
run=knock-nat-$$
tmp=$(mktemp -d)
cleanup() {
  ids=$(docker ps -aq --filter "name=^$run-") && [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1
  nets=$(docker network ls -q --filter "name=^$run-") && [ -n "$nets" ] && docker network rm $nets >/dev/null 2>&1
  rm -rf "$tmp"
}
trap cleanup EXIT
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
mkdir "$tmp/bin"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$tmp/bin/" ./cmd/... &
printf 'FROM %s\nRUN apk add -q --no-cache iptables\n' "$base" | docker build -q -t $image - >/dev/null
wait $!

wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what"; return 1; }

layout() (
  set -euo pipefail
  kind=$1; id=$run-$kind
  ex() { local c=$1; shift; docker exec "$id-$c" "$@"; }
  start() { docker run -d --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
      -v "$tmp/bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin --name "$id-$1" --network "$id-$2" $image "${@:3}" >/dev/null; }
  ip_on() { docker inspect -f "{{(index .NetworkSettings.Networks \"$id-$2\").IPAddress}}" "$id-$1"; }
  path() { ex $1 knock status --json | tr -d ' \n' | grep -o '"path":"[a-z]*"' | cut -d'"' -f4; }
  path_is() { [ "$(path $1)" = "$2" ]; }
  # router <name> <lan> <device>: puts the device behind a NAT.
  router() {
    start $1 wan sleep 600
    docker network connect "$id-$2" "$id-$1"
    local out; out=$(ex $1 ip -o -4 addr | grep "$(ip_on $1 wan)/" | awk '{print $2}')
    local random=; [ $kind = easy ] || random=--random-fully
    ex $1 iptables -t nat -A POSTROUTING -o $out -j MASQUERADE $random
    # Like the internet, do not carry packets to private addresses.
    ex $1 iptables -A FORWARD -o $out ! -d "$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$id-wan")" -j DROP
    ex $1 iptables -A FORWARD -i $out -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
    ex $1 iptables -A INPUT -i $out -p udp -j DROP
    start $3 $2 sleep 600
    ex $3 ip route replace default via "$(ip_on $1 $2)"
  }
  trap 'c=$?; [ $c -eq 0 ] || for d in a b; do echo "--- $d"; ex $d knock status || true; ex $d tail -15 /tmp/up.log || true; done' EXIT

  docker network create "$id-wan" >/dev/null
  # Internal networks keep the Docker host from routing around the NAT.
  for n in la lb; do docker network create --internal "$id-$n" >/dev/null; done
  start srv wan sleep 600
  addr=$(ip_on srv wan):8443
  docker exec -d $id-srv sh -c "exec knock-server --data /data --advertise $addr >/tmp/log 2>&1"
  router ra la a & p1=$!
  if [ $kind = public ]; then start b wan sleep 600; else router rb lb b; fi
  wait $p1
  if ex a ping -c1 -W1 "$(ip_on b $([ $kind = public ] && echo wan || echo lb))" >/dev/null; then
    [ $kind = public ] || { echo "FAILED: test networks are not isolated"; exit 1; }
  fi
  wait_for "server" ex srv grep -q knock:// /tmp/log
  ex srv grep -o 'knock://.*' /tmp/log | docker exec -i $id-a knock create - >/dev/null
  echo 'allow * -> *: any' | docker exec -i $id-a knock policy apply - --yes >/dev/null
  for d in a b; do
    ex a knock invite 2>/dev/null | docker exec -i $id-$d knock join - --name $d >/dev/null
    docker exec -d $id-$d sh -c 'exec knock up >/tmp/up.log 2>&1'
  done
  wait_for "first ping" ex a ping -c1 -W1 100.80.0.2
  echo "connected, path: $(path a)"

  case $kind in
  easy | public)
    wait_for "a direct path" path_is a direct
    wait_for "a direct path back" path_is b direct
    ex a ping -c5 -i0.2 -W1 100.80.0.2 | grep loss
    ;;
  hard)
    sleep 8 # long enough for direct to appear if it could
    path_is a relay
    ex a ping -c10 -i0.2 -W1 100.80.0.2 | grep loss
    ;;
  esac
  if [ $kind = easy ]; then
    echo "blocking UDP during a ping..."
    ex a ping -c40 -i0.25 -W2 100.80.0.2 >"$tmp/ping" & p=$!
    sleep 1
    ex ra iptables -I FORWARD -p udp -j DROP
    wait $p
    grep loss "$tmp/ping"
    wait_for "fallback" path_is a relay
    ex a ping -c3 -i0.2 -W1 100.80.0.2 | grep ' 0% packet loss'
    echo "unblocking UDP..."
    ex ra iptables -D FORWARD -p udp -j DROP
    wait_for "return to direct" path_is a direct
  fi
  ex a knock status | tail -1
  echo PASSED
)

pids=()
for k in easy hard public; do layout $k >"$tmp/$k.log" 2>&1 & pids+=($!); done
code=0
i=0
for k in easy hard public; do
  wait "${pids[$i]}" || code=1
  echo "== $k"; cat "$tmp/$k.log"; i=$((i + 1))
done
[ $code -eq 0 ] && echo "ALL PASSED"
exit $code
