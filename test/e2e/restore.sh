#!/usr/bin/env bash
# Loses every server of a network with its data, and brings the network back on
# a new one from the copies that are left, in Linux containers. Needs Docker.
# Cleans up only what it creates. Its parts run at the same time unless one is
# named: "same" keeps the server's address, "moved" changes it and then goes on
# from too old a copy, and "three" loses three servers at once.
set -euo pipefail # so no "grep -q" at the end of a pipe: it stops reading early, which can fail the rest
cd "$(dirname "$0")/../.."
part=${1:-}
if [ -z "$part" ]; then
  out=$(mktemp -d)
  trap 'rm -rf "$out"' EXIT
  pids=()
  for p in same moved three; do "$0" $p >"$out/$p" 2>&1 & pids+=($!); done
  code=0
  for p in "${pids[@]}"; do wait "$p" || code=1; done
  cat "$out/same" "$out/moved" "$out/three"
  exit $code
fi
image=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
id=knock-restore-$part-$$
all=(s1 s2 s3 adm a b c)
bin=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then for c in "${all[@]}"; do echo "--- $c"; docker logs --tail 15 $id-$c 2>&1 || true; docker exec $id-$c tail -15 /tmp/up.log 2>/dev/null || true; done; fi
  docker rm -f "${all[@]/#/$id-}" >/dev/null 2>&1 || true
  docker network rm $id >/dev/null 2>&1 || true
  rm -rf "$bin"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$bin/" ./cmd/...

docker network create $id >/dev/null
common=(-d --network $id -v "$bin:/k:ro" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin)
server() { docker run "${common[@]}" --name $id-$1 "$image" knock-server --data /data --advertise $id-$1:8443 >/dev/null; }
lose() { for s in "$@"; do docker rm -f -v $id-$s >/dev/null; done; }
in_() { local c=$1; shift; docker exec "$id-$c" "$@"; }
give() { local c=$1; shift; docker exec -i "$id-$c" "$@"; } # with something to read
fail() { echo "FAILED: $*" >&2; exit 1; }
wait_for() { local what=$1; shift; for _ in $(seq 300); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what" >&2; return 1; }
claim() { wait_for "$1's claim link" sh -c "docker logs $id-$1 2>&1 | grep -q knock://"; docker logs $id-$1 2>&1 | grep -o 'knock://[^ ]*'; }
up() { docker exec -d $id-$1 sh -c 'exec knk up >/tmp/up.log 2>&1'; }
down() { in_ $1 pkill -x knk; wait_for "knk on $1 to end" sh -c "! docker exec $id-$1 pgrep -x knk"; }
status() { in_ $1 knk status; }
says() { wait_for "$1 to say '$2'" sh -c "docker exec $id-$1 knk status | grep -q '$2'"; }
ping_() { in_ $1 ping -c1 -W1 $2; }
# to waits until a device is connected to this server.
to() { wait_for "$1 to follow to $2" sh -c "docker exec $id-$1 knk status | grep 'Server: connected' | grep -q '$id-$2:'"; }

pids=()
for c in adm a b c; do
  docker run "${common[@]}" --name $id-$c --cap-add NET_ADMIN --device /dev/net/tun "$image" sleep 900 >/dev/null & pids+=($!)
done
server s1 & pids+=($!)
if [ $part = three ]; then server s2 & pids+=($!); server s3 & pids+=($!); fi
for p in "${pids[@]}"; do wait "$p"; done
admin=adm
[ $part = same ] || admin=a
claim s1 | give $admin knk create - >/dev/null
echo 'allow * -> *: any' | give $admin knk policy apply - --yes >/dev/null
if [ $part = three ]; then for s in s2 s3; do claim $s | give a knk server add - --yes >/dev/null; done; fi
# All invites first: of the devices that join after that, the admin's computer knows nothing.
for c in a b c; do in_ $admin knk invite 2>/dev/null | grep -o 'knock://.*' >"$bin/$c.link"; done
old=$(in_ $admin knk link 2>/dev/null | grep -o 'knock://.*')
for c in a b c; do give $c knk join - --name $c <"$bin/$c.link" >/dev/null; up $c; done
wait_for "a->b" ping_ a 100.80.0.2
wait_for "a->c" ping_ a 100.80.0.3

case $part in
same)
  echo "== the only server is gone, with its data"
  says a 'b .*direct'
  down c # it is off all the while
  lose s1
  ping_ a 100.80.0.2 >/dev/null || fail "connected devices need the server"
  if in_ adm knk devices 2>"$bin/err"; then fail "there is a server"; fi
  grep 'knk server restore -' "$bin/err" >/dev/null || fail "no advice: $(cat "$bin/err")"
  server s1
  link=$(claim s1)

  echo "== a computer that cannot know whether its copy is the newest asks"
  if printf '%s\nn\n' "$link" | give adm knk server restore - >"$bin/said" 2>&1; then fail "went on without an answer"; fi
  grep 'save the history on a device first' "$bin/said" >/dev/null || fail "$(cat "$bin/said")"
  grep 'nothing was changed' "$bin/said" >/dev/null || fail "$(cat "$bin/said")"

  echo "== with the history of a device, to the same address"
  in_ a knk history save - | give adm sh -c 'cat >/history.json'
  echo "$link" | give adm knk server restore - --from /history.json --yes | tee "$bin/said"
  grep 'change over by themselves' "$bin/said" >/dev/null || fail "the address is the same"
  to a s1; to b s1
  ping_ a 100.80.0.2 >/dev/null || fail "a->b"
  docker exec -e SUDO_UID=1000 -e SUDO_GID=1000 $id-a knk history save /tmp/h.json >/dev/null
  [ "$(in_ a stat -c '%u:%g %a' /tmp/h.json)" = "1000:1000 600" ] || fail "the file is not for who ran sudo"
  echo "== a device can be removed again"
  in_ adm knk revoke b >/dev/null
  says b 'not authorized'
  wait_for "a to refuse b" sh -c "! docker exec $id-a knk status | grep -q '^b '"
  ping_ a 100.80.0.2 >/dev/null 2>&1 && fail "a still talks to b"
  echo "== a device that was off follows when it is back"
  up c; to c s1
  wait_for "a->c" ping_ a 100.80.0.3
  echo "== old links are of no use, and new ones are"
  down b; in_ b rm -rf /var/lib/knock-knock
  if echo "$old" | give b knk join - --name b2 2>"$bin/err"; then fail "joined with an old link"; fi
  grep 'ask an admin for a new link' "$bin/err" >/dev/null || fail "$(cat "$bin/err")"
  in_ b rm -rf /var/lib/knock-knock
  in_ adm knk invite 2>/dev/null | grep -o 'knock://.*' | give b knk join - --name b2 >/dev/null
  up b
  wait_for "a->b2" ping_ a 100.80.0.4
  ;;

moved)
  echo "== the server is gone, and the new one has another address"
  lose s1
  server s2
  claim s2 | give a knk server restore - --yes | tee "$bin/said"
  grep 'No running device' "$bin/said" >/dev/null && fail "the device on this computer was not asked"
  link=$(grep -o 'knock://.*' "$bin/said")
  for c in a b c; do in_ $c knk join "$link" >/dev/null; done
  for c in a b c; do to $c s2; done
  in_ a knk group b office >/dev/null
  [ "$(in_ a knk server list | grep -c "$id-s2")" = 1 ] || fail "the server is not listed"

  echo "== the admin's computer is gone too: the kit, and the history of a device"
  in_ a cat /root/.config/knock-knock/recovery-kit.txt | grep -o 'knock://.*' >"$bin/kit"
  in_ b knk history save - >"$bin/older"
  in_ a knk group c office >/dev/null # of this, the file knows nothing
  wait_for "b to have that too" sh -c "[ \$(docker exec $id-b knk history save - | wc -c) -gt $(wc -c <"$bin/older") ]"
  lose s2
  server s2
  link=$(claim s2)
  give adm sh -c 'cat >/older.json' <"$bin/older"
  if give adm knk recover - <"$bin/kit" 2>"$bin/err"; then fail "recovered from nothing"; fi
  grep 'knk recover - --from' "$bin/err" >/dev/null || fail "$(cat "$bin/err")"
  give adm knk recover - --from /older.json <"$bin/kit" | tee "$bin/said"
  grep 'knk server restore -' "$bin/said" >/dev/null || fail "no advice"

  echo "== from a copy that lacks a change, devices stay where they are and say why"
  echo "$link" | give adm knk server restore - --yes >/dev/null
  for c in a b c; do says $c 'older than what is known here'; done
  ping_ a 100.80.0.2 >/dev/null || fail "a->b"
  echo "== with the newest one, on a clean server, they follow"
  lose s2
  server s2
  in_ b knk history save - | give adm sh -c 'cat >/newest.json'
  in_ adm rm -rf /root/.config/knock-knock
  give adm knk recover - --from /newest.json <"$bin/kit" >/dev/null
  claim s2 | give adm knk server restore - --yes >/dev/null
  for c in a b c; do to $c s2; done
  echo y | give adm knk admin remove founder >/dev/null
  if in_ a knk devices >/dev/null 2>&1; then fail "the lost computer still has a say"; fi
  ;;

three)
  key=$(in_ adm knk admin new "$old" | sed -n 's/.*knk admin add \([^ ]*\) .*/\1/p')
  in_ a knk admin add "$key" sam --role manager >/dev/null
  in_ adm knk devices >/dev/null
  echo "== three servers are gone at once"
  lose s1 s2 s3
  server s2
  claim s2 | give a knk server restore - --yes | tee "$bin/said"
  for s in s1 s3; do grep "$id-$s:8443 is no longer part of the network" "$bin/said" >/dev/null || fail "$s is not named"; done
  for c in a b c; do to $c s2; done
  echo "== another admin is told, and asked"
  if in_ adm knk devices >/dev/null 2>"$bin/err"; then fail "changed over without a question"; fi
  grep 'knk server follow' "$bin/err" >/dev/null || fail "$(cat "$bin/err")"
  echo y | give adm knk server follow
  in_ adm knk group c office >/dev/null
  echo "== and there are three again"
  server s1 & server s3 & wait
  for s in s1 s3; do claim $s | give a knk server add - --yes >/dev/null; done
  wait_for "any one to be able to fail" sh -c "docker exec $id-a knk server list | grep -q 'Any 1 of 3'"
  docker kill -s KILL $id-s2 >/dev/null
  wait_for "changes to work without it" in_ a knk group b office
  for c in a b c; do says $c 'Server: connected'; done
  ;;
*) fail "no part $part" ;;
esac
echo "PASSED: $part"
