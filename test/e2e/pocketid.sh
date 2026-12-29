#!/usr/bin/env bash
# Signs people in with a real Pocket ID (https://github.com/pocket-id/pocket-id),
# a sign-in service that people run themselves. Needs Docker, and downloads
# Pocket ID's image.
#   - a person signs in on a new device, and the admin sees their verified
#     email address and the groups Pocket ID has them in
#   - those groups put the device in nothing: it joins what the admin names
#   - a person whose email address Pocket ID has not verified does not count
#   - Pocket ID gives nobody a code to sign in by while its client does not
#     allow that, whatever program asks; and a device shows none until an
#     admin of the network allows it too
#   - with both allowed, a person types the code on another device, and the
#     admin sees who it was; allowed here only, the device says at once that
#     the code is of no use, and its browser still works
# A person signs in to Pocket ID with a passkey, which needs a browser and a
# key. Here they are signed in with a one-time code from its admin interface
# instead (test/e2e/pocketid): what Pocket ID then says to knock is the same.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${KNOCK_E2E_IMAGE:-alpine:3} # set this if Docker Hub is unreachable
pocket=${KNOCK_E2E_POCKETID:-ghcr.io/pocket-id/pocket-id:v3.5.0@sha256:020da8d8b8c851c068fde0aa57940dd4cf85570d0970288fe6b838870b54b72b}
id=knock-pid-$$
at=https://id.knock.test:1411
tmp=$(mktemp -d)
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then
    echo "--- Pocket ID"; docker logs --tail 15 $id-id 2>&1 | cut -c1-300 || true
    for c in b c d e f; do echo "--- $c"; docker exec $id-$c cat /tmp/join.log 2>/dev/null || true; done
  fi
  docker rm -f $id-id $id-srv $id-a $id-b $id-c $id-d $id-e $id-f >/dev/null 2>&1 || true
  docker network rm $id >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
mkdir "$tmp/bin" "$tmp/certs"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$tmp/bin/" ./cmd/... ./test/e2e/pocketid
# Pocket ID is reached over HTTPS under a name, as passkeys and knock both
# require. The certificate is for this test, from an authority made for it.
go run ./test/e2e/pocketid cert "$tmp/certs" id.knock.test
chmod 755 "$tmp" "$tmp/bin" "$tmp/certs" # Pocket ID runs as a user of its own
random() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
key=$(random 24)

docker network create $id >/dev/null
docker run -d --name $id-id --network $id --network-alias id.knock.test -v "$tmp/certs:/certs:ro" --tmpfs /app/data:uid=65532,gid=65532 \
  -e APP_URL=$at -e TLS_CERT_FILE=/certs/cert.pem -e TLS_KEY_FILE=/certs/key.pem -e ENCRYPTION_KEY="$(random 32)" -e STATIC_API_KEY="$key" \
  -e ANALYTICS_DISABLED=true -e VERSION_CHECK_DISABLED=true -e DISABLE_RATE_LIMITING=true "$pocket" >/dev/null
common=(-d --network $id -v "$tmp/bin:/k:ro" -v "$tmp/certs:/certs:ro" -e SSL_CERT_FILE=/certs/ca.pem -e POCKETID_KEY="$key" -e PATH=/k:/usr/sbin:/usr/bin:/sbin:/bin)
docker run "${common[@]}" --name $id-srv "$image" knock-server --data /data --advertise $id-srv:8443 >/dev/null
for c in a b c d e f; do docker run "${common[@]}" --name $id-$c "$image" sleep 900 >/dev/null; done
ex() { local c=$1; shift; docker exec "$id-$c" "$@"; }
wait_for() { local what=$1; shift; for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done; echo "FAILED: $what" >&2; return 1; }
fail() { echo "FAILED: $*" >&2; exit 1; }
# The whole output is read before it is searched: a grep that stops at the
# first match would end the pipe early, and with pipefail that fails the step.
pending() { local out; out=$(ex a knock pending); grep "$@" <<<"$out"; }
# join <device>: it asks to be let in, and shows how to sign in.
join() {
  link=$(ex a knock link | grep -o 'knock://.*')
  docker exec -d $id-$1 sh -c "knock join $link --name $1 >/tmp/join.log 2>&1"
  wait_for "$1 to show where to sign in" ex $1 grep -q response_type /tmp/join.log
}
page() { ex $1 grep -o 'https://[^ ]*response_type[^ ]*' /tmp/join.log; }
code_of() { ex $1 grep -o 'approve .*' /tmp/join.log | cut -d' ' -f2; }

wait_for "Pocket ID to answer" ex a pocketid ready $at
client=$(ex a pocketid setup $at)
wait_for "claim link" sh -c "docker logs $id-srv 2>&1 | grep -q knock://"
docker logs $id-srv 2>&1 | grep -o 'knock://[^ ]*' | docker exec -i $id-a knock create - >/dev/null

echo "== a person signs in on the device, with the address the dashboard tells an admin to give Pocket ID"
ex a knock sign-in set $at "$client"
join b
if ex b grep -q "type this code" /tmp/join.log; then fail "b shows a code to sign in by, which no admin allowed"; fi
# What refuses a code is Pocket ID: another program with the same join link
# does not read knock's settings.
if ex a pocketid ask $at "$client"; then fail "Pocket ID gives a code to sign in by, although its client does not allow that"; fi
ex b pocketid browse $at sam "$(page b)"
wait_for "the admin to see who signed in on b" pending -q "sam@example.com"
ex a knock pending
pending "^b " | grep -q "night-shift" || fail "the group Pocket ID has sam in is not offered"

echo "== the groups of Pocket ID put a device in nothing; the admin names them"
ex a knock approve "$(code_of b)" --groups night-shift
wait_for "b to be let in" ex b grep -q Enrolled /tmp/join.log
join d
ex d pocketid browse $at sam "$(page d)"
wait_for "the admin to see who signed in on d" pending -q "sam@example.com"
ex a knock approve "$(code_of d)"
wait_for "d to be let in" ex d grep -q Enrolled /tmp/join.log
devices=$(ex a knock devices); echo "$devices"
grep "^b " <<<"$devices" | grep "sam@example.com" | grep -q "night-shift" || fail "b is not sam's, in the group the admin named"
if grep "^d " <<<"$devices" | grep -q "night-shift"; then fail "d is in a group that only Pocket ID named"; fi

echo "== an email address that Pocket ID has not verified does not count"
join e
ex e pocketid browse $at kit "$(page e)"
# The device itself sees that the statement is of no use, and says so where
# its owner can read it. The admin is shown no owner.
wait_for "e to say why the sign-in does not count" ex e grep -q "has not verified this person's email address" /tmp/join.log
if pending -q "kit@example.com"; then fail "an email address that was never verified is shown as the owner"; fi
pending -q "^e " || fail "e no longer waits to be let in by its code"
ex e pkill -x knock || true

echo "== by a code on another device, once an admin allows it"
ex a knock sign-in set $at "$client" --by-code --yes
ex a knock sign-in show
# Allowed here and not yet in Pocket ID: the device says at once that the
# code is of no use, and signing in on it still works.
join f
wait_for "f to say that Pocket ID gives it no code" ex f grep -q "The code for another device signed nobody in" /tmp/join.log
if ex f grep -q "type this code" /tmp/join.log; then fail "f shows a code that Pocket ID never gave"; fi
ex f pocketid browse $at sam "$(page f)"
wait_for "the admin to see who signed in on f" pending -q "^f .*sam@example.com"
ex f pkill -x knock || true
ex a pocketid codes $at "$client" on
ex a pocketid ask $at "$client" >/dev/null || fail "Pocket ID gives no code although its client now allows that"
join c
wait_for "c to show a code to sign in by" ex c grep -q "type this code" /tmp/join.log
ex c cat /tmp/join.log
code=$(ex c sed -n 's/.*type this code: *//p' /tmp/join.log)
if ex a pocketid type $at sam "WRONG-CODE" 2>/dev/null; then fail "Pocket ID took a code that no device shows"; fi
ex a pocketid type $at sam "$code"
wait_for "the admin to see who typed the code of c" pending -q "^c .*sam@example.com"
ex a knock pending
ex a knock approve "$(code_of c)"
wait_for "c to be let in" ex c grep -q Enrolled /tmp/join.log
ex a knock devices | grep "^c " | grep -q "sam@example.com" || fail "c is not sam's"
echo "ALL PASSED"
