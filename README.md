# knock-knock

A self-hosted, WireGuard-based mesh network in which **the control server is not trusted**.
Admins sign every membership change and each device checks the signatures, so a compromised
server cannot add a device or redirect an address. See [docs/design.md](docs/design.md) for
the design, its limits and the roadmap.

**Status: step 1 of 6. Not ready for production.** Devices connect directly, so they must be
able to reach each other (same LAN, or one with a public or forwarded UDP port). NAT traversal
is step 2. Until access policies arrive in step 3, every enrolled device can reach every other.

## Try it

    go build -o bin/ ./cmd/...

1. **Server** (Linux; TCP 8443 must be reachable):

       sudo ./bin/knock-server --advertise vpn.example.com:8443

   It prints a private claim link.

2. **Your computer:**

       ./bin/knock create -        # paste the claim link
       ./bin/knock invite

   Back up the admin key file it names. Losing it means losing control of the network.

3. **Each device:**

       sudo ./bin/knock join -     # paste the invite link
       sudo ./bin/knock up

   For a device behind a port forward, add `--endpoint PUBLIC_IP:PORT --port PORT`.

`knock status` shows connections. `knock revoke <name>` removes a device permanently.
To enroll by approval instead of a secret link, use `knock link`, then `knock approve`.

## Test

    go test -race ./...
    test/e2e/run.sh        # real programs in Linux containers; needs Docker
