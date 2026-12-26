# knock-knock

A self-hosted, WireGuard-based mesh network in which **the control server is not trusted**.
Admins sign every membership change and each device checks the signatures, so a compromised
server cannot add a device or redirect an address. See [docs/design.md](docs/design.md) for
the design, its limits and the roadmap.

**Status: step 3 of 6. Not ready for production.** Devices connect directly through most NATs and
use an encrypted relay when they cannot. Nothing is allowed until an admin-signed policy allows it.

## Try it

    go build -o bin/ ./cmd/...

1. **Server** (Linux; open TCP and UDP 8443):

       sudo ./bin/knock-server --advertise vpn.example.com:8443

   It prints a private claim link.

2. **Your computer:**

       ./bin/knock create -        # paste the claim link
       ./bin/knock invite

   Back up the admin key file it names. Losing it means losing control of the network.

3. **Each device:**

       sudo ./bin/knock join -     # paste the invite link
       sudo ./bin/knock up

   No ports need to be open on devices. If one has a port forward, use it with `--endpoint PUBLIC_IP:PORT --port PORT`.

4. **Allow access.** Devices cannot reach each other until a policy says so. Write a file:

       allow laptop -> nas: tcp/22, tcp/443, icmp
       allow @family -> @servers: tcp/8096   # media

   Then, on your computer:

       ./bin/knock group nas servers
       ./bin/knock policy apply access.txt     # shows what changes and asks first
       ./bin/knock explain laptop nas tcp/22   # says which rule allows it

   To allow everything, use `allow * -> *: any`.

`knock status` shows connections and what was recently blocked. `knock revoke <name>` removes a device permanently.
To enroll by approval instead of a secret link, use `knock link`, then `knock approve`.

## Test

    go test -race ./...
    test/e2e/run.sh        # real programs in Linux containers; needs Docker
    test/e2e/policy.sh     # access rules with real connections; needs Docker
    test/e2e/nat.sh        # NAT traversal through real NAT routers; needs Docker
