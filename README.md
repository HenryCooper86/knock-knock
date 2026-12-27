# knock-knock

A self-hosted, WireGuard-based mesh network in which **the control server is not trusted**.
Admins sign every membership change and each device checks the signatures, so a compromised
server cannot add a device or redirect an address. See [docs/design.md](docs/design.md) for
the design, its limits and the roadmap.

**Status: all 6 planned steps are done, but not ready for production;** see the end of the design
document for what is missing. Devices connect directly through most NATs and
use an encrypted relay when they cannot. Nothing is allowed until an admin-signed policy allows it.
Devices reach each other by name, and can reach networks behind a device. Three servers keep the network
manageable when one fails.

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

5. **Use names.** `ssh nas` or `ssh nas.home.internal`, where `home` is the network's name. Names are
   lines in `/etc/hosts`, removed when knock stops. `knock up --no-names` leaves the file alone.

6. **Reach things that cannot run knock,** such as a printer or an office network, through a Linux device there:

       ./bin/knock route add printer 192.168.1.20 nas
       ./bin/knock route add office 192.168.1.0/24 nas
       sudo ./bin/knock up --router            # on nas; needs iptables

   Then allow them by name, for example `allow laptop -> printer: tcp/631`. `*` does not include them.

7. **Use the dashboard** for any of this: `./bin/knock dashboard` opens it in your browser. It runs on
   your computer, not on the server, because it uses your admin key.

8. **Let people sign in** when they add a device, so you see whose it is:

       ./bin/knock sign-in set https://accounts.google.com CLIENT_ID --client-secret SECRET
       ./bin/knock link                       # the command to run on new devices

   Any OpenID Connect provider works. Register a desktop or public client that may redirect to
   `http://127.0.0.1` on any port. If yours needs a fixed port, use `knock join --sign-in-port N` and
   register `http://127.0.0.1:N/callback`. Use this client for nothing else, because the server sees
   the sign-in results it passes on. You still approve each device, and a device without a browser can
   be approved by its code. Update knock on every device before you turn this on.

9. **Survive the loss of a server.** Start two more servers, on different machines, as in step 1. Each
   prints its own claim link. All of them must be able to reach each other on their port. Then, on your computer:

       ./bin/knock server add -        # paste the second server's claim link
       ./bin/knock server add -        # and the third's
       ./bin/knock server list         # says what can fail

   Any one of the three can now fail or restart. Devices learn the new servers by themselves. Update knock
   on every device before you add the first one. To replace a server for good: `knock server remove
   <address>`, then add a new one. To update the servers, do one at a time.

   If two of three are lost for good, stop the last one, run `knock-server --take-over` with its usual
   `--data`, start it again, and remove the lost ones. Never do this while the others might still be running: there would be two networks.

`knock status` shows connections and what was recently blocked. `knock revoke <name>` removes a device permanently.
To enroll by approval instead of a secret link, use `knock link`, then `knock approve` or the dashboard.

## Test

    go test -race ./...
    test/e2e/run.sh        # real programs in Linux containers; needs Docker
    test/e2e/policy.sh     # access rules with real connections; needs Docker
    test/e2e/route.sh      # names and networks behind a device; needs Docker
    test/e2e/cluster.sh    # losing and replacing servers; needs Docker
    test/e2e/nat.sh        # NAT traversal through real NAT routers; needs Docker

GitHub runs all of these on every pull request and on `main`.
