package netif

import (
	"fmt"
	"net/netip"
	"os/exec"
)

// DefaultName lets the kernel choose the next free utun number.
const DefaultName = "utun"

// Configure assigns ip and routes prefix through the interface.
func Configure(name string, ip netip.Addr, prefix netip.Prefix) error {
	for _, args := range [][]string{
		{"/sbin/ifconfig", name, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up"},
		{"/sbin/route", "-q", "-n", "add", "-net", prefix.String(), "-interface", name},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", args[0], err, out)
		}
	}
	return nil
}
