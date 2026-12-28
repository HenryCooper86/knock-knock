package netif

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Unchecked lists the interfaces of this computer on which a packet may
// arrive under an address that is reached another way, such as a knock
// address arriving from the local network. Linux checks that only where the
// reverse path filter is strict (1); "loose" (2) asks no more than that the
// address is reachable at all, which a knock address always is.
//
// What comes through the tunnel is not concerned: there, WireGuard ties each
// address to its device's key.
func Unchecked() []string { return unchecked("/proc/sys/net/ipv4/conf") }

func unchecked(dir string) (out []string) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name, "rp_filter"))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	all := read("all")
	if all == "" {
		return nil // nothing to go by
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		n := e.Name()
		if n == "all" || n == "default" || n == "lo" || strings.HasPrefix(n, "knock") {
			continue
		}
		// The stricter of the two counts, and strict is the middle value.
		if v := read(n); v != "" && all != "1" && v != "1" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}
