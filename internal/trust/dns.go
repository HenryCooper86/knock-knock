package trust

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// DNS names the servers that answer for a domain and everything under it.
// The domain "." stands for every other name, and is used only by devices
// that send their internet traffic through an exit.
type DNS struct {
	Domain  string       `json:"domain"`
	Servers []netip.Addr `json:"servers"`
}

// AllNames is the domain of the entry for names that no other entry covers.
const AllNames = "."

const (
	maxDNS        = 50
	maxDNSServers = 3
)

// ValidDomain reports whether s can be the domain of a DNS entry. It is used
// in file names on devices, so it is strict.
func ValidDomain(s string) bool {
	if s == AllNames {
		return true
	}
	if len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func (l *Log) checkDNS(d DNS) error {
	own := l.genesis.Name + ".internal"
	switch {
	case !ValidDomain(d.Domain):
		return errors.New("a domain is lower case letters, digits and hyphens between dots, such as corp.example, or . for every other name")
	case d.Domain == own || strings.HasSuffix(d.Domain, "."+own) || d.Domain == "internal":
		return fmt.Errorf("%s holds this network's own device names", own)
	case len(d.Servers) == 0 || len(d.Servers) > maxDNSServers:
		return fmt.Errorf("a domain needs between 1 and %d servers", maxDNSServers)
	}
	for i, ip := range d.Servers {
		if !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.As4()[0] >= 240 {
			return fmt.Errorf("%s cannot be a DNS server here; use an IPv4 address that devices can reach", ip)
		}
		if slices.Contains(d.Servers[:i], ip) {
			return fmt.Errorf("%s is listed twice", ip)
		}
	}
	if _, ok := l.dns[d.Domain]; !ok && len(l.dns) >= maxDNS {
		return errors.New("too many domains")
	}
	return nil
}

// DNS lists the signed DNS entries by domain.
func (l *Log) DNS() []DNS {
	out := make([]DNS, 0, len(l.dns))
	for _, d := range l.dns {
		d.Servers = slices.Clone(d.Servers)
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b DNS) int { return strings.Compare(a.Domain, b.Domain) })
	return out
}
