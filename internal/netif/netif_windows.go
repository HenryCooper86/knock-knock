package netif

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/HenryCooper86/knock-knock/internal/pwsh"
	"github.com/HenryCooper86/knock-knock/internal/winacl"
)

// DefaultName is the name of the network adapter, as Windows shows it.
const DefaultName = "knock"

// HostsFile is where the operating system looks up names before asking DNS.
var HostsFile = filepath.Join(pwsh.System32(), "drivers", "etc", "hosts")

// The adapter keeps one identity, so that Windows remembers it between runs
// and does not count a new network each time.
var adapterID = windows.GUID{Data1: 0x6b6e6f63, Data2: 0x6b2d, Data3: 0x4b6e, Data4: [8]byte{0x8f, 0x63, 0x6b, 0x6e, 0x6f, 0x63, 0x6b, 0x31}}

// Prepare gets the system ready for an interface to be made. Wintun is loaded
// from the folder of this program and nowhere else, so its file is put there:
// the one built into this program, whatever was there before.
func Prepare() error {
	if len(wintunDLL) == 0 {
		return errors.New("this build of knock has no Wintun driver for this kind of processor")
	}
	tun.WintunTunnelType = "knock"
	tun.WintunStaticRequestedGUID = &adapterID
	self, err := os.Executable()
	if err != nil {
		return err
	}
	file := filepath.Join(filepath.Dir(self), "wintun.dll")
	if old, err := os.ReadFile(file); err == nil && bytes.Equal(old, wintunDLL) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".wintun-*.tmp")
	if err != nil {
		return fmt.Errorf("putting the Wintun driver next to knock: %w", err)
	}
	defer os.Remove(tmp.Name()) // does nothing after a successful rename
	_, err = tmp.Write(wintunDLL)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return fmt.Errorf("putting the Wintun driver next to knock: %w", err)
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return fmt.Errorf("putting the Wintun driver next to knock: %w", err)
	}
	return nil
}

func luidOf(name string) (winipcfg.LUID, error) {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("finding %s: %w", name, err)
	}
	return winipcfg.LUIDFromIndex(uint32(link.Index))
}

// Configure assigns ip to the interface. Windows itself routes prefix through
// it, because the address carries the size of the network.
func Configure(name string, ip netip.Addr, prefix netip.Prefix) error {
	luid, err := luidOf(name)
	if err != nil {
		return err
	}
	if err := luid.SetIPAddresses([]netip.Prefix{netip.PrefixFrom(ip, prefix.Bits())}); err != nil {
		return fmt.Errorf("setting address on %s: %w", name, err)
	}
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return fmt.Errorf("reading the settings of %s: %w", name, err)
	}
	row.NLMTU = MTU
	// Lower than any real adapter's, so that a route through the overlay wins
	// over one of the same size elsewhere, as an admin's route is meant to.
	row.UseAutomaticMetric = false
	row.Metric = 5
	if err := row.Set(); err != nil {
		return fmt.Errorf("setting the packet size of %s: %w", name, err)
	}
	return openFirewall(name)
}

// Windows counts the overlay as a public network and its firewall would drop
// what other devices send here, also what the rules allow. This program has
// already refused everything the signed rules do not allow before a packet
// reaches Windows, so the firewall lets in what arrives on this one adapter.
//
// A second rule lets UDP reach this program on the other adapters. That is
// how another device's first packet arrives when this one has an open port,
// or when the other's router gave it a new address. WireGuard answers
// nothing to a sender it does not know.
func openFirewall(name string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	script := `$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'knock-knock: what the signed rules allow' -Group 'knock-knock' -Direction Inbound -Action Allow -Profile Any -InterfaceAlias ` + quote(name) + ` | Out-Null
New-NetFirewallRule -DisplayName 'knock-knock: connections from other devices' -Group 'knock-knock' -Direction Inbound -Action Allow -Profile Any -Protocol UDP -Program $env:KNOCK_PROGRAM | Out-Null
`
	// The firewall knows a program by its path written out in full.
	if _, err := pwsh.Run(context.Background(), script, "KNOCK_PROGRAM="+winacl.Long(self)); err != nil {
		return fmt.Errorf("letting the Windows firewall accept what the rules allow on %s: %w", name, err)
	}
	return nil
}

// Unconfigure takes back what Configure and SetDNS changed outside the
// interface, which is gone with the program.
func Unconfigure() error {
	_, err := powershell(`Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'knock-knock' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
`)
	return err
}

// CanForward reports whether this system can be a router.
const CanForward = false

type forwarder struct {
	mu      sync.Mutex
	applied string // the zones in effect, once they have been set
	cleaned bool
}

// Forward is not supported on Windows.
func (s *System) Forward(to []netip.Prefix) error {
	if len(to) == 0 {
		return nil
	}
	return errors.New("only Linux devices can forward")
}

// UseExit is not supported on Windows.
func (s *System) UseExit(on bool) error {
	if !on {
		return nil
	}
	return errors.New("only Linux devices can send their internet traffic through an exit")
}

// MarkDialer does nothing on Windows, where no exit can be used.
func MarkDialer(*net.Dialer) {}

// NeedsForwarder says whether SetDNS expects this program to answer at the
// address it is given. Windows asks the signed servers itself.
const NeedsForwarder = false

var domainName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// SetDNS makes Windows ask the servers of each domain for names under it,
// with one rule of its name resolution policy per domain. The entry for every
// other name is not used here. A domain that already has a rule from
// something else keeps it.
func (s *System) SetDNS(_ netip.Addr, zones []Zone) ([]netip.Addr, error) {
	var script strings.Builder
	script.WriteString(`$ErrorActionPreference = 'Stop'
$all = @(Get-DnsClientNrptRule)
$all | Where-Object { $_.Comment -eq 'knock-knock' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
$other = @($all | Where-Object { $_.Comment -ne 'knock-knock' } | ForEach-Object { $_.Namespace })
`)
	n := 0
	for _, z := range zones {
		// A domain becomes part of a command. The log checks them, and so does this.
		if z.Domain == "." || !domainName.MatchString(z.Domain) || len(z.Servers) == 0 {
			continue
		}
		var servers []string
		for _, ip := range z.Servers {
			servers = append(servers, quote(ip.String()))
		}
		ns := quote("." + z.Domain)
		fmt.Fprintf(&script, "if ($other -contains %s) { Write-Output %s } else { Add-DnsClientNrptRule -Namespace %s -NameServers %s -Comment 'knock-knock' }\n", ns, quote("clash "+z.Domain), ns, strings.Join(servers, ","))
		n++
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	want := script.String()
	if s.applied == want || (n == 0 && s.cleaned && s.applied == "") {
		return nil, nil
	}
	out, err := powershell(want)
	if err != nil {
		return nil, fmt.Errorf("setting the DNS servers of each domain: %w", err)
	}
	s.applied, s.cleaned = want, true
	if n == 0 {
		s.applied = ""
	}
	var errs error
	for line := range strings.Lines(out) {
		if d, ok := strings.CutPrefix(strings.TrimSpace(line), "clash "); ok {
			errs = errors.Join(errs, fmt.Errorf("%s: not applied, because something else already chose the DNS servers for it in the name resolution policy of Windows", d))
		}
	}
	return nil, errs
}

// RouteOwner reports whether the system has a route to exactly p. One that
// belongs to something else wins even if ours exists too.
func (s *System) RouteOwner(p netip.Prefix) (Owner, error) {
	luid, err := luidOf(s.Interface)
	if err != nil {
		return Nobody, err
	}
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return Nobody, fmt.Errorf("listing routes: %w", err)
	}
	owner := Nobody
	for i := range rows {
		if rows[i].Loopback || rows[i].DestinationPrefix.Prefix() != p {
			continue
		}
		if rows[i].InterfaceLUID != luid {
			return Other, nil
		}
		owner = Ours
	}
	return owner, nil
}

// AddRoute sends p through the overlay.
func (s *System) AddRoute(p netip.Prefix) error {
	luid, err := luidOf(s.Interface)
	if err != nil {
		return err
	}
	if err := luid.AddRoute(p, netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fmt.Errorf("adding the route to %s: %w", p, err)
	}
	return nil
}

// RemoveRoute undoes AddRoute. A route that is already gone is not an error.
func (s *System) RemoveRoute(p netip.Prefix) error {
	luid, err := luidOf(s.Interface)
	if err != nil {
		return err
	}
	if err := luid.DeleteRoute(p, netip.IPv4Unspecified()); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("removing the route to %s: %w", p, err)
	}
	return nil
}

// quote writes text as one PowerShell string that nothing in it can end.
func quote(text string) string { return "'" + strings.ReplaceAll(text, "'", "''") + "'" }

// powershell runs a script and returns what it printed.
func powershell(script string) (string, error) {
	return pwsh.Run(context.Background(), script)
}

func copyLabel(string, *os.File) error { return nil }

// keepOwner does nothing: a new file in a folder of Windows gets the folder's
// own permissions, which are the ones the old file had.
func keepOwner(os.FileInfo, *os.File) error { return nil }

// inPlace says whether a file that could not be swapped may be rewritten
// where it is. On Windows a file that another program has open cannot be
// replaced, and the hosts file often is.
func inPlace(error) bool { return true }

// Resolvers are the DNS servers this computer asks, on every adapter but
// knock's own.
func Resolvers() []netip.Addr {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range adapters {
		if a.FriendlyName() == DefaultName {
			continue
		}
		for dns := a.FirstDNSServerAddress; dns != nil; dns = dns.Next {
			if ip, ok := netip.AddrFromSlice(dns.Address.IP()); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}
