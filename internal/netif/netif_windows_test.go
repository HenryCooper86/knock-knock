package netif

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/HenryCooper86/knock-knock/internal/winacl"
)

// This makes a real network adapter and changes the firewall and the DNS
// rules of the computer it runs on, so it runs only where it is asked to: on
// a machine made for the test, as an administrator.
func TestRealAdapter(t *testing.T) {
	if os.Getenv("KNOCK_TEST_ADAPTER") == "" {
		t.Skip("set KNOCK_TEST_ADAPTER=1 on a machine made for tests")
	}
	if err := Prepare(); err != nil {
		t.Fatal(err)
	}
	dev, err := tun.CreateTUN(DefaultName, MTU)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	name, err := dev.Name()
	if err != nil {
		t.Fatal(err)
	}
	ip, prefix := netip.MustParseAddr("100.90.7.1"), netip.MustParsePrefix("100.90.0.0/16")
	if err := Configure(name, ip, prefix); err != nil {
		t.Fatal(err)
	}
	defer Unconfigure()
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	addrs, _ := link.Addrs()
	found := false
	for _, a := range addrs {
		found = found || strings.HasPrefix(a.String(), ip.String()+"/16")
	}
	if !found {
		t.Errorf("the adapter has %v", addrs)
	}
	if size, err := powershell(`(Get-NetIPInterface -InterfaceAlias ` + quote(name) + ` -AddressFamily IPv4).NlMtu`); err != nil || strings.TrimSpace(size) != "1280" {
		t.Errorf("the packet size is %q (%v)", size, err)
	}
	rules, err := powershell(`Get-NetFirewallRule -Group 'knock-knock' | Get-NetFirewallInterfaceFilter | Where-Object { $_.InterfaceAlias -ne 'Any' } | ForEach-Object { $_.InterfaceAlias }`)
	if err != nil || strings.TrimSpace(rules) != name {
		t.Errorf("the firewall lets in what arrives on %q, want %q (%v)", rules, name, err)
	}

	self, _ := os.Executable()
	if got, err := powershell(`Get-NetFirewallRule -Group 'knock-knock' | Get-NetFirewallApplicationFilter | Where-Object { $_.Program -ne 'Any' } | ForEach-Object { $_.Program }`); err != nil || !strings.EqualFold(strings.TrimSpace(got), winacl.Long(self)) {
		t.Errorf("the firewall lets UDP reach %q, want %q (%v)", got, self, err)
	}
	if len(Resolvers()) == 0 {
		t.Error("this computer asks no DNS server at all")
	}

	sys := &System{Interface: name, Overlay: prefix}
	lan := netip.MustParsePrefix("10.77.0.0/24")
	if who, err := sys.RouteOwner(lan); err != nil || who != Nobody {
		t.Fatalf("before a route: %v %v", who, err)
	}
	if err := sys.AddRoute(lan); err != nil {
		t.Fatal(err)
	}
	if err := sys.AddRoute(lan); err != nil {
		t.Errorf("adding it twice: %v", err)
	}
	if who, err := sys.RouteOwner(lan); err != nil || who != Ours {
		t.Errorf("after adding: %v %v", who, err)
	}
	if err := sys.RemoveRoute(lan); err != nil {
		t.Fatal(err)
	}
	if err := sys.RemoveRoute(lan); err != nil {
		t.Errorf("removing it twice: %v", err)
	}
	if who, _ := sys.RouteOwner(lan); who != Nobody {
		t.Errorf("after removing: %v", who)
	}

	zones := []Zone{{Domain: "corp.example", Servers: []netip.Addr{netip.MustParseAddr("100.90.7.53")}}, {Domain: ".", Servers: []netip.Addr{netip.MustParseAddr("100.90.7.53")}}}
	if _, err := sys.SetDNS(netip.Addr{}, zones); err != nil {
		t.Fatal(err)
	}
	const list = `Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'knock-knock' } | ForEach-Object { ($_.Namespace -join ',') + ' ' + ($_.NameServers -join ',') }`
	if got, err := powershell(list); err != nil || strings.TrimSpace(got) != ".corp.example 100.90.7.53" {
		t.Errorf("the DNS rules: %q (%v)", got, err)
	}
	if _, err := sys.SetDNS(netip.Addr{}, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := powershell(list); err != nil || strings.TrimSpace(got) != "" {
		t.Errorf("the DNS rules after taking them back: %q (%v)", got, err)
	}
	if err := Unconfigure(); err != nil {
		t.Fatal(err)
	}
	if got, err := powershell(`@(Get-NetFirewallRule -Group 'knock-knock' -ErrorAction SilentlyContinue).Count`); err != nil || strings.TrimSpace(got) != "0" {
		t.Errorf("firewall rules left behind: %q (%v)", got, err)
	}
}

func TestWintunIsBuiltIn(t *testing.T) {
	// A file that is not a program would only fail when a device starts.
	if len(wintunDLL) < 100<<10 || string(wintunDLL[:2]) != "MZ" {
		t.Fatalf("the Wintun driver built into this program is %d bytes", len(wintunDLL))
	}
}
