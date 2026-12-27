package netif

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestEditResolv(t *testing.T) {
	old := "# made by the network\nsearch lan\nnameserver 192.168.1.1\nnameserver fe80::1\noptions ndots:1\n"
	to := netip.MustParseAddr("100.80.0.2")
	now, was, err := editResolv([]byte(old), to)
	if err != nil {
		t.Fatal(err)
	}
	want := hostsStart + "\nnameserver 100.80.0.2\n" + hostsEnd + "\n# made by the network\nsearch lan\n" + resolvWas + "nameserver 192.168.1.1\n" + resolvWas + "nameserver fe80::1\noptions ndots:1\n"
	if string(now) != want {
		t.Fatalf("got:\n%s", now)
	}
	if len(was) != 2 || was[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("was %v", was)
	}
	// Doing it again changes nothing, and still knows what was there.
	again, was, err := editResolv(now, to)
	if err != nil || string(again) != want || len(was) != 2 {
		t.Fatalf("%v %v\n%s", err, was, again)
	}
	back, _, err := editResolv(now, netip.Addr{})
	if err != nil || string(back) != old {
		t.Fatalf("not restored: %v\n%s", err, back)
	}
	if _, _, err := editResolv([]byte(hostsStart+"\nnameserver 1.2.3.4\n"), to); err == nil {
		t.Error("accepted damaged lines")
	}
}

func TestSetResolvers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "resolver")
	ip := netip.MustParseAddr("10.0.0.53")
	zones := []Zone{{Domain: "corp.example", Servers: []netip.Addr{ip}}, {Domain: ".", Servers: []netip.Addr{ip}}, {Domain: "../evil", Servers: []netip.Addr{ip}}, {Domain: "taken.example", Servers: []netip.Addr{ip}}}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "taken.example"), []byte("nameserver 1.1.1.1\n"), 0o644)
	if err := setResolvers(dir, zones); err == nil {
		t.Error("did not say that another program's file is in the way")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "corp.example"))
	if string(b) != resolverMark+"\nnameserver 10.0.0.53\n" {
		t.Fatalf("%q", b)
	}
	if fs, _ := os.ReadDir(dir); len(fs) != 2 {
		t.Fatalf("%v", fs)
	}
	if fs, _ := os.ReadDir(filepath.Dir(dir)); len(fs) != 1 {
		t.Fatalf("wrote outside the directory: %v", fs)
	}
	if err := setResolvers(dir, nil); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "taken.example"))
	if fs, _ := os.ReadDir(dir); len(fs) != 1 || string(b) != "nameserver 1.1.1.1\n" {
		t.Fatalf("%v %q", fs, b)
	}
}
