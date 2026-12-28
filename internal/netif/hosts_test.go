package netif

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func name(ip, short string) Name {
	return Name{netip.MustParseAddr(ip), short + ".home.internal", short}
}

func edit(t *testing.T, old string, names ...Name) string {
	t.Helper()
	b, err := editHosts([]byte(old), names, "MyLaptop.local")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEditHosts(t *testing.T) {
	old := "127.0.0.1\tlocalhost\n10.1.1.1 Git git.corp # not: nas\n#10.2.2.2 web\n"
	block := func(lines string) string { return hostsStart + "\n" + lines + hostsEnd + "\n" }
	nas, git := name("100.80.0.2", "nas"), name("100.80.0.3", "git")
	got := edit(t, old, nas, git, name("100.80.0.4", "localhost"), name("100.80.0.5", "wpad"), name("100.80.0.6", "mylaptop"), name("100.80.0.7", "ip6-x"))
	want := old + block("100.80.0.2\tnas.home.internal nas\n100.80.0.3\tgit.home.internal\n100.80.0.4\tlocalhost.home.internal\n"+
		"100.80.0.5\twpad.home.internal\n100.80.0.6\tmylaptop.home.internal\n100.80.0.7\tip6-x.home.internal\n")
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if again := edit(t, got, nas); again != old+block("100.80.0.2\tnas.home.internal nas\n") {
		t.Errorf("replacing: %s", again)
	}
	if edit(t, got) != old {
		t.Error("removing does not restore the file")
	}
	// Lines someone added after ours are kept.
	if after := edit(t, got+"10.9.9.9 new\n"); after != old+"10.9.9.9 new\n" {
		t.Errorf("lost later lines: %s", after)
	}
	if edit(t, "") != "" || edit(t, "x y") != "x y" || !strings.HasPrefix(edit(t, "x y", nas), "x y\n#") {
		t.Error("files without a final newline")
	}
	for _, bad := range []string{hostsStart + "\n1.1.1.1 a\n", hostsEnd + "\n", hostsStart + "\n" + hostsStart + "\n" + hostsEnd + "\n"} {
		if _, err := editHosts([]byte(old+bad), []Name{nas}, "h"); err == nil {
			t.Errorf("edited a damaged file: %q", bad)
		}
	}
}

func TestSetHosts(t *testing.T) {
	dir := t.TempDir()
	real, link := filepath.Join(dir, "real"), filepath.Join(dir, "hosts")
	if err := os.WriteFile(real, []byte("127.0.0.1 localhost\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", link); err != nil {
		t.Fatal(err)
	}
	if err := SetHosts(link, []Name{name("100.80.0.2", "nas")}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(real)
	fi, _ := os.Stat(real)
	if !strings.Contains(string(b), "nas.home.internal nas") || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640) {
		t.Errorf("%s %s", fi.Mode(), b)
	}
	if err := SetHosts(link, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(real); string(b) != "127.0.0.1 localhost\n" {
		t.Errorf("after removal: %q", b)
	}
	if fs, _ := os.ReadDir(dir); len(fs) != 2 {
		t.Errorf("left files behind: %v", fs)
	}
	if err := SetHosts(filepath.Join(dir, "none"), nil); err == nil {
		t.Error("created a missing file")
	}
}
