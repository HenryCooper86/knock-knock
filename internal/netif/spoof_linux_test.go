package netif

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestInterfacesThatDoNotCheckWhereAPacketCameFrom(t *testing.T) {
	make := func(values map[string]string) string {
		dir := t.TempDir()
		for name, v := range values {
			os.MkdirAll(filepath.Join(dir, name), 0o755)
			if err := os.WriteFile(filepath.Join(dir, name, "rp_filter"), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	for _, c := range []struct {
		name   string
		values map[string]string
		want   []string
	}{
		{"loose everywhere, as many systems come", map[string]string{"all": "2", "default": "2", "lo": "0", "eth0": "2", "wlan0": "2", "knock0": "2"}, []string{"eth0", "wlan0"}},
		{"strict for all", map[string]string{"all": "1", "eth0": "0", "wlan0": "2"}, nil},
		{"strict on one", map[string]string{"all": "0", "eth0": "1", "wlan0": "0"}, []string{"wlan0"}},
		{"loose for all beats off on one", map[string]string{"all": "2", "eth0": "0"}, []string{"eth0"}},
		{"nothing to read", map[string]string{}, nil},
	} {
		if got := unchecked(make(c.values)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
