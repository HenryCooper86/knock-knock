package netif

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// The driver files are the ones WireGuard LLC published, byte for byte. A
// program that carries them runs them as the system.
func TestWintunFiles(t *testing.T) {
	for file, want := range map[string]string{
		"wintun/amd64/wintun.dll": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
		"wintun/arm64/wintun.dll": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s is not the published file: its SHA-256 is %x", file, sum)
		}
	}
}
