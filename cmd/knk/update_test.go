package main

import (
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

func TestNewest(t *testing.T) {
	was := version.Knock
	version.Knock = "0.7.0"
	defer func() { version.Knock = was }()
	for _, c := range []struct {
		says    []string
		name, v string
	}{
		{nil, "", ""},
		{[]string{"", "0.6.0", "0.7.0", "0.7", "x", "-1", "0.7.0-rc1"}, "", ""},
		{[]string{"0.8.0", "0.10.0", "0.9.0"}, "b", "0.10.0"},
		{[]string{"garbage9", "1"}, "b", "1"},
	} {
		var peers []node.PeerStatus
		for i, v := range c.says {
			peers = append(peers, node.PeerStatus{Name: string(rune('a' + i)), Knock: v})
		}
		if name, v := newest(peers); name != c.name || v != c.v {
			t.Errorf("%q: %q %q", c.says, name, v)
		}
	}
}

// Whoever takes over the account on GitHub can put anything into the tap. None
// of it may get as far as Homebrew, which would run it.
func TestSignedTap(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil || runtime.GOOS == "windows" {
		t.Skip("Homebrew is for macOS and Linux, and needs Git")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	const signed = "class Knk\nend\n"
	for name, c := range map[string]struct {
		there, here func(dir string) // what happens to GitHub's side, and to this computer's
		tree        func(git func(dir string, args ...string) string, dir string) string
		ok          bool
	}{
		"settings of the user": {here: func(dir string) {
			f, err := os.OpenFile(filepath.Join(dir, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0)
			if err == nil {
				_, err = f.WriteString("[core]\nautocrlf = true\n[merge]\nverifySignatures = true\n")
				err = errors.Join(err, f.Close())
			}
			if err != nil {
				t.Fatal(err)
			}
		}, ok: true},
		"a folder that is a link": {here: func(dir string) {
			if err := errors.Join(os.Rename(dir, dir+"-real"), os.Symlink(dir+"-real", dir)); err != nil {
				t.Fatal(err)
			}
		}, ok: true},
		// Git shows the first of them, and puts the second into the folder.
		"two formulas of one name": {tree: func(git func(string, ...string) string, dir string) string {
			lay(t, dir, ".git/evil", "evil")
			entry := func(blob string) string {
				id, err := hex.DecodeString(blob)
				if err != nil {
					t.Fatal(err)
				}
				return "100644 knk.rb\x00" + string(id)
			}
			lay(t, dir, ".git/tree", entry(git(dir, "rev-parse", "HEAD:Formula/knk.rb"))+entry(git(dir, "hash-object", "-w", ".git/evil")))
			formula := git(dir, "hash-object", "-t", "tree", "-w", "--literally", ".git/tree")
			id, err := hex.DecodeString(formula)
			if err != nil {
				t.Fatal(err)
			}
			raw := "40000 Formula\x00" + string(id)
			for _, f := range []string{"LICENSE", "README.md"} {
				id, _ := hex.DecodeString(git(dir, "rev-parse", ":"+f))
				raw += "100644 " + f + "\x00" + string(id)
			}
			lay(t, dir, ".git/tree", raw)
			return git(dir, "hash-object", "-t", "tree", "-w", "--literally", ".git/tree")
		}},
		"as it should be":    {ok: true},
		"left by the Finder": {here: func(dir string) { lay(t, dir, ".DS_Store", "x") }, ok: true},
		"another formula":    {there: func(dir string) { lay(t, dir, "Formula/knk.rb", "evil") }},
		"a second knk.rb":    {there: func(dir string) { lay(t, dir, "Formula/k/knk.rb", "evil") }},
		"a list of new names": {there: func(dir string) {
			lay(t, dir, "formula_renames.json", `{"knk":"other"}`)
			lay(t, dir, "Formula/other.rb", "evil")
		}},
		"one that moved":         {there: func(dir string) { lay(t, dir, "tap_migrations.json", "{}") }},
		"a command for Homebrew": {there: func(dir string) { lay(t, dir, "cmd/upgrade.rb", "evil") }},
		"an alias": {there: func(dir string) {
			os.Mkdir(filepath.Join(dir, "Aliases"), 0o755)
			os.Symlink("../Formula/knk.rb", filepath.Join(dir, "Aliases", "knk"))
		}},
		"a link": {there: func(dir string) {
			os.Remove(filepath.Join(dir, "README.md"))
			os.Symlink("Formula/knk.rb", filepath.Join(dir, "README.md"))
		}},
		"no formula":                 {there: func(dir string) { os.Remove(filepath.Join(dir, "Formula/knk.rb")) }},
		"a file that is only here":   {here: func(dir string) { lay(t, dir, "Formula/k/knk.rb", "evil") }},
		"a folder that is only here": {here: func(dir string) { os.Symlink(t.TempDir(), filepath.Join(dir, "Formula", "k")) }},
		"a formula changed here":     {here: func(dir string) { lay(t, dir, "Formula/knk.rb", "evil") }},
	} {
		t.Run(name, func(t *testing.T) {
			top := t.TempDir()
			there, here := filepath.Join(top, "there"), filepath.Join(top, "here")
			git := func(dir string, args ...string) string {
				t.Helper()
				c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com"}, args...)...)
				out, err := c.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v %s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			for _, f := range []string{"Formula/knk.rb", "LICENSE", "README.md"} {
				lay(t, there, f, "from before\n")
			}
			git(top, "init", "-q", there)
			git(there, "add", ".")
			git(there, "commit", "-qm", "before")
			git(top, "clone", "-q", there, here)
			before := git(here, "rev-parse", "HEAD")
			lay(t, there, "Formula/knk.rb", signed)
			if c.there != nil {
				c.there(there)
			}
			git(there, "add", ".")
			git(there, "commit", "-qm", "the release")
			if c.tree != nil {
				git(there, "update-ref", "HEAD", git(there, "commit-tree", c.tree(git, there), "-p", "HEAD", "-m", "evil"))
			}
			if c.here != nil {
				c.here(here)
			}
			// This leads Git elsewhere, if it is let.
			t.Setenv("GIT_DIR", filepath.Join(top, "nowhere"))
			err := signedTap(t.Context(), here, []byte(signed))
			os.Unsetenv("GIT_DIR")
			if (err == nil) != c.ok {
				t.Fatalf("got %v", err)
			}
			if c.there != nil && name != "no formula" && !errors.Is(err, errUnsigned) {
				t.Errorf("does not say why: %v", err)
			}
			b, _ := os.ReadFile(filepath.Join(here, "Formula/knk.rb"))
			if (c.there != nil || c.tree != nil) && (string(b) != "from before\n" || git(here, "rev-parse", "HEAD") != before) {
				t.Errorf("what is on GitHub came onto this computer: %q", b)
			}
			if c.ok && string(b) != signed {
				t.Errorf("has %q", b)
			}
		})
	}
	if err := signedTap(t.Context(), t.TempDir(), []byte(signed)); err == nil || !strings.Contains(err.Error(), "does not have knk from") {
		t.Errorf("without a tap: %v", err)
	}
}

func lay(t *testing.T, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(text), 0o644)); err != nil {
		t.Fatal(err)
	}
}
