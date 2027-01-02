package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/update"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

func write(t *testing.T, mode os.FileMode, text string, path ...string) string {
	t.Helper()
	p := filepath.Join(path...)
	if err := errorsOf(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(text), mode)); err != nil {
		t.Fatal(err)
	}
	return p
}

func errorsOf(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func command(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command(args[0], args[1:]...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// What is in an archive, and that the same files give the same bytes.
func TestArchives(t *testing.T) {
	at := time.Unix(1_800_000_000, 0).UTC()
	files := []file{{"knk", 0o755, []byte("the program")}, {"LICENSE.txt", 0o644, []byte("terms")}}
	a, err := packTar("knk_1", at, files)
	b, err2 := packTar("knk_1", at, files)
	if err := errorsOf(err, err2); err != nil || !bytes.Equal(a, b) {
		t.Fatalf("two archives of the same files differ: %v", err)
	}
	z, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	r := tar.NewReader(z)
	for _, f := range files {
		h, err := r.Next()
		if err != nil || h.Name != "knk_1/"+f.name || h.Mode != int64(f.mode) || !h.ModTime.Equal(at) || h.Uid != 0 || h.Uname != "" {
			t.Fatalf("%+v %v", h, err)
		}
		if got, _ := io.ReadAll(r); !bytes.Equal(got, f.data) {
			t.Errorf("%s has %q", f.name, got)
		}
	}
	a, err = packZip("knk_1", at, files)
	b, err2 = packZip("knk_1", at, files)
	if err := errorsOf(err, err2); err != nil || !bytes.Equal(a, b) {
		t.Fatalf("two archives of the same files differ: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(a), int64(len(a)))
	if err != nil || len(zr.File) != 2 || zr.File[0].Name != "knk_1/knk" || zr.File[0].Mode() != 0o755 || !zr.File[0].Modified.Equal(at) {
		t.Fatalf("%+v %v", zr.File, err)
	}
}

// What is in a .deb, and that the same files give the same packages. Whether
// dpkg, apt, rpm and dnf take them is for test/e2e/packages.sh.
func TestPackages(t *testing.T) {
	at := time.Unix(1_800_000_000, 0).UTC()
	for _, c := range []struct {
		program        string
		control, files []string
	}{
		{"knk", []string{"./control", "./postinst", "./prerm"}, []string{
			"./usr/", "./usr/bin/", "./usr/bin/knk", "./usr/share/", "./usr/share/doc/", "./usr/share/doc/knk/", "./usr/share/doc/knk/copyright",
		}},
		{"knock-server", []string{"./control", "./conffiles", "./postinst", "./prerm", "./postrm"}, []string{
			"./etc/", "./etc/knock-server.conf", "./usr/", "./usr/bin/", "./usr/bin/knock-server", "./usr/lib/", "./usr/lib/systemd/", "./usr/lib/systemd/system/", "./usr/lib/systemd/system/knock-server.service",
			"./usr/share/", "./usr/share/doc/", "./usr/share/doc/knock-server/", "./usr/share/doc/knock-server/copyright",
		}},
	} {
		p := target{c.program, "linux", "arm64"}.pkg([]byte("the program"), []byte("terms"))
		for _, make := range []func(time.Time) ([]byte, error){p.deb, p.rpm} {
			a, err := make(at)
			b, err2 := make(at)
			if err := errorsOf(err, err2); err != nil || !bytes.Equal(a, b) {
				t.Fatalf("two packages of the same files differ: %v", err)
			}
		}
		b, _ := p.deb(at)
		rest, ok := strings.CutPrefix(string(b), "!<arch>\n")
		var parts []string
		for ok && rest != "" {
			size, err := strconv.Atoi(strings.TrimSpace(rest[48:58]))
			if err != nil || rest[58:60] != "`\n" {
				t.Fatalf("%q", rest[:60])
			}
			parts = append(parts, strings.TrimSpace(rest[:16]), rest[60:60+size])
			rest = rest[60+size+size%2:]
		}
		if len(parts) != 6 || parts[0] != "debian-binary" || parts[1] != "2.0\n" || parts[2] != "control.tar.gz" || parts[4] != "data.tar.gz" {
			t.Fatalf("%q", parts)
		}
		list := func(archive string) (names []string, data map[string]string) {
			z, err := gzip.NewReader(strings.NewReader(archive))
			if err != nil {
				t.Fatal(err)
			}
			data = map[string]string{}
			for r := tar.NewReader(z); ; {
				h, err := r.Next()
				if err == io.EOF {
					return names, data
				}
				if err != nil || h.Uid != 0 || h.Gid != 0 || h.Mode&0o022 != 0 || !h.ModTime.Equal(at) {
					t.Fatalf("%+v %v", h, err)
				}
				text, _ := io.ReadAll(r)
				names, data[h.Name] = append(names, h.Name), string(text)
			}
		}
		about, text := list(parts[3])
		files, _ := list(parts[5])
		if !slices.Equal(about, c.control) || !slices.Equal(files, c.files) {
			t.Errorf("%s has %q and %q", c.program, about, files)
		}
		if want := "Package: " + c.program + "\nVersion: " + version.Knock + "\nArchitecture: arm64\n"; !strings.HasPrefix(text["./control"], want) {
			t.Error(text["./control"])
		}
	}
}

// 'knk update' asks for these files by name, and takes the program out.
func TestUpdateFindsItsFiles(t *testing.T) {
	for _, x := range targets {
		if got := update.Archive(x.program, version.Knock, x.os, x.arch); got != x.archive() {
			t.Errorf("asks for %s, and it is %s", got, x.archive())
		}
		pack, called := packTar, x.program
		if x.os == "windows" {
			pack, called = packZip, x.program+".exe"
		}
		b, err := pack(x.folder(), time.Unix(1_800_000_000, 0), []file{{"LICENSE.txt", 0o644, []byte("terms")}, {called, 0o755, []byte("the program")}})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := update.Program(b, x.program, version.Knock, x.os, x.arch); err != nil || string(got) != "the program" {
			t.Errorf("%s: %q %v", x.archive(), got, err)
		}
		if _, err := update.Program(b, x.program, "9.9.9", x.os, x.arch); err == nil {
			t.Errorf("%s: takes a program of another version", x.archive())
		}
		if p := x.pkg(nil, nil); x.os == "linux" && (update.Deb(x.program, version.Knock, x.arch) != p.debName() || update.RPM(x.program, version.Knock, x.arch) != p.rpmName()) {
			t.Errorf("asks for %s and %s, and they are %s and %s", update.Deb(x.program, version.Knock, x.arch), update.RPM(x.program, version.Knock, x.arch), p.debName(), p.rpmName())
		}
	}
}

// Everyone writes an address into this file. If a newer package then brings
// another text, dpkg asks which one to keep, and an update that runs by itself
// stops halfway there. So what the file says is final. A new setting gets its
// default in knock-server.service, with Environment=, and is described in the guide.
func TestSettingsFileIsFinal(t *testing.T) {
	b, err := linux.ReadFile("linux/knock-server.conf")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != "edb5f07762ade24c35b77220004e52526921553746973e703eba6b3c5c8987b0" {
		t.Errorf("knock-server.conf has changed, which breaks updates on Debian and Ubuntu: %s", got)
	}
}

// The notes are written by hand, and a release that is public cannot be changed.
func TestReleaseNotes(t *testing.T) {
	b, err := os.ReadFile("notes.md")
	if err != nil {
		t.Fatal(err)
	}
	made := map[string]bool{}
	for _, x := range targets {
		made[x.archive()] = true
		if x.os == "linux" {
			p := x.pkg(nil, nil)
			made[p.debName()], made[p.rpmName()] = true, true
		}
	}
	named := regexp.MustCompile(`kn(k|ock-server)[_-]\d[\w.-]*`).FindAllString(string(b), -1)
	if len(named) == 0 {
		t.Error("the notes name no file")
	}
	for _, n := range named {
		if !made[n] {
			t.Errorf("the notes name %s, which release %s does not have", n, version.Knock)
		}
	}
	// On GitHub every line of the notes is one on the page.
	for line := range strings.Lines(string(b)) {
		if strings.HasPrefix(line, "  ") {
			t.Errorf("a line that is broken by hand: %q", line)
		}
	}
}

// People are told to compare the key of a release with the website, which is not
// on GitHub.
func TestKeysAreOnTheWebsite(t *testing.T) {
	list, err := os.ReadFile("../internal/update/signers")
	page, err2 := os.ReadFile("../site/index.html")
	if err := errorsOf(err, err2); err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(list)) {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		var key []byte
		for _, word := range strings.Fields(line) {
			if strings.HasPrefix(word, "AAAA") {
				key, err = base64.StdEncoding.DecodeString(word)
			}
		}
		if err != nil || len(key) == 0 {
			t.Fatalf("no key in %q: %v", line, err)
		}
		if print := fmt.Sprintf("SHA256:%s", base64.RawStdEncoding.EncodeToString(sum(key))); !strings.Contains(string(page), print) {
			t.Errorf("the website does not show %s", print)
		}
	}
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// Nothing that this computer has set for Go may change what comes out.
func TestSettings(t *testing.T) {
	for _, v := range []string{"GOFLAGS", "GOEXPERIMENT", "GOAMD64", "CGO_ENABLED", "CGO_CFLAGS", "GOFIPS140", "GOWORK", "GODEBUG"} {
		t.Setenv(v, "set-by-hand")
	}
	t.Setenv("GOMODCACHE", "/where/modules/are")
	env := strings.Join(target{"knk", "linux", "amd64"}.settings("go1.2.3"), "\n")
	if strings.Contains(env, "set-by-hand") || !strings.Contains(env, "GOMODCACHE=/where/modules/are") || !strings.Contains(env, "GOTOOLCHAIN=go1.2.3") {
		t.Error(env)
	}
}

func TestNotices(t *testing.T) {
	t.Chdir("..")
	tool, err := toolchain(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		t        target
		has, not []string
	}{
		{target{"knk", "windows", "amd64"}, []string{"Go standard library", "golang.zx2c4.com/wireguard ", "Wintun", "Lucide", "Inter", "golang.org/x/crypto "}, []string{"hashicorp/raft"}},
		{target{"knock-server", "linux", "arm64"}, []string{"Go standard library", "github.com/hashicorp/raft ", "Mozilla Public License", "go.etcd.io/bbolt "}, []string{"Wintun", "Lucide"}},
	} {
		b, err := x.t.notices(t.Context(), x.t.settings(tool))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range x.has {
			if !strings.Contains(string(b), s) {
				t.Errorf("%v: nothing on %s", x.t, s)
			}
		}
		for _, s := range x.not {
			if strings.Contains(string(b), s) {
				t.Errorf("%v: has %s, which is not in it", x.t, s)
			}
		}
	}
}

func TestSame(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		write(t, 0o644, "1", d, "one")
		write(t, 0o644, "2", d, "two")
	}
	if err := same(a, b); err != nil {
		t.Fatal(err)
	}
	write(t, 0o644, "changed", b, "one")
	write(t, 0o644, "3", b, "three")
	os.Remove(filepath.Join(b, "two"))
	err := same(a, b)
	for _, want := range []string{"one is different", "two is missing", "three should not be there"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not say %q", err, want)
		}
	}
}

// fakeHub stands in for GitHub: "gh" on the path is a script that keeps the
// release in a folder.
const fakeHub = `#!/bin/sh
case " $* " in *" -R HenryCooper86/knock-knock "*) ;; *) echo "which repository?" >&2; exit 1 ;; esac
case "$1 $2" in
"run list") case " $* " in *" --workflow test.yml --branch main --commit $(cat "$HUB/commit") "*) cat "$HUB/runs" ;; *) exit 1 ;; esac ;;
"release "*) [ "$3" = "$(cat "$HUB/tag")" ] || { echo "release not found" >&2; exit 1; } ;;
esac
case "$1 $2" in
"release view") cat "$HUB/draft" ;;
"release download") while [ "$1" != -D ]; do shift; done; mkdir -p "$2" && cp "$HUB"/files/* "$2"/ ;;
"release upload") for f; do :; done
	case " $* " in *" --clobber "*) ;; *) [ ! -e "$HUB/files/$(basename "$f")" ] || { echo "it is there already" >&2; exit 1; } ;; esac
	cp "$f" "$HUB/files/"; if [ -f "$HUB/swap" ]; then echo evil > "$HUB/files/$(cat "$HUB/swap")"; fi ;;
"release edit") case " $* " in *" --draft=false "*) echo false > "$HUB/draft" ;; *) exit 1 ;; esac ;;
esac
`

// A whole release, in a small repository with the release program of this one.
func TestPublish(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for GitHub is a shell script")
	}
	for _, p := range []string{"git", "ssh-keygen"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(err)
		}
	}
	top := t.TempDir()
	hub, origin, repo := filepath.Join(top, "hub"), filepath.Join(top, "origin.git"), filepath.Join(top, "repo")
	write(t, 0o755, fakeHub, top, "bin", "gh")
	t.Setenv("PATH", filepath.Join(top, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HUB", hub)
	t.Setenv("GIT_CONFIG_GLOBAL", write(t, 0o644, "[user]\nname = test\nemail = test@example.com\n[init]\ndefaultBranch = main\n", top, "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for _, k := range []string{"key", "other"} {
		command(t, top, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", k)
	}
	command(t, top, "ssh-keygen", "-q", "-t", "ed25519", "-N", "a passphrase", "-C", "spare", "-f", "spare")

	// A version from before, which knew another key, and the spare one.
	listed := func(key string) string {
		pub, err := os.ReadFile(filepath.Join(top, key+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		return signer + " namespaces=\"" + purpose + "\" " + string(pub)
	}
	write(t, 0o644, listed("other")+listed("spare"), repo, signers)
	command(t, repo, "git", "init", "-q")
	command(t, repo, "git", "add", ".")
	command(t, repo, "git", "commit", "-qm", "before")

	// The real release program, with one small target in place of eight.
	parts, _ := filepath.Glob("linux/*")
	for _, f := range append(parts, "main.go", "publish.go", "key.go", "packages.go", "homebrew.go", "homebrew/knk.rb", "go-license.txt") {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if f == "main.go" {
			from, to := strings.Index(text, "var targets = "), strings.Index(text, "func (t target) folder()")
			text = text[:from] + "var targets = []target{{\"knk\", \"linux\", \"amd64\"}}\n\n" + text[to:]
		}
		write(t, 0o644, text, repo, "release", f)
	}
	for _, f := range []string{"go.mod", "go.sum", "internal/update/update.go", "internal/update/files.go", "internal/update/install.go", "internal/update/install_unix.go"} {
		b, err := os.ReadFile(filepath.Join("..", f))
		if err != nil {
			t.Fatal(err)
		}
		write(t, 0o644, string(b), repo, f)
	}
	write(t, 0o644, "package version\n\nvar Knock = \""+version.Knock+"\"\n", repo, "internal", "version", "version.go")
	write(t, 0o644, "package main\n\nfunc main() { println(\"hello\") }\n", repo, "cmd", "knk", "main.go")
	for _, f := range []string{"LICENSE", "cmd/knk/web/lucide-license.txt", "cmd/knk/web/fonts/inter-license.txt"} {
		write(t, 0o644, "terms\n", repo, f)
	}
	write(t, 0o644, listed("key")+listed("spare"), repo, signers)
	tag := "v" + version.Knock
	command(t, top, "git", "init", "-q", "--bare", origin)
	command(t, repo, "git", "add", ".")
	command(t, repo, "git", "commit", "-qm", "first")
	command(t, repo, "git", "remote", "add", "origin", origin)
	command(t, repo, "git", "tag", tag)
	command(t, repo, "git", "push", "-q", "origin", "main", tag)
	t.Chdir(repo)

	// What GitHub's side does: the same program, in another copy.
	elsewhere := filepath.Join(top, "elsewhere")
	command(t, top, "git", "clone", "-q", origin, elsewhere)
	built := filepath.Join(top, "built")
	command(t, elsewhere, "go", "run", "./release", "build", built)
	name := target{"knk", "linux", "amd64"}.archive()

	commit := command(t, repo, "git", "rev-parse", "HEAD")
	fresh := func(t *testing.T) {
		os.RemoveAll(hub)
		files, err := contents(built)
		if err != nil || len(files) != 6 { // an archive, two packages, the source, the formula and the list
			t.Fatalf("%d files: %v", len(files), err)
		}
		for f, b := range files {
			write(t, 0o644, string(b), hub, "files", f)
		}
		write(t, 0o644, "true\n", hub, "draft")
		write(t, 0o644, tag, hub, "tag")
		write(t, 0o644, commit, hub, "commit")
		write(t, 0o644, `[{"conclusion":"success"}]`, hub, "runs")
	}
	try := func(t *testing.T, says, key string) error {
		t.Helper()
		in, err := os.Open(write(t, 0o644, says, top, "answer"))
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close()
		was := os.Stdin
		os.Stdin = in
		defer func() { os.Stdin = was }()
		err = publish(t.Context(), tag, filepath.Join(top, key))
		if left := command(t, repo, "git", "worktree", "list"); strings.Count(left, "\n") != 0 {
			t.Errorf("left a copy behind: %s", left)
		}
		return err
	}
	public := func() bool { b, _ := os.ReadFile(filepath.Join(hub, "draft")); return string(b) == "false\n" }

	t.Run("as it should be", func(t *testing.T) {
		fresh(t)
		if err := try(t, "y\n", "key"); err != nil || !public() {
			t.Fatalf("public %v: %v", public(), err)
		}
		if err := check(t.Context(), signers, filepath.Join(hub, "files")); err != nil {
			t.Error(err)
		}
		// Somebody who downloads it finds out about any change.
		write(t, 0o644, "evil", hub, "files", name)
		if err := check(t.Context(), signers, filepath.Join(hub, "files")); err == nil || !strings.Contains(err.Error(), "not the file on the list") {
			t.Errorf("a changed file: %v", err)
		}
		sums, _ := checksums(filepath.Join(hub, "files"))
		write(t, 0o644, sums, hub, "files", sumsFile)
		if err := check(t.Context(), signers, filepath.Join(hub, "files")); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("a changed list: %v", err)
		}
	})
	t.Run("again after one that was broken off", func(t *testing.T) {
		fresh(t)
		write(t, 0o644, "half a signature", hub, "files", sigFile)
		if err := try(t, "y\n", "key"); err != nil || !public() {
			t.Fatalf("public %v: %v", public(), err)
		}
		if err := check(t.Context(), signers, filepath.Join(hub, "files")); err != nil {
			t.Error(err)
		}
	})
	t.Run("with a key that the last version does not know", func(t *testing.T) {
		command(t, repo, "git", "tag", "v0.0.1", "HEAD^")
		defer command(t, repo, "git", "tag", "-d", "v0.0.1")
		fresh(t)
		if err := try(t, "y\n\n", "key"); err == nil || !strings.Contains(err.Error(), "nothing was published") || public() {
			t.Errorf("published it without asking again: %v", err)
		}
		if err := try(t, "y\ny\n", "key"); err != nil || !public() {
			t.Errorf("public %v: %v", public(), err)
		}
	})
	t.Run("with the spare key, which the last version knows", func(t *testing.T) {
		command(t, repo, "git", "tag", "v0.0.1", "HEAD^")
		defer command(t, repo, "git", "tag", "-d", "v0.0.1")
		fresh(t)
		answer(t, "not the passphrase")
		if err := try(t, "y\n", "spare"); err == nil || !strings.Contains(err.Error(), "signing") || public() {
			t.Errorf("with a wrong passphrase: %v", err)
		}
		answer(t, "a passphrase")
		if err := try(t, "y\n", "spare"); err != nil || !public() {
			t.Errorf("public %v: %v", public(), err)
		}
	})
	t.Run("from other source than the tag's", func(t *testing.T) {
		fresh(t)
		// A later commit, such as one that someone else just pushed.
		command(t, repo, "git", "commit", "-q", "--allow-empty", "-m", "later")
		if err := try(t, "y\n", "key"); err == nil || !strings.Contains(err.Error(), "switch --detach") || public() {
			t.Errorf("from a later commit: %v", err)
		}
		command(t, repo, "git", "switch", "-q", "--detach", tag)
		if err := try(t, "y\n", "key"); err != nil || !public() {
			t.Errorf("from the tag: %v", err)
		}
		command(t, repo, "git", "switch", "-q", "main")
		command(t, repo, "git", "reset", "-q", "--hard", tag)
		fresh(t)
		more := write(t, 0o644, "package main\n", repo, "release", "more.go")
		if err := try(t, "y\n", "key"); err == nil || !strings.Contains(err.Error(), "more.go") || public() {
			t.Errorf("with another file: %v", err)
		}
		os.Remove(more)
	})
	for _, c := range []struct {
		name, says, key, err string
		change               func(*testing.T)
		public               bool
	}{
		{name: "a changed file", err: "nothing was signed", change: func(t *testing.T) { write(t, 0o644, "evil", hub, "files", name) }},
		{name: "a changed package", err: "knk-" + version.Knock + "-1.x86_64.rpm is different", change: func(t *testing.T) {
			write(t, 0o644, "evil", hub, "files", "knk-"+version.Knock+"-1.x86_64.rpm")
		}},
		{name: "one more file", err: "should not be there", change: func(t *testing.T) { write(t, 0o644, "evil", hub, "files", "install.sh") }},
		{name: "a missing file", err: "is missing", change: func(t *testing.T) { os.Remove(filepath.Join(hub, "files", name)) }},
		{name: "the tests failed", err: "have not passed", change: func(t *testing.T) { write(t, 0o644, `[{"conclusion":"failure"},{"conclusion":""}]`, hub, "runs") }},
		{name: "public already", err: "public already", change: func(t *testing.T) { write(t, 0o644, "false\n", hub, "draft") }, public: true},
		{name: "the answer is no", says: "\n", err: "nothing was published"},
		{name: "a key that is not listed", key: "other", err: "signature is not by a key"},
		{name: "a file changed after the comparison", err: "WARNING", change: func(t *testing.T) { write(t, 0o644, name, hub, "swap") }, public: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fresh(t)
			if c.change != nil {
				c.change(t)
			}
			if c.says == "" {
				c.says = "y\n"
			}
			if c.key == "" {
				c.key = "key"
			}
			if err := try(t, c.says, c.key); err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("got %v", err)
			}
			if public() != c.public {
				t.Errorf("public: %v", public())
			}
			if _, err := os.Stat(filepath.Join(hub, "files", sigFile)); err == nil && !c.public {
				t.Error("a signature was uploaded")
			}
		})
	}
	t.Run("the tag is elsewhere on GitHub", func(t *testing.T) {
		fresh(t)
		write(t, 0o644, "more", elsewhere, "more")
		command(t, elsewhere, "git", "add", ".")
		command(t, elsewhere, "git", "commit", "-qm", "second")
		command(t, elsewhere, "git", "tag", "-f", tag)
		command(t, elsewhere, "git", "push", "-qf", "origin", "main", tag)
		if err := try(t, "y\n", "key"); err == nil || !strings.Contains(err.Error(), "on GitHub") || public() {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a commit that is not on main", func(t *testing.T) {
		fresh(t)
		command(t, repo, "git", "commit", "-q", "--allow-empty", "-m", "aside")
		command(t, repo, "git", "tag", "-f", tag)
		command(t, repo, "git", "push", "-qf", "origin", tag)
		if err := try(t, "y\n", "key"); err == nil || !strings.Contains(err.Error(), "not part of main") || public() {
			t.Errorf("got %v", err)
		}
	})
}

func TestPublishTakesVersionsOnly(t *testing.T) {
	for _, tag := range []string{"main", "v1", "v1.2.3-rc1", "--help", "0.6.0", "v1.2.3\n"} {
		if err := publish(t.Context(), tag, "main.go"); err == nil || !strings.Contains(err.Error(), "not a version") {
			t.Errorf("%q: %v", tag, err)
		}
	}
}
