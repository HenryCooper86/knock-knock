// Command release makes what people download, and signs it.
//
//	go run ./release build dist
//	go run ./release publish v0.6.0 --key ~/.ssh/knock-release-1
//	go run ./release key /Volumes/STICK/knock-release-2
//
// GitHub runs the first for a new tag and keeps the result as a draft. The
// second runs on the computer that has the release key: it builds the same
// again, compares every file with the draft, signs and publishes. So nobody
// who takes over the account on GitHub can make a release that passes for a
// real one. The third makes another release key, or tries one. See
// docs/releasing.md.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/version"
)

const sumsFile = "SHA256SUMS"

// target is one program for one kind of computer.
type target struct{ program, os, arch string }

var targets = []target{
	{"knk", "linux", "amd64"}, {"knk", "linux", "arm64"},
	{"knk", "darwin", "amd64"}, {"knk", "darwin", "arm64"},
	{"knk", "windows", "amd64"}, {"knk", "windows", "arm64"},
	{"knock-server", "linux", "amd64"}, {"knock-server", "linux", "arm64"},
}

func (t target) folder() string {
	return strings.Join([]string{t.program, version.Knock, t.os, t.arch}, "_")
}

func (t target) archive() string {
	if t.os == "windows" {
		return t.folder() + ".zip"
	}
	return t.folder() + ".tar.gz"
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	context.AfterFunc(ctx, stop) // a second Ctrl-C ends it at once, as at a question
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	switch {
	case len(args) == 2 && args[0] == "build":
		return build(ctx, args[1], targets)
	case len(args) == 3 && args[0] == "build": // to try something
		return build(ctx, args[1], slices.DeleteFunc(slices.Clone(targets), func(t target) bool { return t.os+"/"+t.arch != args[2] }))
	case len(args) == 4 && args[0] == "publish" && args[2] == "--key":
		return publish(ctx, args[1], args[3])
	case len(args) == 2 && args[0] == "key":
		return addKey(ctx, args[1])
	}
	return errors.New("use 'go run ./release build <new folder> [<system>/<arch>]', 'go run ./release publish <tag> --key <file>' or 'go run ./release key <file>'")
}

// tell runs a program and returns what it printed.
func tell(ctx context.Context, env []string, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = env // nil is this program's own
	var out, problem bytes.Buffer
	c.Stdout, c.Stderr = &out, &problem
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, strings.TrimSpace(problem.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

var goLine = regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)$`)

// toolchain is the version of Go that go.mod names. Another one would make
// other files, also of the same source.
func toolchain(source string) (string, error) {
	mod, err := os.ReadFile(filepath.Join(source, "go.mod"))
	if err != nil {
		return "", fmt.Errorf("run this in the folder of the repository: %w", err)
	}
	m := goLine.FindSubmatch(mod)
	if m == nil {
		return "", errors.New("go.mod does not name an exact version of Go")
	}
	return "go" + string(m[1]), nil
}

// settings returns the environment for building t. Whatever this computer has
// set for Go and would change the result is left out.
func (t target) settings(toolchain string) []string {
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		name = strings.ToUpper(name)
		keep := []string{"GOPATH", "GOMODCACHE", "GOCACHE", "GOTMPDIR"} // only where things are
		return (strings.HasPrefix(name, "GO") || strings.HasPrefix(name, "CGO_")) && !slices.Contains(keep, name)
	})
	return append(env, "GOENV=off", "GOTOOLCHAIN="+toolchain, "GOWORK=off", "GOFLAGS=-mod=readonly", "CGO_ENABLED=0",
		"GOOS="+t.os, "GOARCH="+t.arch, "GOAMD64=v1", "GOARM64=v8.0")
}

// build makes every archive and package, what Homebrew needs, and the list of
// their checksums, in a new folder.
// The same source gives the same bytes on every computer.
func build(ctx context.Context, dir string, targets []target) error {
	tool, err := toolchain(".")
	if err != nil {
		return err
	}
	if runtime.Version() != tool { // it packs the archives
		return fmt.Errorf("this takes %s, and here is %s; put GOTOOLCHAIN=%s in front of the command", tool, runtime.Version(), tool)
	}
	stamp, err := tell(ctx, nil, "git", "log", "-1", "--format=%ct")
	if err != nil {
		return err
	}
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "knock-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	errs := make(chan error)
	room := make(chan struct{}, 4)
	for _, t := range targets {
		go func() {
			room <- struct{}{}
			defer func() { <-room }()
			errs <- t.build(ctx, tool, work, dir, time.Unix(seconds, 0).UTC())
		}()
	}
	for range targets {
		if e := <-errs; e != nil && err == nil {
			err = e
			stop()
		}
	}
	if err != nil {
		return err
	}
	if err := homebrew(ctx, dir, time.Unix(seconds, 0).UTC()); err != nil {
		return err
	}
	sums, err := checksums(dir)
	if err != nil {
		return err
	}
	fmt.Print(sums)
	return os.WriteFile(filepath.Join(dir, sumsFile), []byte(sums), 0o644)
}

func (t target) build(ctx context.Context, tool, work, dir string, at time.Time) error {
	env, called := t.settings(tool), t.program
	if t.os == "windows" {
		called += ".exe"
	}
	made := filepath.Join(work, t.folder())
	if _, err := tell(ctx, env, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", made, "./cmd/"+t.program); err != nil {
		return err
	}
	program, err := os.ReadFile(made)
	if err != nil {
		return err
	}
	ours, err := os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	others, err := t.notices(ctx, env)
	if err != nil {
		return err
	}
	files := []file{{called, 0o755, program}, {"LICENSE.txt", 0o644, ours}, {"THIRD-PARTY.txt", 0o644, others}}
	pack := packTar
	if t.os == "windows" {
		pack = packZip
	}
	b, err := pack(t.folder(), at, files)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, t.archive()), b, 0o644); err != nil || t.os != "linux" {
		return err
	}
	return t.packages(dir, at, program, slices.Concat(ours, []byte("\n"), others))
}

type file struct {
	name string
	mode fs.FileMode
	data []byte
}

func packTar(folder string, at time.Time, files []file) ([]byte, error) {
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	w := tar.NewWriter(z)
	for _, f := range files {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: folder + "/" + f.name, Mode: int64(f.mode.Perm()), Size: int64(len(f.data)), ModTime: at}
		if f.mode.IsDir() {
			h.Typeflag, h.Name = tar.TypeDir, h.Name+"/"
		}
		err = errors.Join(err, w.WriteHeader(h))
		_, werr := w.Write(f.data)
		err = errors.Join(err, werr)
	}
	err = errors.Join(err, w.Close(), z.Close()) // they write the end
	return b.Bytes(), err
}

func packZip(folder string, at time.Time, files []file) ([]byte, error) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		h := &zip.FileHeader{Name: folder + "/" + f.name, Method: zip.Deflate, Modified: at}
		h.SetMode(f.mode)
		p, err := w.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := p.Write(f.data); err != nil {
			return nil, err
		}
	}
	err := w.Close()
	return b.Bytes(), err
}

// The Go that Homebrew installs comes without this file.
//
//go:embed go-license.txt
var goLicense string

var licenseName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([.-].*)?$`)

// notices collects the licenses of everything that is built into t. Most of
// them ask for exactly that.
func (t target) notices(ctx context.Context, env []string) ([]byte, error) {
	list, err := tell(ctx, env, "go", "list", "-deps", "-f", `{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{"\t"}}{{.Dir}}{{end}}{{end}}`, "./cmd/"+t.program)
	if err != nil {
		return nil, err
	}
	modules := strings.Split(list, "\n")
	slices.Sort(modules)
	var b strings.Builder
	part := func(name, text string) {
		fmt.Fprintf(&b, "\n%s\n%s\n%s\n\n%s\n", strings.Repeat("=", 78), name, strings.Repeat("=", 78), strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")))
	}
	fmt.Fprintf(&b, "%s contains the following, each under its own license.\nThe source of each Go module is at the address and version given.\n", t.program)
	part("The Go standard library, https://go.dev", goLicense)
	for _, m := range slices.Compact(modules) {
		name, dir, ok := strings.Cut(m, "\t")
		if !ok {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		found := false
		for _, e := range entries {
			if e.IsDir() || !licenseName.MatchString(e.Name()) {
				continue
			}
			text, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return nil, err
			}
			part(name+", "+e.Name(), string(text))
			found = true
		}
		if !found {
			return nil, fmt.Errorf("%s has no license file, so it cannot be given to others", name)
		}
	}
	for _, x := range []struct {
		name, file string
		in         bool
	}{
		{"Icons from Lucide", "cmd/knk/web/lucide-license.txt", t.program == "knk"},
		{"The typeface Inter", "cmd/knk/web/fonts/inter-license.txt", t.program == "knk"},
		{"Wintun, the network driver", "internal/netif/wintun/LICENSE.txt", t.program == "knk" && t.os == "windows"},
	} {
		if !x.in {
			continue
		}
		text, err := os.ReadFile(x.file)
		if err != nil {
			return nil, err
		}
		part(x.name, string(text))
	}
	return []byte(b.String()), nil
}

// checksums lists every file in dir as sha256sum does.
func checksums(dir string) (string, error) {
	entries, err := os.ReadDir(dir) // by name
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(data), e.Name())
	}
	return b.String(), nil
}
