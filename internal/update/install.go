package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// What knk and knock-server both need to install a release.

// Fetch is Download for somebody who watches.
func (r *Release) Fetch(ctx context.Context, name string) ([]byte, error) {
	fmt.Printf("Downloading %s\n", name)
	var tell func(done, size int64)
	if fi, err := os.Stderr.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		last := int64(-1)
		tell = func(done, size int64) {
			if size > 0 && done*100/size != last {
				last = done * 100 / size
				fmt.Fprintf(os.Stderr, "\r%3d%%", last)
			}
		}
		defer fmt.Fprint(os.Stderr, "\r    \r")
	}
	return r.Download(ctx, name, tell)
}

// ToTheEnd runs a program that must not be broken off, because then there
// would be half an update. This terminal may have come through the network, and
// be gone in a moment.
func ToTheEnd(name string, args ...string) error {
	signal.Ignore(syscall.SIGPIPE)
	c := exec.Command(name, args...)
	alone(c)
	c.Stdout, c.Stderr = deaf{os.Stdout}, deaf{os.Stderr}
	return c.Run()
}

// deaf writes to a terminal that may be gone.
type deaf struct{ to *os.File }

func (d deaf) Write(b []byte) (int, error) {
	d.to.Write(b)
	return len(b), nil
}

// Runs makes sure that a program runs here, and is the one it should be: with
// args it says its name and version.
func Runs(program, name string, args ...string) error {
	out, err := exec.Command(program, args...).CombinedOutput()
	if says := strings.TrimSpace(string(out)); err != nil || says != name {
		return fmt.Errorf("%s does not run on this computer: %s (%v)", name, says, err)
	}
	return nil
}

// Put writes a program into a folder, under a name of its own.
func Put(dir string, program []byte) (string, error) {
	name := ".knk-*"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	f, err := os.CreateTemp(dir, name)
	if err != nil {
		return "", err
	}
	_, err = f.Write(program)
	if err = errors.Join(err, f.Chmod(0o755), f.Sync(), f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// CanWrite says whether Put could work.
func CanWrite(dir string) bool {
	f, err := os.CreateTemp(dir, ".knk-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

// Tool is what installed a program as a package: dpkg, rpm, or nothing.
type Tool string

// Installed says which tool installed the file self as a part of a package.
func Installed(ctx context.Context, self, program string) Tool {
	if runtime.GOOS != "linux" {
		return ""
	}
	if out, err := exec.CommandContext(ctx, "dpkg-query", "-S", self).Output(); err == nil && strings.HasPrefix(string(out), program+":") {
		return "dpkg"
	}
	if out, err := exec.CommandContext(ctx, "rpm", "-qf", "--qf", "%{NAME}", self).Output(); err == nil && string(out) == program {
		return "rpm"
	}
	return ""
}

// File is the name of the package for this computer.
func (t Tool) File(program, version string) string {
	if t == "dpkg" {
		return Deb(program, version, runtime.GOARCH)
	}
	return RPM(program, version, runtime.GOARCH)
}

// Install installs a package, also in place of a newer one or of itself. Its own scripts
// see to the service.
func (t Tool) Install(name string, b []byte) error {
	// Not where TMPDIR says: it may have come from a user, and that user could
	// then put another file in this one's place.
	dir, err := os.MkdirTemp("/var/cache", "knk-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return err
	}
	// The signature that counts was checked, and the package has none.
	args := []string{"-U", "--nosignature", "--oldpackage", "--replacepkgs", file}
	if t == "dpkg" {
		// Settings that were changed here stay. It cannot ask: nobody answers.
		args = []string{"--force-confold", "-i", file}
	}
	if err := ToTheEnd(string(t), args...); err != nil {
		return fmt.Errorf("%s could not install %s: %w", t, name, err)
	}
	return nil
}
