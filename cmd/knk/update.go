package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
	"github.com/HenryCooper86/knock-knock/internal/update"
	"github.com/HenryCooper86/knock-knock/internal/version"
)

// tap is where Homebrew has knk from. Only a test has another.
var tap = "HenryCooper86/knock-knock"

// updateWay is how knk came onto this computer, and so how a newer one does.
type updateWay struct {
	how  string // after "Install knock 1.2.3 "
	root bool   // only the administrator can
	run  func(ctx context.Context, r *update.Release) error
}

// updateCommand asks GitHub, and only when somebody runs it. knock never looks
// for a newer version by itself.
func updateCommand(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	check := fset.Bool("check", false, "only say whether there is a newer knock")
	yes := fset.Bool("yes", false, "do not ask before installing it")
	return func([]string) error {
		r, err := update.Latest(ctx)
		if err != nil {
			return err
		}
		if trust.AtLeast(version.Knock, r.Version) {
			fmt.Printf("This is knk %s. The newest release is %s, so there is nothing to install.\n", version.Knock, r.Version)
			if old := behind(); old != "" {
				fmt.Print(old)
			}
			return nil
		}
		fmt.Printf("There is a newer knock, %s. This is %s. What is new:\n  https://github.com/HenryCooper86/knock-knock/releases/tag/v%[1]s\n", r.Version, version.Knock)
		self, err := os.Executable()
		if err != nil {
			return err
		}
		if self, err = filepath.EvalSymlinks(self); err != nil {
			return err
		}
		way := wayOf(ctx, self)
		if *check {
			before := ""
			if way.root {
				before = sudo
			}
			fmt.Printf("To install it: %sknk update\n", before)
			return nil
		}
		if way.root {
			if err := needRoot("update"); err != nil {
				return err
			}
		}
		if !*yes {
			if err := confirm(fmt.Sprintf("Install knock %s %s?", r.Version, way.how)); err != nil {
				return err
			}
		} else {
			os.Setenv("HOMEBREW_NO_ASK", "1") // or it asks by itself if it needs a newer Go
		}
		return way.run(ctx, r)
	}
}

// behind says that the service runs an older knock than this one, if it does.
func behind() string {
	s, err := node.ReadStatus(statusSocket)
	if _, ok := theHost().installed(); err != nil || !ok || s.Report.Knock == "" || s.Report.Knock == version.Knock || !trust.AtLeast(version.Knock, s.Report.Knock) {
		return ""
	}
	return fmt.Sprintf("The service here runs knock %s, and this program is newer, %s. To make the service run it: %sknk service update\n", s.Report.Knock, version.Knock, sudo)
}

// newest finds a device that says it runs a newer knock than this one. So a
// person learns of it without this computer asking anybody. What a device says
// about itself may be wrong, and decides nothing here.
func newest(peers []node.PeerStatus) (name, v string) {
	most := version.Knock
	for _, p := range peers {
		if trust.AtLeast(p.Knock, most) && !trust.AtLeast(most, p.Knock) {
			name, v, most = p.Name, p.Knock, p.Knock
		}
	}
	return name, v
}

func wayOf(ctx context.Context, self string) updateWay {
	if prefix, rest, ok := strings.Cut(self, "/Cellar/knk/"); ok && rest != "" {
		return updateWay{how: "with Homebrew", run: func(ctx context.Context, r *update.Release) error { return withHomebrew(ctx, r, prefix) }}
	}
	if runtime.GOOS == "linux" {
		if out, err := exec.CommandContext(ctx, "dpkg-query", "-S", self).Output(); err == nil && strings.HasPrefix(string(out), "knk:") {
			return updateWay{"with dpkg", true, func(ctx context.Context, r *update.Release) error {
				return withPackage(ctx, r, self, update.Deb(r.Version, runtime.GOARCH), "dpkg", "-i")
			}}
		}
		if out, err := exec.CommandContext(ctx, "rpm", "-qf", "--qf", "%{NAME}", self).Output(); err == nil && string(out) == "knk" {
			// The signature that counts was checked, and the package has none.
			return updateWay{"with rpm", true, func(ctx context.Context, r *update.Release) error {
				return withPackage(ctx, r, self, update.RPM(r.Version, runtime.GOARCH), "rpm", "-U", "--nosignature")
			}}
		}
	}
	_, service := theHost().installed()
	return updateWay{"in place of " + self, service || !canWrite(filepath.Dir(self)), func(ctx context.Context, r *update.Release) error { return inPlace(ctx, r, self) }}
}

func canWrite(dir string) bool {
	f, err := os.CreateTemp(dir, ".knk-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

// download gets a file of the release and shows how far it is.
func download(ctx context.Context, r *update.Release, name string) ([]byte, error) {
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

// toTheEnd runs a program that must not be broken off, because then there
// would be half an update. This terminal may have come through the network, and
// be gone in a moment.
func toTheEnd(name string, args ...string) error {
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

// isNow makes sure that a program is the knk of this version, and runs here.
func isNow(program, want string) error {
	out, err := exec.Command(program, "version").CombinedOutput()
	if says := strings.TrimSpace(string(out)); err != nil || says != "knk "+want {
		return fmt.Errorf("knk %s does not run on this computer: %s (%v)", want, says, err)
	}
	return nil
}

// withPackage installs the package of this system. What it runs when it is
// installed updates the service.
func withPackage(ctx context.Context, r *update.Release, self, name string, tool ...string) error {
	b, err := download(ctx, r, name)
	if err != nil {
		return err
	}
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
	if err := toTheEnd(tool[0], append(tool[1:], file)...); err != nil {
		return fmt.Errorf("%s could not install %s: %w", tool[0], name, err)
	}
	if err := isNow(self, r.Version); err != nil {
		return err
	}
	h := theHost()
	if _, ok := h.installed(); ok && !h.stopped() {
		if s, err := node.ReadStatus(statusSocket); err != nil || s.Report.Knock != r.Version {
			return fmt.Errorf("knk is %s now, and the service does not run it; see above, and 'knk status'", r.Version)
		}
	}
	fmt.Printf("knk is %s now.\n", r.Version)
	return nil
}

// inPlace puts the program where this one is. The service goes first: if the
// new one does not work here, everything stays as it was.
func inPlace(ctx context.Context, r *update.Release, self string) error {
	b, err := download(ctx, r, update.Archive(r.Version, runtime.GOOS, runtime.GOARCH))
	if err != nil {
		return err
	}
	program, err := update.Program(b, r.Version, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	h := theHost()
	_, service := h.installed()
	asleep := service && h.stopped()
	own := filepath.Clean(self) != filepath.Clean(h.bin) // and not the service's copy
	// Both are written and tried before anything changes. The service's comes
	// from a folder that only the administrator can change, since it is the
	// administrator's side that runs it.
	var forService, forSelf string
	for _, x := range []struct {
		wanted bool
		bin    string
		at     *string
	}{{service && !asleep, h.bin, &forService}, {own, self, &forSelf}} {
		if !x.wanted {
			continue
		}
		if *x.at, err = put(filepath.Dir(x.bin), program); err != nil {
			return err
		}
		defer os.Remove(*x.at)
		if err := isNow(*x.at, r.Version); err != nil {
			return err
		}
	}
	if forService != "" {
		if err := toTheEnd(forService, "service", "update"); err != nil {
			return errors.New("the service could not be updated, so this knk stays as it is too")
		}
	}
	if forSelf != "" {
		if err := (serviceHost{bin: self}).swapIn(forSelf); err != nil {
			if forService != "" {
				err = fmt.Errorf("the service is new, and this program is not: %w", err)
			}
			return err
		}
	}
	fmt.Printf("knk is %s now.\n", r.Version)
	if asleep {
		fmt.Printf("The knock service is stopped and stays so. To start it with this knk: %sknk service update\n", sudo)
	}
	return nil
}

// put writes a program into a folder, under a name of its own.
func put(dir string, program []byte) (string, error) {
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

// withHomebrew has Homebrew build the new knk, after it made sure that Homebrew
// will use the formula that was signed.
func withHomebrew(ctx context.Context, r *update.Release, prefix string) error {
	if elevated() {
		return errors.New("Homebrew does not run as the administrator; run 'knk update' without sudo")
	}
	formula, err := r.Download(ctx, update.Formula, nil)
	if err != nil {
		return err
	}
	brew := filepath.Join(prefix, "bin", "brew")
	where, err := exec.CommandContext(ctx, brew, "--repository", tap).Output()
	if err != nil {
		return fmt.Errorf("asking Homebrew for its copy of %s: %w", tap, err)
	}
	if err := signedTap(ctx, strings.TrimSpace(string(where)), formula); err != nil {
		return err
	}
	// Nothing here is ended the hard way: Homebrew takes knk away while it
	// builds the new one, and puts it back when it is asked to stop. Ctrl-C in
	// a terminal reaches it without our help.
	run := func(name string, args ...string) error {
		fmt.Println("==>", filepath.Base(name), strings.Join(args, " "))
		c := exec.Command(name, args...)
		// The first keeps it from fetching the tap again and running what is in
		// it. The second still gets it the newest list of its own packages,
		// since one from long ago may have a Go that is too old.
		c.Env = append(os.Environ(), "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_FORCE_API_AUTO_UPDATE=1")
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		return c.Run()
	}
	if err := run(brew, "upgrade", tap+"/knk"); err != nil {
		return fmt.Errorf("brew upgrade: %w", err)
	}
	now := filepath.Join(prefix, "opt", "knk", "bin", "knk")
	if err := isNow(now, r.Version); err != nil {
		return err
	}
	h := theHost()
	if _, ok := h.installed(); ok && h.stopped() {
		fmt.Printf("The knock service is stopped and stays so. To start it with this knk: %sknk service update\n", sudo)
	} else if ok {
		fmt.Println("The service has a copy of its own. Giving it the new one takes your password.")
		if err := run("sudo", now, "service", "update"); err != nil {
			return errors.New("knk is new, and the service was not updated; see above, and 'knk status'")
		}
	}
	fmt.Printf("knk is %s now.\n", r.Version)
	return nil
}

// inTap is all that our tap has.
var inTap = []string{"Formula/" + update.Formula, "LICENSE", "README.md"}

var errUnsigned = errors.New("nothing was installed. Right after a release it can take a while until Homebrew can have it. If it stays like this, tell us: https://github.com/HenryCooper86/knock-knock/security")

// signedTap brings Homebrew's copy of the tap up to date, if the only thing in
// it that Homebrew could run is the signed formula. The tap is a repository on
// GitHub of its own, and no signature covers it. Looking at the formula alone
// is not enough: a second knk.rb in another folder, an alias or a list of new
// names would all lead Homebrew elsewhere. And it has to happen before Homebrew
// runs, since 'brew update' runs what it fetched.
func signedTap(ctx context.Context, dir string, formula []byte) error {
	if d, err := filepath.EvalSymlinks(dir); err == nil {
		dir = d
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return fmt.Errorf("Homebrew does not have knk from %s, so it has to be updated the way it was installed", tap)
	}
	git := func(ctx context.Context, args ...string) (string, error) {
		// Both folders are named, so that no variable leads to another
		// repository. Git refuses what is malformed, and the files come as they
		// were signed, whatever the user has set for other repositories.
		c := exec.CommandContext(ctx, "git", append([]string{"--git-dir=" + filepath.Join(dir, ".git"), "--work-tree=" + dir,
			"-c", "fetch.fsckObjects=true", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "merge.verifySignatures=false"}, args...)...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0") // nobody needs a password for it
		var says bytes.Buffer
		c.Stderr = &says
		out, err := c.Output()
		if err != nil {
			err = fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(says.Bytes()))
		}
		return string(out), err
	}
	if _, err := git(ctx, "fetch", "--quiet", "origin", "HEAD"); err != nil {
		return err
	}
	commit, err := git(ctx, "rev-parse", "--verify", "FETCH_HEAD^{commit}")
	if err != nil {
		return err
	}
	commit = strings.TrimSpace(commit)
	list, err := git(ctx, "ls-tree", "-r", "-z", commit)
	if err != nil {
		return err
	}
	// Each may be there once. With two of a name, one could be looked at here
	// and the other end up in the folder.
	left := slices.Clone(inTap)
	for entry := range strings.SplitSeq(strings.TrimSuffix(list, "\x00"), "\x00") {
		about, name, _ := strings.Cut(entry, "\t")
		i := slices.Index(left, name)
		if i >= 0 {
			left = slices.Delete(left, i, i+1)
		}
		if i < 0 || !strings.HasPrefix(about, "100644 blob ") {
			return fmt.Errorf("%s has something in it that does not belong there, %q: %w", tap, name, errUnsigned)
		}
	}
	has, err := git(ctx, "cat-file", "blob", commit+":"+inTap[0])
	if err != nil {
		return err
	}
	if has != string(formula) {
		return fmt.Errorf("the formula in %s is not the one that was signed with this release: %w", tap, errUnsigned)
	}
	// Broken off in the middle, Git would refuse everything from then on.
	if _, err := git(context.WithoutCancel(ctx), "merge", "--quiet", "--ff-only", commit); err != nil {
		return err
	}
	// What Homebrew reads is the folder, which may have more in it.
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(dir, path)
		switch {
		case err != nil:
			return err
		case name == ".git":
			return fs.SkipDir
		case d.IsDir(), d.Name() == ".DS_Store" && d.Type().IsRegular(): // the Finder leaves these
			return nil
		case !d.Type().IsRegular() || !slices.Contains(inTap, name):
			return fmt.Errorf("%s does not belong there: %w", path, errUnsigned)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(dir, inTap[0])); err != nil || string(b) != string(formula) {
		return fmt.Errorf("the formula in %s was changed here: %w", dir, errors.Join(err, errUnsigned))
	}
	return nil
}
