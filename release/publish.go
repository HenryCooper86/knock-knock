package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/update"
)

const (
	repository = "HenryCooper86/knock-knock"
	sigFile    = sumsFile + ".sig"
	// What a signature is for, and by whom. Both are part of what people type
	// to check one, so they never change.
	purpose = "knock-release"
	signer  = "release@knock-knock"
	signers = "internal/update/signers"
)

var tagName = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// publish signs the draft that GitHub built for a tag, if this computer builds
// exactly the same, and makes it public.
func publish(ctx context.Context, tag, key string) error {
	if !tagName.MatchString(tag) {
		return fmt.Errorf("%q is not a version such as v0.6.0", tag)
	}
	key, err := filepath.Abs(key)
	if err != nil {
		return err
	}
	if _, err := os.Stat(key); err != nil {
		return err
	}
	commit, err := findTag(ctx, tag)
	if err != nil {
		return err
	}
	if err := runsFrom(ctx, tag, commit); err != nil {
		return err
	}
	if err := tested(ctx, commit); err != nil {
		return err
	}
	if err := isDraft(ctx, tag); err != nil {
		return err
	}

	work, err := os.MkdirTemp("", "knock-publish-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	source, ours, draft, public := filepath.Join(work, "source"), filepath.Join(work, "ours"), filepath.Join(work, "draft"), filepath.Join(work, "public")

	// A fresh copy, so that nothing that lies around here gets in.
	if _, err := tell(ctx, nil, "git", "worktree", "add", "--detach", source, commit); err != nil {
		return err
	}
	defer tell(context.WithoutCancel(ctx), nil, "git", "worktree", "remove", "--force", source)
	tool, err := toolchain(source)
	if err != nil {
		return err
	}
	fmt.Printf("Building %s here, from %s.\n", tag, commit)
	c := exec.CommandContext(ctx, "go", "run", "./release", "build", ours)
	c.Dir, c.Stdout, c.Stderr = source, os.Stdout, os.Stderr
	c.Env = append(os.Environ(), "GOTOOLCHAIN="+tool)
	if err := c.Run(); err != nil {
		return fmt.Errorf("building: %w", err)
	}
	if _, err := os.Stat(filepath.Join(ours, "knk_"+tag[1:]+"_linux_amd64.tar.gz")); err != nil {
		return fmt.Errorf("the source at %s is another version; internal/version says which: %w", tag, err)
	}
	if _, err := tell(ctx, nil, "gh", "release", "download", tag, "-R", repository, "-D", draft); err != nil {
		return err
	}
	// It may be there from a try that was broken off. It is made again.
	os.Remove(filepath.Join(draft, sigFile))
	if err := same(ours, draft); err != nil {
		return fmt.Errorf("GitHub's files are not what this source gives, so nothing was signed: %w", err)
	}
	fmt.Println("\nGitHub built exactly the same files.")

	since := "everything"
	last, err := tell(ctx, nil, "git", "describe", "--tags", "--abbrev=0", "--match", "v*", commit+"^")
	if err == nil {
		since = last + ".." + commit
		changes, err := tell(ctx, nil, "git", "log", "--oneline", "--no-merges", since)
		if err != nil {
			return err
		}
		fmt.Printf("\nNew since %s:\n%s\n", last, changes)
	}
	fmt.Printf("\nYour signature says that you know what is in this release (git log -p %s).\n", strings.Replace(since, "everything", commit, 1))
	if err := confirm(fmt.Sprintf("Sign and publish %s? Everyone can download it then.", tag)); err != nil {
		return err
	}
	if err := sign(ctx, key, filepath.Join(ours, sumsFile)); err != nil {
		return err
	}
	// The chip of a Mac gives an empty signature, and no error, when it does not
	// recognize the fingerprint.
	if err := check(ctx, filepath.Join(source, signers), ours); err != nil {
		return fmt.Errorf("%w\nNothing was published. If the fingerprint was not recognized, run this again", err)
	}
	if last != "" {
		if err := knownTo(ctx, last, ours); err != nil {
			return err
		}
	}
	if _, err := tell(ctx, nil, "gh", "release", "upload", tag, "-R", repository, "--clobber", filepath.Join(ours, sigFile)); err != nil {
		return err
	}
	if _, err := tell(ctx, nil, "gh", "release", "edit", tag, "-R", repository, "--draft=false"); err != nil {
		return err
	}
	// Someone with access to the account could have changed a file in between.
	if _, err := tell(ctx, nil, "gh", "release", "download", tag, "-R", repository, "-D", public); err != nil {
		return fmt.Errorf("%s is public, and could not be checked once more: %w", tag, err)
	}
	if err := same(ours, public); err != nil {
		return fmt.Errorf("WARNING: %s is public, and its files are not the ones that were signed. Take it back, and find out who has access to the account: %w", tag, err)
	}
	fmt.Printf("%s is public, signed, and the same as what was built here.\n", tag)
	return nil
}

// knownTo looks whether 'knk update' in the last version takes this release. It
// knows only the keys that it was built with, so one signed with a new key cuts
// everyone off who has it. That can be wanted, if the old key is gone.
func knownTo(ctx context.Context, last, dir string) error {
	keys, err := tell(ctx, nil, "git", "show", last+":"+signers)
	if err != nil {
		return nil // from before there was 'knk update'
	}
	sums, err := os.ReadFile(filepath.Join(dir, sumsFile))
	sig, err2 := os.ReadFile(filepath.Join(dir, sigFile))
	if err := errors.Join(err, err2); err != nil {
		return err
	}
	if err := update.Verify([]byte(keys), sums, sig); err != nil {
		fmt.Printf("\n'knk update' in %s will refuse this release: %v.\nEveryone who has that version must install this one by hand. docs/releasing.md says how a new key comes in without that.\n", last, err)
		return confirm("Publish it all the same?")
	}
	return nil
}

// findTag returns the commit of a tag that is the same here and on GitHub, and
// that is part of main.
func findTag(ctx context.Context, tag string) (string, error) {
	if _, err := tell(ctx, nil, "git", "fetch", "--quiet", "origin", "main"); err != nil {
		return "", err
	}
	commit, err := tell(ctx, nil, "git", "rev-parse", "--verify", "refs/tags/"+tag+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("there is no tag %s here: %w", tag, err)
	}
	// The second line, if there is one, is the commit of a tag with a message.
	there, err := tell(ctx, nil, "git", "ls-remote", "origin", "refs/tags/"+tag, "refs/tags/"+tag+"^{}")
	if err != nil {
		return "", err
	}
	lines := strings.Split(there, "\n")
	if at, _, _ := strings.Cut(lines[len(lines)-1], "\t"); at != commit {
		return "", fmt.Errorf("%s is %s here, and %q on GitHub", tag, commit, at)
	}
	if _, err := tell(ctx, nil, "git", "merge-base", "--is-ancestor", commit, "FETCH_HEAD"); err != nil {
		return "", fmt.Errorf("%s is not part of main on GitHub: %w", tag, err)
	}
	return commit, nil
}

// runsFrom makes sure that this program itself is the one in the tagged source.
// It is given the release key, so a later one, which nobody has looked at yet,
// must not take its place.
func runsFrom(ctx context.Context, tag, commit string) error {
	here, err := tell(ctx, nil, "git", "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if here != commit {
		return fmt.Errorf("this is not the source of %s; run 'git switch --detach %s' first", tag, tag)
	}
	changes, err := tell(ctx, nil, "git", "status", "--porcelain")
	if err == nil && changes != "" {
		err = fmt.Errorf("there are changes here that are not in %s:\n%s", tag, changes)
	}
	return err
}

// tested makes sure that the tests passed for a commit after it was merged.
func tested(ctx context.Context, commit string) error {
	out, err := tell(ctx, nil, "gh", "run", "list", "-R", repository, "--workflow", "test.yml", "--branch", "main", "--commit", commit, "--json", "conclusion")
	if err != nil {
		return err
	}
	var runs []struct{ Conclusion string }
	if err := json.Unmarshal([]byte(out), &runs); err != nil {
		return err
	}
	if !slices.ContainsFunc(runs, func(r struct{ Conclusion string }) bool { return r.Conclusion == "success" }) {
		return fmt.Errorf("the tests have not passed for %s on main", commit)
	}
	return nil
}

func isDraft(ctx context.Context, tag string) error {
	out, err := tell(ctx, nil, "gh", "release", "view", tag, "-R", repository, "--json", "isDraft", "--jq", ".isDraft")
	if err != nil {
		return fmt.Errorf("GitHub has no draft for %s yet: %w", tag, err)
	}
	if out != "true" {
		return fmt.Errorf("%s is public already", tag)
	}
	return nil
}

// same reports every difference between two folders of files.
func same(ours, theirs string) error {
	a, err := contents(ours)
	if err != nil {
		return err
	}
	b, err := contents(theirs)
	if err != nil {
		return err
	}
	var problems []error
	for name, data := range a {
		if got, ok := b[name]; !ok {
			problems = append(problems, fmt.Errorf("%s is missing", name))
		} else if !bytes.Equal(got, data) {
			problems = append(problems, fmt.Errorf("%s is different", name))
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			problems = append(problems, fmt.Errorf("%s should not be there", name))
		}
	}
	return errors.Join(problems...)
}

func contents(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if out[e.Name()], err = os.ReadFile(filepath.Join(dir, e.Name())); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// chip is what lets ssh-keygen use a key in the security chip of a Mac. Only
// the one that Apple ships is sure to work with it.
const chip = "/usr/lib/ssh-keychain.dylib"

// keygen is the ssh-keygen that signs. The one that Apple ships cannot use a
// separate security key; Homebrew's can.
func keygen() string {
	if os.Getenv("SSH_SK_PROVIDER") == chip {
		return "/usr/bin/ssh-keygen"
	}
	for _, p := range []string{"/opt/homebrew/opt/openssh/bin/ssh-keygen", "/usr/local/opt/openssh/bin/ssh-keygen"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "ssh-keygen"
}

// ask runs ssh-keygen where the person can answer it.
func ask(ctx context.Context, args ...string) error {
	c := exec.CommandContext(ctx, keygen(), args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	// After Ctrl-C it still has to let the terminal show again what is typed.
	c.Cancel = func() error { return c.Process.Signal(os.Interrupt) }
	c.WaitDelay = 3 * time.Second
	return c.Run()
}

// sign leaves the signature next to the file. The key asks for a fingerprint,
// for its PIN and a touch, or for its passphrase.
func sign(ctx context.Context, key, file string) error {
	err := ask(ctx, "-Y", "sign", "-f", key, "-n", purpose, file)
	if err == nil {
		return nil
	}
	if public, _ := os.ReadFile(key + ".pub"); bytes.HasPrefix(public, []byte("sk-")) {
		return fmt.Errorf("signing: %w (a key in the chip of a Mac needs SSH_SK_PROVIDER=%s, an open lid and a fingerprint; a security key needs 'brew install openssh')", err, chip)
	}
	return fmt.Errorf("signing: %w", err)
}

// check does what everyone who downloads a release can do: it looks whether
// the list of checksums has a signature by a release key, and whether the
// files are the ones on the list.
func check(ctx context.Context, signers, dir string) error {
	sums, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if err != nil {
		return err
	}
	c := exec.CommandContext(ctx, "ssh-keygen", "-Y", "verify", "-f", signers, "-I", signer, "-n", purpose, "-s", filepath.Join(dir, sigFile))
	c.Stdin = bytes.NewReader(sums)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("the signature is not by a key in %s at that version: %w\n%s", filepath.Base(signers), err, bytes.TrimSpace(out))
	}
	// 'knk update' looks by itself, without ssh-keygen.
	keys, err := os.ReadFile(signers)
	sig, err2 := os.ReadFile(filepath.Join(dir, sigFile))
	if err := errors.Join(err, err2); err != nil {
		return err
	}
	if err := update.Verify(keys, sums, sig); err != nil {
		return fmt.Errorf("'knk update' would refuse the signature: %w", err)
	}
	listed := 0
	for line := range strings.Lines(string(sums)) {
		sum, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		if !ok || name != filepath.Base(name) {
			return fmt.Errorf("the list of checksums has a line that is none: %q", line)
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != sum {
			return fmt.Errorf("%s is not the file on the list", name)
		}
		listed++
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) != listed+2 { // and the list, and its signature
		err = fmt.Errorf("the list names %d files, and there are %d", listed, len(entries)-2)
	}
	return err
}

func confirm(question string) error {
	fmt.Printf("%s [y/N] ", question)
	var answer string
	_, err := fmt.Fscanln(os.Stdin, &answer) // reads no further than this line
	if a := strings.ToLower(answer); err == nil && (a == "y" || a == "yes") {
		return nil
	}
	return errors.New("nothing was published")
}
