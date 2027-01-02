package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// answer lets ssh-keygen take the passphrase from $PASSPHRASE, as if somebody
// typed it. That takes OpenSSH 8.4.
func answer(t *testing.T, passphrase string) {
	t.Helper()
	t.Setenv("SSH_ASKPASS", write(t, 0o755, "#!/bin/sh\nprintf '%s\\n' \"$PASSPHRASE\"\n", t.TempDir(), "ask"))
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	t.Setenv("PASSPHRASE", passphrase)
}

// says makes text what somebody types at the questions of this program itself.
func says(t *testing.T, text string) {
	t.Helper()
	in, err := os.Open(write(t, 0o644, text, t.TempDir(), "typed"))
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stdin
	os.Stdin = in
	t.Cleanup(func() { os.Stdin = was; in.Close() })
}

// output returns what do prints.
func output(t *testing.T, do func() error) (string, error) {
	t.Helper()
	to, err := os.Create(filepath.Join(t.TempDir(), "printed"))
	if err != nil {
		t.Fatal(err)
	}
	defer to.Close()
	was := os.Stdout
	os.Stdout = to
	err = do()
	os.Stdout = was
	b, err2 := os.ReadFile(to.Name())
	if err2 != nil {
		t.Fatal(err2)
	}
	return string(b), err
}

func TestAddKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("what types the passphrase is a shell script")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip(err)
	}
	was := rounds
	rounds = "1"
	t.Cleanup(func() { rounds = was })
	top := t.TempDir()
	stick := filepath.Join(top, "NO NAME")
	repo := filepath.Join(top, "repo")
	if err := os.Mkdir(stick, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", write(t, 0o644, "[user]\nname = test\nemail = test@example.com\n", top, "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("SSH_AUTH_SOCK", "") // it is put back at the end
	command(t, top, "git", "init", "-q", repo)
	command(t, top, "ssh-keygen", "-q", "-t", "ed25519", "-N", "a passphrase", "-f", "first")
	first, err := os.ReadFile(filepath.Join(top, "first.pub"))
	if err != nil {
		t.Fatal(err)
	}
	line := func(pub []byte) string {
		return "release@knock-knock namespaces=\"knock-release\" " + strings.Join(strings.Fields(string(pub))[:2], " ") + " release key "
	}
	before := "# The keys.\n" + line(first) + "1\n"
	write(t, 0o644, before, repo, signers)
	command(t, repo, "git", "add", ".")
	command(t, repo, "git", "commit", "-qm", "before")
	command(t, repo, "git", "tag", "v1.0.0")
	t.Chdir(repo)
	listed := func() string {
		b, err := os.ReadFile(signers)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	refused := func(t *testing.T, key, why string) {
		t.Helper()
		was := listed()
		if err := addKey(t.Context(), key); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("want %q, got: %v", why, err)
		}
		if listed() != was {
			t.Error("it is on the list all the same")
		}
	}
	there := func(key string) bool { _, err := os.Lstat(key); return err == nil }

	spare := filepath.Join(stick, "knock-release-2")
	answer(t, "")
	for _, no := range []string{"", "\n", "n\n"} { // the wrong stick, perhaps
		says(t, no)
		refused(t, spare, "no key was made")
	}
	says(t, "y\n")
	refused(t, spare, "without a passphrase")
	if there(spare) || there(spare+".pub") {
		t.Error("a key without a passphrase is still there")
	}
	refused(t, filepath.Join(repo, "release", "key"), "no such file")
	refused(t, filepath.Join(repo, "internal", "key"), "in a repository")
	refused(t, filepath.Join(top, "no stick", "key"), "no such file")
	write(t, 0o644, string(first), spare+".pub")
	refused(t, spare, "the key that belongs to it is not")
	if err := os.Remove(spare + ".pub"); err != nil {
		t.Fatal(err)
	}

	answer(t, "six words that nobody would guess")
	says(t, "y\n")
	if err := addKey(t.Context(), spare); err != nil {
		t.Fatal(err)
	}
	after := listed()
	pub, err := os.ReadFile(spare + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if want := before + line(pub) + "2\n"; after != want {
		t.Errorf("the list is\n%s\nand not\n%s", after, want)
	}

	// A year later it only tries the key, and asks nothing else.
	says(t, "")
	tried := func(want string) {
		t.Helper()
		if said, err := output(t, func() error { return addKey(t.Context(), spare) }); err != nil || listed() != after || !strings.Contains(said, want) {
			t.Errorf("%v\n%s\n%s", err, said, listed())
		}
	}
	tried("It counts from the first release")
	command(t, repo, "git", "commit", "-qam", "a second key")
	tried("It counts from the first release")
	command(t, repo, "git", "tag", "v1.1.0")
	tried("'knk update' in v1.1.0 accepts it")
	answer(t, "something else")
	refused(t, spare, "signing: ")
	if b, err := os.ReadFile(spare + ".pub"); err != nil || !bytes.Equal(b, pub) || !there(spare) {
		t.Errorf("a wrong passphrase changed the key: %v", err)
	}

	// An agent that has the key does not stand in for the file and the passphrase.
	dir, err := os.MkdirTemp("/tmp", "knock-") // the name of a socket has to be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	agent := exec.Command("ssh-agent", "-D", "-a", filepath.Join(dir, "agent"))
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { agent.Process.Kill(); agent.Wait() }()
	for end := time.Now().Add(10 * time.Second); !there(filepath.Join(dir, "agent")) && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "agent"))
	answer(t, "six words that nobody would guess")
	command(t, stick, "ssh-add", "-q", spare)
	answer(t, "something else")
	refused(t, spare, "signing: ")

	// With a line that is none, 'knk update' takes no release at all.
	answer(t, "six words that nobody would guess")
	write(t, 0o644, before+"something else\n", repo, signers)
	refused(t, spare, "a line that is none")
	write(t, 0o644, after, repo, signers)

	// Keys that were made in another way.
	command(t, stick, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "open")
	refused(t, filepath.Join(stick, "open"), "has no passphrase")
	if !there(filepath.Join(stick, "open")) {
		t.Error("it deleted a key that it did not make")
	}
	command(t, stick, "ssh-keygen", "-q", "-t", "ecdsa", "-N", "a passphrase", "-C", "somebody@home", "-f", "third")
	third, err := os.ReadFile(filepath.Join(stick, "third.pub"))
	if err != nil {
		t.Fatal(err)
	}
	answer(t, "a passphrase")
	write(t, 0o644, string(pub), stick, "third.pub")
	refused(t, filepath.Join(stick, "third"), "signing: ")
	write(t, 0o644, string(third), stick, "third.pub")
	if err := addKey(t.Context(), filepath.Join(stick, "third")); err != nil {
		t.Fatal(err)
	}
	if now := listed(); !strings.HasPrefix(now, after) || !strings.HasSuffix(now, " release key 3\n") || strings.Contains(now, "somebody") {
		t.Errorf("the list is\n%s", now)
	}
}
