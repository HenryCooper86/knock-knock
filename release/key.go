package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/HenryCooper86/knock-knock/internal/update"
)

// rounds is how much work it is to try one passphrase: more than a second.
// Only tests take less.
var rounds = "300"

var keyNumber = regexp.MustCompile(`(?m) release key (\d+)$`)

// addKey lets a key sign a test, and puts it on the list of release keys if it
// is not there yet. If there is no such file it makes one, a key with a
// passphrase, for the day when the computer with the first key is gone. So
// later the same command says whether that key still works.
func addKey(ctx context.Context, file string) error {
	list, err := os.ReadFile(signers)
	if err != nil {
		return fmt.Errorf("run this in the folder of the repository: %w", err)
	}
	// An agent that holds the key would sign with neither the file nor its
	// passphrase, and these are what is tried here.
	os.Unsetenv("SSH_AUTH_SOCK")
	_, err = os.Lstat(file)
	isNew := errors.Is(err, fs.ErrNotExist)
	if isNew {
		err = makeKey(ctx, file)
	}
	if err != nil {
		return err
	}
	b, err := os.ReadFile(file + ".pub")
	if err != nil {
		return err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return fmt.Errorf("%s.pub: %w", file, err)
	}
	// One in a chip or a security key has none, and asks for a finger.
	if !strings.HasPrefix(key.Type(), "sk-") {
		if _, err := tell(ctx, nil, keygen(), "-y", "-P", "", "-f", file); err == nil && isNew {
			return errors.Join(errors.New("a key without a passphrase works for whoever finds it, so it was deleted; run this again"), os.Remove(file), os.Remove(file+".pub"))
		} else if err == nil {
			return fmt.Errorf("%s has no passphrase, so it works for whoever finds it; 'ssh-keygen -p -a %s -f %q' gives it one", file, rounds, file)
		}
	}

	// As in a release, but with a name that no release has.
	work, err := os.MkdirTemp("", "knock-key-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	test := filepath.Join(work, "test")
	if err := errors.Join(os.Mkdir(test, 0o700), os.WriteFile(filepath.Join(test, "not-a-release"), nil, 0o600)); err != nil {
		return err
	}
	sums, err := checksums(test)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(test, sumsFile), []byte(sums), 0o600); err != nil {
		return err
	}
	fmt.Println("\nThe key signs a test now, and asks for what it needs.")
	if err := sign(ctx, file, filepath.Join(test, sumsFile)); err != nil {
		if isNew {
			return fmt.Errorf("%w\nThe new key is not on the list yet. Run this again to try it once more. If no passphrase fits, delete %q and the .pub next to it, and start again", err, file)
		}
		return fmt.Errorf("%w\nThe list was not changed. To try again, run this again", err)
	}
	const counts = "It counts from the first release that has it there, and another key has to sign that one."
	if check(ctx, signers, test) == nil {
		if last := knows(ctx, test); last != "" {
			fmt.Printf("\nThis key works, and 'knk update' in %s accepts it:\n\n    %s\n", last, ssh.FingerprintSHA256(key))
		} else {
			fmt.Printf("\nThis key works, and it is in %s:\n\n    %s\n\n%s\n", signers, ssh.FingerprintSHA256(key), counts)
		}
		return nil
	}
	number := 1
	for _, m := range keyNumber.FindAllStringSubmatch(string(list), -1) {
		n, _ := strconv.Atoi(m[1])
		number = max(number, n+1)
	}
	// Without the comment from the file, which often names a person and a computer.
	list = fmt.Appendf(list, "%s namespaces=%q %s release key %d\n", signer, purpose, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), number)
	now := filepath.Join(work, filepath.Base(signers))
	if err := os.WriteFile(now, list, 0o600); err != nil {
		return err
	}
	if err := check(ctx, now, test); err != nil {
		return fmt.Errorf("the key was not added, because its signature is not good: %w", err)
	}
	if err := os.WriteFile(signers, list, 0o644); err != nil {
		return err
	}
	fmt.Printf("\nRelease key %d works, and it is in %s now. Put its fingerprint on the website too:\n\n    %s\n\n%s\n", number, signers, ssh.FingerprintSHA256(key), counts)
	return nil
}

// knows returns the last release here, if that one accepts the signature in dir.
func knows(ctx context.Context, dir string) string {
	last, err := tell(ctx, nil, "git", "describe", "--tags", "--abbrev=0", "--match", "v*")
	if err != nil {
		return ""
	}
	keys, err := tell(ctx, nil, "git", "show", last+":"+signers)
	sums, err2 := os.ReadFile(filepath.Join(dir, sumsFile))
	sig, err3 := os.ReadFile(filepath.Join(dir, sigFile))
	if errors.Join(err, err2, err3) != nil || update.Verify([]byte(keys), sums, sig) != nil {
		return ""
	}
	return last
}

func makeKey(ctx context.Context, file string) error {
	dir := filepath.Dir(file)
	if _, err := os.Stat(dir); err != nil {
		return err // before somebody thinks of a passphrase
	}
	if in, err := tell(ctx, nil, "git", "-C", dir, "rev-parse", "--is-inside-work-tree"); err == nil && in == "true" {
		return fmt.Errorf("%s is in a repository, where a key could get published; take another folder", dir)
	}
	if _, err := os.Lstat(file + ".pub"); err == nil {
		return fmt.Errorf("%s.pub is there, and the key that belongs to it is not", file)
	}
	// It may be the wrong stick or folder, or what was there is gone.
	if confirm(fmt.Sprintf("There is no key %s.\nMake a new one? If you wanted to try one that you have, say no.", file)) != nil {
		return errors.New("no key was made")
	}
	fmt.Print("\nWhoever finds the key has only the passphrase to guess, so take six random words or more.\nKeep them where you find them when this computer is gone, and not with the key.\n\n")
	if err := ask(ctx, "-q", "-t", "ed25519", "-a", rounds, "-C", "knock release key", "-f", file); err != nil {
		return fmt.Errorf("making the key: %w", err)
	}
	return nil
}
