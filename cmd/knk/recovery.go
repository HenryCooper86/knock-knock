package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// kitFile is where a new recovery kit is written. It is meant to leave this
// computer: next to the admin key it protects against nothing.
const kitFile = "recovery-kit.txt"

const kitText = `knock-knock recovery kit for the network %q
Made on %s. The key in it is the admin named %q.

Keep this on paper or on a USB stick, somewhere safe, and not on the computer
you manage the network from. Anyone who has it controls the network.

If the admin computer is lost, broken or stolen
------------------------------------------------
1. On another computer, install knock-knock and run:

       knk recover -

   and paste the long line at the end of this page.

2. If the old computer may be in someone else's hands, take its key away:

       knk admin list
       knk admin remove <the name of the key on that computer>

   From then on no device accepts anything that key signs, whatever a
   server says. What it signed before stays, so look at the latest changes
   with 'knk dashboard' under Activity and undo what you do not recognise.

3. This kit is now a key in daily use. Make a new one to keep:

       knk recovery-kit

The kit knows the servers the network had on the day it was made. Make a new
one whenever you replace a server.

%s
The key
-------
%s
`

// writeKit saves a recovery kit and returns where. It never replaces one:
// that could be the only copy of a key the network already trusts.
func writeKit(dir node.Dir, l link.Link, network, name string, founding bool) (string, error) {
	path := filepath.Join(string(dir), kitFile)
	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("there is already a recovery kit in %s; move it somewhere safe first", path)
	} else if err != nil {
		return "", err
	}
	note := "This key cannot change the list of servers. Only a key from the day the\nnetwork was created can.\n"
	if founding {
		note = ""
	}
	_, err = fmt.Fprintf(f, kitText, network, time.Now().Format(time.DateOnly), name, note, l)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// kitHere returns the path of a recovery kit that is still on this computer.
func kitHere(dir node.Dir) string {
	path := filepath.Join(string(dir), kitFile)
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// makeKit adds a new owner key to the network and writes its kit.
func (s *session) makeKit(ctx context.Context) (path string, err error) {
	if s.me().Role != trust.Owner {
		return "", errors.New("only an owner can make a recovery kit")
	}
	name := "recovery"
	for n := 2; slices.ContainsFunc(s.log.Admins(), func(a trust.Admin) bool { return a.Name == name }); n++ {
		name = fmt.Sprintf("recovery-%d", n)
	}
	key := trust.NewSigningKey()
	// The file first: a key the network trusts and nobody holds is worse
	// than a file for a key that was never added.
	path, err = writeKit(s.dir, link.Link{Kind: link.Recover, Servers: s.servers(), Network: s.Network, Secret: trust.Key(key.Seed())}, s.log.Name(), name, false)
	if err != nil {
		return "", err
	}
	a := trust.Admin{Key: trust.PublicKey(key), Name: name, Role: trust.Owner}
	err = s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetAdmin(s.key, a) })
	var wait *waiting
	switch {
	case err != nil && !errors.As(err, &wait) && !errors.As(err, new(*held)):
		// Nothing left this computer, so the key is in no log.
		os.Remove(path)
		return "", err
	case err != nil && !errors.As(err, &wait):
		// The servers may have taken the change without saying so. Then the
		// file is the only copy of a key the network trusts.
		return "", fmt.Errorf("%w\n\nThe new key's kit was kept in %s. Run 'knk retry' and then 'knk admin list': if %s is there, the kit is good. If you give the change up, delete the file", err, path, name)
	}
	if e := s.remember(a.Key); e != nil {
		return path, e
	}
	return path, err
}

// remember records which key this computer's last kit holds. It changes
// nothing else in the file, which another command may have rewritten since
// this one read it, for example to put the key behind a passphrase.
func (s *session) remember(k trust.Key) error {
	unlock, err := s.dir.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	var now adminState
	if err := s.dir.Load(adminFile, &now); err != nil {
		return err
	}
	now.Recovery, s.Recovery = k, k
	return s.dir.Save(adminFile, now)
}

func recoveryKit(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		path, err := s.makeKit(ctx)
		var wait *waiting
		if errors.As(err, &wait) {
			fmt.Printf("The kit is in %s\nIts key works once a second admin approves it:\n%v\n", path, err)
			return nil
		} else if err != nil {
			return err
		}
		fmt.Printf("Your recovery kit is in %s\nPrint it or move it to a USB stick, keep that somewhere safe, and delete the\nfile from this computer. Anyone who has it controls the network.\n", path)
		return nil
	}
}

// recover makes this computer an admin with the key from a recovery kit.
func recoverCommand(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		raw, err := readSecret(args[0])
		if err != nil {
			return err
		}
		s, err := recoverNetwork(ctx, raw)
		if err != nil {
			return err
		}
		defer s.client.Close()
		fmt.Printf("This computer now manages %q as %s.\n\n", s.log.Name(), s.me().Name)
		fmt.Println("If the old admin computer may be in someone else's hands, take its key away now:")
		fmt.Println()
		for _, a := range s.otherOwners() {
			fmt.Printf("    knk admin remove %s\n", a)
		}
		fmt.Println("\nThen make a new kit to keep, because this one is now in use:\n\n    knk recovery-kit")
		return nil
	}
}

// otherOwners names the owners that are not this computer's key. One of them
// is the key on the computer that was lost.
func (s *session) otherOwners() (names []string) {
	for _, a := range s.log.Admins() {
		if a.Key != trust.PublicKey(s.key) && a.Role == trust.Owner {
			names = append(names, a.Name)
		}
	}
	return names
}

// recoverNetwork takes the key from raw, the long line of a recovery kit, and
// makes it this computer's admin key.
func recoverNetwork(ctx context.Context, raw string) (*session, error) {
	l, err := link.Parse(raw)
	if err != nil || l.Kind != link.Recover {
		return nil, errors.New("this needs the long line at the end of a recovery kit; check that it was copied completely")
	}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(l.Secret[:])
	unlock, err := dir.Lock()
	if err != nil {
		return nil, err
	}
	var old adminState
	err = dir.Load(adminFile, &old)
	unlock()
	if err == nil {
		return nil, fmt.Errorf("%s already holds an admin key; set KNOCK_ADMIN_DIR to keep another one", dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	// The kit lists every server of the day it was made. Any one that
	// answers will do.
	var s *session
	for _, server := range l.Servers {
		if err = dir.Save(adminFile, adminState{Server: server.Addr, ServerKey: server.Key, Network: l.Network, Seed: key.Seed()}); err != nil {
			return nil, err
		}
		if s, err = open(ctx); err == nil {
			break
		}
		// Leave nothing behind that looks like a working admin key.
		os.Remove(filepath.Join(string(dir), adminFile))
		var said *api.Error
		if errors.As(err, &said) {
			break // a server answered, and the answer was no
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the kit's key was not accepted: %w", err)
	}
	return s, nil
}
