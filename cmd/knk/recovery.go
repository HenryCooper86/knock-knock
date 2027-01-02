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
one whenever you replace a server. If none of them answers any more, save the
network's history on any device, and use that file:

       sudo knk history save history.json
       knk recover - --from history.json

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
func recoverCommand(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	from := fset.String("from", "", "a file from 'knk history save', if the kit's servers are gone")
	anyway := fset.Bool("anyway", false, "with --from: go on although a server says no, because it is not yours any more")
	return func(args []string) error {
		raw, err := readSecret(args[0])
		if err != nil {
			return err
		}
		file, err := readSaving(*from)
		if err != nil {
			return err
		}
		s, away, err := recoverFrom(ctx, raw, file, *anyway)
		if err != nil {
			return err
		}
		defer s.client.Close()
		fmt.Printf("This computer now manages %q as %s.\n\n", s.log.Name(), s.me().Name)
		if away != nil {
			fmt.Printf("But it cannot reach the network yet: %v\n\nWhat follows works only after that.\n\n", away)
		}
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

// recoverFrom takes the key from raw, the long line of a recovery kit, and makes
// it this computer's admin key. With the network's history from a file no server
// has to answer, and away is why none does.
func recoverFrom(ctx context.Context, raw string, file *saving, anyway bool) (s *session, away error, err error) {
	l, err := link.Parse(raw)
	if err != nil || l.Kind != link.Recover {
		return nil, nil, errors.New("this needs the long line at the end of a recovery kit; check that it was copied completely")
	}
	dir, err := adminDir()
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(l.Secret[:])
	var log *trust.Log
	if file != nil {
		if log, err = file.log(l.Network); err != nil {
			return nil, nil, err
		}
		if !log.IsAdmin(trust.PublicKey(key)) {
			return nil, nil, fmt.Errorf("in the history from %s the kit's key is no admin: the file is older than the kit, or an owner removed that key", file.from)
		}
	}
	unlock, err := dir.Lock()
	if err != nil {
		return nil, nil, err
	}
	var old adminState
	err = dir.Load(adminFile, &old)
	unlock()
	if err == nil {
		return nil, nil, fmt.Errorf("%s already holds an admin key; set KNOCK_ADMIN_DIR to keep another one", dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	state := adminState{Server: l.Servers[0].Addr, ServerKey: l.Servers[0].Key, Network: l.Network, Seed: key.Seed()}
	if log != nil {
		return recoverWith(ctx, dir, state, log, file.from, anyway)
	}
	// The kit lists every server of the day it was made. Any one that
	// answers will do.
	for _, server := range l.Servers {
		state.Server, state.ServerKey = server.Addr, server.Key
		if err = dir.Save(adminFile, state); err != nil {
			return nil, nil, err
		}
		if s, err = open(ctx); err == nil {
			return s, nil, nil
		}
		// Leave nothing behind that looks like a working admin key.
		os.Remove(filepath.Join(string(dir), adminFile))
		var said *api.Error
		if errors.As(err, &said) {
			break // a server answered, and the answer was no
		}
	}
	if api.Silent(err) {
		err = fmt.Errorf("%w\n\nIf the network's servers were lost or replaced since the kit was made, save the history on any device with 'sudo knk history save history.json', bring the file here, and run: knk recover - --from history.json", err)
	}
	return nil, nil, fmt.Errorf("the kit's key was not accepted: %w", err)
}

// recoverWith is for a history from a file, which says which servers the network
// has now. It is saved only if they agree, or if none of them answers: a file
// that they contradict would be in the way of everything after it. A person who knows
// that a server was taken over can go on without its word.
func recoverWith(ctx context.Context, dir node.Dir, state adminState, log *trust.Log, file string, anyway bool) (s *session, away error, err error) {
	// This computer may have a newer one, even if the key that was here is gone.
	here, err := savedLog(dir, state.Network)
	if err == nil && here != nil && log.Len() < here.Len() {
		log, here = here, log
	}
	if err == nil && here != nil && log.Conflicts(uint64(here.Len()), here.Head()) {
		err = fmt.Errorf("it contradicts %s", file)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s is from before, and cannot be used: %w. If you are sure of the other one, move this away", filepath.Join(string(dir), adminLog), err)
	}
	s = &session{adminState: state, dir: dir, key: ed25519.NewKeyFromSeed(state.Seed), log: log}
	if s.client, err = api.NewClient(s.key, s.servers()...); err != nil {
		return nil, nil, err
	}
	err = s.connect(ctx)
	if errors.As(err, new(*noServer)) || err != nil && anyway && ctx.Err() == nil {
		away = err
		unlock, lerr := dir.LockLog(ctx)
		if lerr != nil {
			return nil, nil, lerr
		}
		err = s.merge()
		unlock()
	} else if err != nil {
		said := fmt.Errorf("the network's servers answer, but they do not accept the kit's key together with %s, so nothing was saved: %w. If somebody took those servers over, ", file, err)
		err = &worded{fmt.Errorf("%wadd --anyway, and bring the network back on a new one after that", said), said.Error() + "switch them off and do this again. If you cannot, a terminal can go on without their word: knk recover - --from FILE --anyway"}
	}
	if err == nil {
		err = dir.Save(adminFile, state)
	}
	if err != nil {
		s.client.Close()
		return nil, nil, err
	}
	return s, away, nil
}
