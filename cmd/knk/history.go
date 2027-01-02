package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Every device and every admin's computer has the network's whole signed
// history. So any of them can bring back a network that lost its servers.

func historyCommand(_ context.Context, fset *flag.FlagSet) func([]string) error {
	page := fset.Bool("page", false, "the dashboard reads the file, from a folder that only its user can reach")
	return func(args []string) error {
		if args[0] != "save" {
			return errors.New("use 'knk history save FILE'")
		}
		l, err := historyHere()
		if err != nil {
			return err
		}
		b, err := json.Marshal(l.Since(0))
		if err != nil {
			return err
		}
		if args[1] == "-" {
			_, err := os.Stdout.Write(append(b, '\n'))
			return err
		}
		// It never replaces a file: that could be another copy of a history.
		f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if *page {
			err = f.Chmod(0o644)
		} else {
			giveToInvoker(f) // some disks know no owners, and the file is good without
		}
		if err == nil {
			_, err = f.Write(append(b, '\n'))
		}
		if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
			os.Remove(args[1])
			return err
		}
		fmt.Printf("Saved the history of %q to %s: %s.\nNo key of a device or an admin is in it. But it has names, addresses and rules, and the client secret of a sign-in provider if you use one, so keep it private and delete it when you are done.\n", l.Name(), args[1], upTo(l))
		return nil
	}
}

// historyHere is the newest history on this computer that this user can read.
func historyHere() (*trust.Log, error) {
	var best *trust.Log
	id, err := stateDir().LoadIdentity()
	if err == nil {
		best, err = stateDir().LoadLog(id.Network)
	}
	// As the administrator, this looks where the device is. An admin's own
	// copy may be newer, or the only one.
	if s, serr := saved(); serr == nil && s.log != nil && (best == nil || best.ID() == s.Network && best.Len() < s.log.Len()) {
		best = s.log
	}
	switch {
	case best != nil:
		return best, nil
	case errors.Is(err, fs.ErrPermission):
		return nil, errors.New("only the administrator can read this device's copy: sudo knk history save FILE")
	case errors.Is(err, fs.ErrNotExist):
		return nil, errors.New("this computer is in no network, as a device or as an admin's")
	}
	return nil, err
}

// saving is what 'knk history save' wrote, and what to call it.
type saving struct {
	from string
	data []byte
}

// readSaving is nil if no file is named.
func readSaving(file string) (*saving, error) {
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file)
	return &saving{file, b}, err
}

// log checks every entry before it reads the next, so that a file that is not
// what it should be costs nothing.
func (f *saving) log(network trust.Hash) (*trust.Log, error) {
	other := fmt.Errorf("%s is not a file from 'knk history save'", f.from)
	d := json.NewDecoder(bytes.NewReader(f.data))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, other
	}
	var l *trust.Log
	for d.More() {
		var e trust.Signed
		err := d.Decode(&e)
		if err != nil {
			return nil, other
		}
		if l != nil {
			err = l.Append(e)
		} else if trust.EntryHash(e) != network {
			return nil, fmt.Errorf("%s is the history of another network", f.from)
		} else {
			l, err = trust.Load(network, []trust.Signed{e})
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.from, err)
		}
	}
	if _, err := d.Token(); err != nil || l == nil {
		return nil, other
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, other
	}
	return l, nil
}

// upTo says how far a history goes.
func upTo(l *trust.Log) string {
	last := l.Since(l.Len() - 1)[0]
	_, at, _ := trust.EntrySigner(last)
	if l.Len() == 1 {
		return fmt.Sprintf("nothing but its creation on %s", day(at))
	}
	return fmt.Sprintf("%d changes, the last on %s (%s)", l.Len()-1, day(at), l.InWords(last))
}

func day(t time.Time) string { return t.Format("2 Jan 2006 15:04") }
