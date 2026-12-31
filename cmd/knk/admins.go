package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// waiting means a change was signed and sent as a proposal, because the
// network needs a second admin for it. Nothing has changed yet.
type waiting struct{ id trust.Hash }

func (w *waiting) Error() string {
	return fmt.Sprintf("This needs a second admin, so it is proposed and nothing has changed yet.\nAnother admin can approve it with 'knk sign %s' or in the dashboard.", proposalID(w.id))
}

func proposalID(h trust.Hash) string { return h.String()[:10] }

const adminUsage = `use one of:
  knk admin list
  knk admin new <join link> [--name sam]       on the new admin's own computer; prints a key
  knk admin add <key> <name> [--role manager] [--groups guests]
  knk admin role <name> <owner|manager|enroller> [--groups guests]
  knk admin remove <name>
  knk admin lock | unlock                      put this computer's admin key behind a passphrase`

func adminCommand(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	role := fset.String("role", trust.Manager, "owner, manager or enroller")
	groupList := fset.String("groups", "none", "the only groups an enroller may put devices in")
	yes := fset.Bool("yes", false, "do not ask for confirmation")
	return func(args []string) error {
		if len(args) == 0 || len(args) != map[string]int{"list": 1, "new": 2, "add": 3, "role": 3, "remove": 2, "lock": 1, "unlock": 1}[args[0]] {
			return errors.New(adminUsage)
		}
		if args[0] == "new" {
			key, file, err := newAdmin(args[1])
			if err != nil {
				return err
			}
			fmt.Printf("Your new admin key is in %s\nBack it up somewhere safe.\n\nAsk an owner of the network to add it under Admins in their dashboard, or to run:\n\n    knk admin add %s <your name>\n\nCheck with them, by voice or in person, that the key they add is this one.\n", file, key)
			return nil
		}
		if args[0] == "lock" || args[0] == "unlock" {
			dir, err := adminDir()
			if err != nil {
				return err
			}
			if err := lockKey(dir, args[0] == "lock", askPassphrase); err != nil {
				return err
			}
			if args[0] == "unlock" {
				fmt.Println("The admin key no longer needs a passphrase. Anyone who can read the file has the key.")
				return nil
			}
			fmt.Println("The admin key now needs this passphrase for every change. There is no way to get it back if you forget it:")
			fmt.Println("keep a recovery kit ('knk recovery-kit'). Copies of the key file made before now are not protected.")
			return nil
		}
		groups, err := parseGroups(*groupList)
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		switch args[0] {
		case "list":
			return s.listAdmins()
		case "add":
			k, err := trust.ParseKey(args[1])
			if err != nil {
				return errors.New("that is not an admin key; the new admin gets one from 'knk admin new'")
			}
			a := trust.Admin{Key: k, Name: args[2], Role: *role, Groups: groups}
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetAdmin(s.key, a) }); err != nil {
				return err
			}
			fmt.Printf("%s is now %s. Their computer can manage the network from now on.\n", a.Name, roleText(a))
		case "role":
			a, err := findAdmin(s.log, args[1])
			if err != nil {
				return err
			}
			a.Role, a.Groups = args[2], groups
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetAdmin(s.key, a) }); err != nil {
				return err
			}
			fmt.Printf("%s is now %s.\n", a.Name, roleText(a))
		case "remove":
			a, err := findAdmin(s.log, args[1])
			if err != nil {
				return err
			}
			if s.log.Founding(a.Key) && !*yes {
				fmt.Println("This key was named when the network was created. Only such a key can change the list of servers,")
				fmt.Println("because servers check that list before they have anything else to go by.")
				if err := confirm("Remove it anyway?"); err != nil {
					return err
				}
			}
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRemoveAdmin(s.key, a.Key) }); err != nil {
				return err
			}
			fmt.Printf("Removed %s. That key can never be an admin again.\n", a.Name)
		}
		return nil
	}
}

func roleText(a trust.Admin) string {
	switch a.Role {
	case trust.Enroller:
		return "an enroller for " + formatGroups(a.Groups)
	case trust.Manager:
		return "a manager"
	}
	return "an " + a.Role
}

func findAdmin(l *trust.Log, name string) (trust.Admin, error) {
	for _, a := range l.Admins() {
		if a.Name == name {
			return a, nil
		}
	}
	return trust.Admin{}, fmt.Errorf("no admin is named %q; see 'knk admin list'", name)
}

// newAdmin makes a key on this computer and returns its public half and the
// file it is in. It can do nothing until an owner adds it, and the private
// half never leaves this computer.
func newAdmin(raw string) (trust.Key, string, error) {
	none := trust.Key{}
	l, err := link.Parse(raw)
	if err != nil {
		return none, "", err
	}
	if l.Kind != link.Join {
		return none, "", errors.New("this needs the link from 'knk link' or from Settings in the dashboard, which is not a secret")
	}
	dir, err := adminDir()
	if err != nil {
		return none, "", err
	}
	unlock, err := dir.Lock()
	if err != nil {
		return none, "", err
	}
	defer unlock()
	var old adminState
	if err := dir.Load(adminFile, &old); err == nil {
		return none, "", fmt.Errorf("%s already holds an admin key; set KNOCK_ADMIN_DIR to keep another one", dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return none, "", err
	}
	key := trust.NewSigningKey()
	if err := dir.Save(adminFile, adminState{Server: l.Servers[0].Addr, ServerKey: l.Servers[0].Key, Network: l.Network, Seed: key.Seed()}); err != nil {
		return none, "", err
	}
	return trust.PublicKey(key), filepath.Join(string(dir), adminFile), nil
}

func (s *session) me() trust.Admin {
	a, _ := s.log.Admin(trust.PublicKey(s.key))
	return a
}

func (s *session) listAdmins() error {
	w := table()
	fmt.Fprintln(w, "NAME\tROLE\tKEY\t")
	for _, a := range s.log.Admins() {
		note := ""
		if a.Key == trust.PublicKey(s.key) {
			note = "this computer"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", a.Name, strings.TrimPrefix(strings.TrimPrefix(roleText(a), "an "), "a "), a.Key, note)
	}
	w.Flush()
	if kinds := s.log.TwoPerson(); len(kinds) > 0 {
		fmt.Printf("\nTwo admins are needed to change: %s.\n", strings.Join(kinds, ", "))
	} else {
		fmt.Println("\nOne admin alone can make every change its role allows. See 'knk two-person'.")
	}
	return nil
}

func twoPerson(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		var kinds []string
		switch {
		case len(args) == 0:
			return s.listAdmins()
		case len(args) > 1:
			return fmt.Errorf("use 'knk two-person %s' with the kinds you want, or 'knk two-person off'", strings.Join(trust.Kinds, ","))
		case args[0] != "off":
			kinds = strings.Split(args[0], ",")
		}
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignTwoPerson(s.key, kinds) }); err != nil {
			return err
		}
		if len(kinds) == 0 {
			fmt.Println("One admin alone can now make every change its role allows.")
		} else {
			fmt.Printf("From now on one admin proposes and another approves any change to: %s.\nEvery device refuses such a change with one signature.\n", strings.Join(kinds, ", "))
		}
		return nil
	}
}

// findProposal accepts the short ID that lists show, or more of it.
func findProposal(l *trust.Log, id string) (trust.Proposal, error) {
	var found []trust.Proposal
	for _, p := range l.Proposals() {
		if len(id) >= 6 && strings.HasPrefix(p.ID.String(), id) {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		return trust.Proposal{}, fmt.Errorf("no single waiting change has the ID %q; see 'knk changes'", id)
	}
	return found[0], nil
}

func changesCommand(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		list := s.log.Proposals()
		if len(list) == 0 {
			fmt.Println("No change is waiting for a second admin.")
			return nil
		}
		w := table()
		fmt.Fprintln(w, "ID\tPROPOSED BY\tWHEN\tWHAT")
		for _, p := range list {
			by, _ := s.log.Admin(p.By)
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", proposalID(p.ID), by.Name, p.At.Format("2006-01-02 15:04"), s.log.Describe(p))
		}
		w.Flush()
		fmt.Println("\nApprove one with 'knk sign <ID>', or end it with 'knk reject <ID>'. A proposal lapses after 7 days.")
		return nil
	}
}

// effect is what approving p would change in who can open what, worked out on
// a copy of the log.
func (s *session) effect(p trust.Proposal) ([]policy.Change, error) {
	next, err := s.log.After(p)
	if err != nil {
		return nil, err
	}
	return policy.Diff(s.viewOf(s.log), s.viewOf(next)), nil
}

func signCommand(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	yes := fset.Bool("yes", false, "do not ask for confirmation")
	return func(args []string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		p, err := findProposal(s.log, args[0])
		if err != nil {
			return err
		}
		by, _ := s.log.Admin(p.By)
		cs, err := s.effect(p)
		if err != nil {
			return err
		}
		fmt.Printf("%s proposed on %s: %s\n", by.Name, p.At.Format("2 Jan 15:04"), s.log.Describe(p))
		if p.Policy != nil {
			fmt.Printf("\nThe rules would be:\n%s\n", policy.Format(p.Policy, s.log.Devices(), s.log.Routes()))
		}
		if p.SetRoute != nil {
			for _, note := range routerNotes(s.log, *p.SetRoute, s.said) {
				fmt.Println("Note:", note)
			}
		}
		if p.SetRelay != nil {
			if d, ok := s.log.Device(p.SetRelay.Device); ok {
				for _, line := range relayMeans(d.Name, p.SetRelay.On) {
					fmt.Println(line)
				}
			}
			for _, note := range relayNotes(s.log, s.said) {
				fmt.Println("Note:", note)
			}
		}
		printChanges(cs)
		if !*yes {
			if err := confirm("Sign this as the second admin?"); err != nil {
				return err
			}
		}
		head := s.log.Head()
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
			// What was shown depends on everything else in the network.
			if l.Head() != head {
				return trust.Signed{}, errors.New("the network changed while you were reading; look again")
			}
			return l.SignApprove(s.key, p.ID)
		}); err != nil {
			return err
		}
		fmt.Println("Signed. The change is made, and devices apply it as soon as they receive it.")
		return nil
	}
}

func rejectCommand(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		p, err := findProposal(s.log, args[0])
		if err != nil {
			return err
		}
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignReject(s.key, p.ID) }); err != nil {
			return err
		}
		fmt.Printf("Ended the proposal: %s\n", s.log.Describe(p))
		return nil
	}
}
