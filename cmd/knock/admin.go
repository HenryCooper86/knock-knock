package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"knock-knock/internal/api"
	"knock-knock/internal/link"
	"knock-knock/internal/node"
	"knock-knock/internal/oidc"
	"knock-knock/internal/policy"
	"knock-knock/internal/trust"
)

const (
	adminFile = "admin.json"
	adminLog  = "log.json"
)

var errUnfinished = errors.New("'knock create' did not finish; run it again with the same claim link")

type adminState struct {
	Server    string     `json:"server"`
	ServerKey trust.Key  `json:"server_key"`
	Network   trust.Hash `json:"network"`
	Seed      []byte     `json:"seed"`
}

type session struct {
	adminState
	dir    node.Dir
	key    ed25519.PrivateKey
	client *api.Client
	log    *trust.Log
}

func adminDir() (node.Dir, error) {
	if d := os.Getenv("KNOCK_ADMIN_DIR"); d != "" {
		return node.Dir(d), nil
	}
	d, err := os.UserConfigDir()
	return node.Dir(filepath.Join(d, "knock-knock")), err
}

// open loads the admin key and brings the log up to date.
func open(ctx context.Context) (*session, error) {
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	s := &session{dir: dir}
	if err := dir.Load(adminFile, &s.adminState); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("no admin key in %s; run this on the computer where you ran 'knock create'", dir)
	} else if err != nil {
		return nil, err
	}
	if len(s.Seed) != ed25519.SeedSize {
		return nil, errors.New("admin key file is damaged")
	}
	s.key = ed25519.NewKeyFromSeed(s.Seed)
	var saved []trust.Signed
	if err := dir.Load(adminLog, &saved); err == nil {
		if s.log, err = trust.Load(s.Network, saved); err != nil {
			return nil, fmt.Errorf("saved log: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if s.client, err = api.NewClient(s.key, s.servers()...); err != nil {
		return nil, err
	}
	for range rand.IntN(len(s.servers())) {
		s.client.Next()
	}
	if err := s.update(ctx); err != nil {
		if s.log == nil && api.IsStatus(err, 404) {
			return nil, errUnfinished
		}
		return nil, err
	}
	return s, nil
}

// update brings the log up to date with the server and saves it.
func (s *session) update(ctx context.Context) error {
	l, err := node.Update(ctx, s.client, s.Network, s.log)
	if err != nil {
		return err
	}
	s.log = l
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return s.merge()
}

// merge keeps the longer of this log and the saved one, which another knock
// command may have changed. The saved log must never lose an entry, because it
// is how this computer notices a server that hides one. Callers hold the log
// lock.
func (s *session) merge() error {
	var saved []trust.Signed
	if err := s.dir.Load(adminLog, &saved); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	forked := errors.New("the server has shown this computer two different histories of the network, so it may be hiding a change, such as a removed device")
	n := len(saved)
	switch {
	case n > s.log.Len():
		l, err := trust.Load(s.Network, saved)
		if err != nil {
			return fmt.Errorf("saved log: %w", err)
		}
		if l.Conflicts(uint64(s.log.Len()), s.log.Head()) {
			return forked
		}
		s.log = l
	case n > 0 && s.log.Conflicts(uint64(n), trust.EntryHash(saved[n-1])):
		return forked
	case n < s.log.Len():
		return s.dir.Save(adminLog, s.log.Since(0))
	}
	return nil
}

// submit signs one entry at a time on this computer, always on top of the
// newest log it has seen.
func (s *session) submit(ctx context.Context, sign func(*trust.Log) (trust.Signed, error)) error {
	unlock, err := s.dir.LockLog(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.merge(); err != nil {
		return err
	}
	if err := node.Submit(ctx, s.client, s.Network, s.log, sign); err != nil {
		return err
	}
	return s.merge()
}

func (s *session) link(kind string, secret trust.Key) link.Link {
	l := link.Link{Kind: kind, Servers: s.servers(), Network: s.Network, Secret: secret}
	if c, e := s.log.SignIn(); kind == link.Join && c.Issuer != "" {
		l.SignIn = trust.EntryHash(e)
	}
	return l
}

func create(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	name := fset.String("name", "home", "network name")
	cidr := fset.String("range", "100.80.0.0/16", "IPv4 range for device addresses; must not overlap your other networks")
	return func(args []string) error {
		raw, err := readSecret(args[0])
		if err != nil {
			return err
		}
		l, err := link.Parse(raw)
		if err != nil {
			return err
		}
		if l.Kind != link.Claim {
			return errors.New("this is not a claim link; the server prints one when it first starts")
		}
		prefix, err := netip.ParsePrefix(*cidr)
		if err != nil {
			return err
		}
		dir, err := adminDir()
		if err != nil {
			return err
		}
		unlock, err := dir.Lock()
		if err != nil {
			return err
		}
		defer unlock()
		// Never overwrite an admin key that might control a network. Reuse one
		// from an interrupted create only if the server says it is unclaimed.
		var old adminState
		if err := dir.Load(adminFile, &old); err == nil {
			if len(old.Seed) != ed25519.SeedSize || old.ServerKey != l.Servers[0].Key {
				return fmt.Errorf("%s already holds an admin key; set KNOCK_ADMIN_DIR to manage another network", dir)
			}
			if _, err := open(ctx); err == nil {
				return errors.New("you have already created this network")
			} else if !errors.Is(err, errUnfinished) {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		key := trust.NewSigningKey()
		if old.Seed != nil {
			key = ed25519.NewKeyFromSeed(old.Seed)
		}
		log, err := trust.Create(key, *name, prefix.Masked())
		if err != nil {
			return err
		}
		s := &session{adminState: adminState{l.Servers[0].Addr, l.Servers[0].Key, log.ID(), key.Seed()}, dir: dir, key: key, log: log}
		if s.client, err = api.NewClient(key, l.Servers...); err != nil {
			return err
		}
		// Save the key first: losing it after the claim would lose the network.
		if err := dir.Save(adminFile, s.adminState); err != nil {
			return err
		}
		if err := s.client.Claim(ctx, l.Secret, log.Since(0)[0]); err != nil {
			return err
		}
		if err := dir.Save(adminLog, log.Since(0)); err != nil {
			return err
		}
		fmt.Printf("Created network %q (%s).\n\nYour admin key is in %s\nBack it up somewhere safe. Without it, nobody can add or remove devices.\n\nNext: run 'knock invite' and use the link on a device. Devices cannot reach\neach other until you apply a policy; see 'knock policy show'.\n",
			log.Name(), log.Prefix(), filepath.Join(string(dir), adminFile))
		return nil
	}
}

func invite(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	uses := fs.Int("uses", 1, "how many devices can use the link")
	expires := fs.Duration("expires", 24*time.Hour, "how long the link works")
	groupList := fs.String("groups", "none", "groups for devices that use the link")
	return func([]string) error {
		groups, err := parseGroups(*groupList)
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		l, until, err := s.invite(ctx, *uses, *expires, groups)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "On the device, run 'sudo knock join -' and paste this link:\n\n")
		fmt.Println(l)
		fmt.Fprintf(os.Stderr, "\nKeep it private. It enrolls %d device(s) without approval until %s.\n", *uses, until.Format("2 Jan 15:04"))
		return nil
	}
}

func (s *session) invite(ctx context.Context, uses int, last time.Duration, groups []string) (link.Link, time.Time, error) {
	key := trust.NewSigningKey()
	until := time.Now().Add(last)
	err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		return l.SignInvite(s.key, trust.Invite{Key: trust.PublicKey(key), Uses: uses, Expires: until.Unix(), Groups: groups})
	})
	return s.link(link.Invite, trust.Key(key.Seed())), until, err
}

func joinLink(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("sudo knock join %s\n", s.link(link.Join, trust.Key{}))
		return nil
	}
}

func table() *tabwriter.Writer { return tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0) }

func pending(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		reqs, err := s.client.Pending(ctx)
		if err != nil {
			return err
		}
		if len(reqs) == 0 {
			fmt.Println("No devices are waiting.")
			return nil
		}
		w := table()
		cfg, _ := s.log.SignIn()
		v := oidc.NewVerifier(cfg)
		fmt.Fprintln(w, "NAME\tCODE\tSIGNED IN AS")
		for _, r := range reqs {
			j, err := trust.OpenJoin(r.Entry, s.Network)
			if err != nil {
				continue
			}
			owner, err := who(ctx, v, s.log, r)
			if err != nil {
				owner = "not verified: " + err.Error()
			} else if owner == "" {
				owner = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", j.Name, trust.JoinFingerprint(r.Entry), owner)
		}
		w.Flush()
		fmt.Println("\nApprove only if you can see the code on the device itself, or if you expect the person who signed in: knock approve <code>")
		return nil
	}
}

func approve(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	groupList := fs.String("groups", "none", "groups for the device")
	return func(args []string) error {
		groups, err := parseGroups(*groupList)
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		d, note, err := s.approve(ctx, args[0], groups)
		if err != nil {
			return err
		}
		fmt.Printf("Approved %s (%s).\n", d.Name, d.IP)
		if note != "" {
			fmt.Println(note)
		}
		return nil
	}
}

// approve admits the waiting device that shows this code. The code is enough;
// note says why a sign-in was not recorded.
func (s *session) approve(ctx context.Context, code string, groups []string) (d trust.Device, note string, err error) {
	var none trust.Device
	want := trust.NormalizeFingerprint(code)
	if want == "" {
		return none, "", errors.New("enter the full 16-character code shown on the device")
	}
	reqs, err := s.client.Pending(ctx)
	if err != nil {
		return none, "", err
	}
	for _, r := range reqs {
		if trust.JoinFingerprint(r.Entry) != want {
			continue
		}
		owner, err := who(ctx, nil, s.log, r)
		if err != nil {
			owner, note = "", fmt.Sprintf("Its owner is not recorded, because the sign-in could not be verified: %v.", err)
		}
		d, err := s.admit(ctx, r.Entry, owner, groups)
		return d, note, err
	}
	return none, "", errors.New("no waiting device shows that code; check it, and that the device is still waiting")
}

func (s *session) admit(ctx context.Context, r trust.Signed, owner string, groups []string) (trust.Device, error) {
	j, err := trust.OpenJoin(r, s.Network)
	if err != nil {
		return trust.Device{}, err
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignOwnedDevice(s.key, r, owner, groups...) }); err != nil {
		return trust.Device{}, err
	}
	d, _ := s.log.Device(j.Identity)
	return d, nil
}

func devices(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		w := table()
		fmt.Fprintln(w, "NAME\tADDRESS\tOWNER\tGROUPS\tADDED")
		for _, d := range s.log.Devices() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.IP, cmp.Or(d.Owner, "-"), formatGroups(d.Groups), d.Added.Format("2006-01-02 15:04"))
		}
		return w.Flush()
	}
}

func revoke(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		for _, d := range s.log.Devices() {
			if d.Name != args[0] {
				continue
			}
			before := policy.ViewOf(s.log)
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(s.key, d.Identity) }); err != nil {
				return err
			}
			fmt.Printf("Removed %s. Other devices drop it as soon as they receive this change.\n", d.Name)
			for _, r := range before.Routes {
				if r.Via == d.Identity {
					fmt.Printf("%s was reached through it and is removed too.\n", r.Name)
				}
			}
			printLosses(before, s.log)
			return nil
		}
		return fmt.Errorf("no device is named %q", args[0])
	}
}

func inviteID(k trust.Key) string { return k.String()[:10] }

func invites(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		w := table()
		fmt.Fprintln(w, "ID\tUSED\tEXPIRES")
		for _, i := range s.log.Invites() {
			if i.Live(time.Now()) {
				fmt.Fprintf(w, "%s\t%d of %d\t%s\n", inviteID(i.Key), i.Used, i.Uses, time.Unix(i.Expires, 0).Format("2006-01-02 15:04"))
			}
		}
		return w.Flush()
	}
}

func revokeInvite(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		if err := s.revokeInvite(ctx, args[0]); err != nil {
			return err
		}
		fmt.Println("Invite cancelled. Devices that already used it stay enrolled.")
		return nil
	}
}

func (s *session) revokeInvite(ctx context.Context, id string) error {
	for _, i := range s.log.Invites() {
		if inviteID(i.Key) == id && !i.Revoked {
			return s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeInvite(s.key, i.Key) })
		}
	}
	return fmt.Errorf("no active invite has ID %q", id)
}
