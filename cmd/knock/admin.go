package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"knock-knock/internal/api"
	"knock-knock/internal/link"
	"knock-knock/internal/node"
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
	if s.client, err = api.NewClient(s.Server, s.ServerKey, s.key); err != nil {
		return nil, err
	}
	var saved []trust.Signed
	if err := dir.Load(adminLog, &saved); err == nil {
		if s.log, err = trust.Load(s.Network, saved); err != nil {
			return nil, fmt.Errorf("saved log: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if s.log, err = node.Update(ctx, s.client, s.Network, s.log); err != nil {
		if s.log == nil && api.IsStatus(err, 404) {
			return nil, errUnfinished
		}
		return nil, err
	}
	return s, s.save()
}

func (s *session) save() error { return s.dir.Save(adminLog, s.log.Since(0)) }

func (s *session) submit(ctx context.Context, sign func(*trust.Log) (trust.Signed, error)) error {
	if err := node.Submit(ctx, s.client, s.Network, s.log, sign); err != nil {
		return err
	}
	return s.save()
}

func (s *session) link(kind string, secret trust.Key) link.Link {
	return link.Link{Kind: kind, Addr: s.Server, Server: s.ServerKey, Network: s.Network, Secret: secret}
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
			if len(old.Seed) != ed25519.SeedSize || old.ServerKey != l.Server {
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
		s := &session{adminState: adminState{l.Addr, l.Server, log.ID(), key.Seed()}, dir: dir, key: key, log: log}
		if s.client, err = api.NewClient(s.Server, s.ServerKey, key); err != nil {
			return err
		}
		// Save the key first: losing it after the claim would lose the network.
		if err := dir.Save(adminFile, s.adminState); err != nil {
			return err
		}
		if err := s.client.Claim(ctx, l.Secret, log.Since(0)[0]); err != nil {
			return err
		}
		if err := s.save(); err != nil {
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
		key := trust.NewSigningKey()
		until := time.Now().Add(*expires)
		if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
			return l.SignInvite(s.key, trust.Invite{Key: trust.PublicKey(key), Uses: *uses, Expires: until.Unix(), Groups: groups})
		}); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "On the device, run 'sudo knock join -' and paste this link:\n\n")
		fmt.Println(s.link(link.Invite, trust.Key(key.Seed())))
		fmt.Fprintf(os.Stderr, "\nKeep it private. It enrolls %d device(s) without approval until %s.\n", *uses, until.Format("2 Jan 15:04"))
		return nil
	}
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
		fmt.Fprintln(w, "NAME\tFINGERPRINT")
		for _, r := range reqs {
			if j, err := trust.OpenJoin(r, s.Network); err == nil {
				fmt.Fprintf(w, "%s\t%s\n", j.Name, trust.JoinFingerprint(r))
			}
		}
		w.Flush()
		fmt.Println("\nApprove only a fingerprint you can see on the device itself: knock approve <fingerprint>")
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
		want := trust.NormalizeFingerprint(args[0])
		if want == "" {
			return errors.New("enter the full 16-character fingerprint shown on the device")
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		reqs, err := s.client.Pending(ctx)
		if err != nil {
			return err
		}
		for _, r := range reqs {
			if trust.JoinFingerprint(r) != want {
				continue
			}
			j, err := trust.OpenJoin(r, s.Network)
			if err != nil {
				return err
			}
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignDevice(s.key, r, groups...) }); err != nil {
				return err
			}
			d, _ := s.log.Device(j.Identity)
			fmt.Printf("Approved %s (%s).\n", d.Name, d.IP)
			return nil
		}
		return errors.New("no waiting device has that fingerprint")
	}
}

func devices(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		w := table()
		fmt.Fprintln(w, "NAME\tADDRESS\tGROUPS\tADDED")
		for _, d := range s.log.Devices() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Name, d.IP, formatGroups(d.Groups), d.Added.Format("2006-01-02 15:04"))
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
		for _, i := range s.log.Invites() {
			if inviteID(i.Key) != args[0] || i.Revoked {
				continue
			}
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeInvite(s.key, i.Key) }); err != nil {
				return err
			}
			fmt.Println("Invite cancelled. Devices that already used it stay enrolled.")
			return nil
		}
		return fmt.Errorf("no active invite has ID %q", args[0])
	}
}
