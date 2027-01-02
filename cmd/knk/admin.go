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
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/api"
	"github.com/HenryCooper86/knock-knock/internal/link"
	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/oidc"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const (
	adminFile = "admin.json"
	adminLog  = "log.json"
)

// unreachable means that this computer holds a key for a network it has no
// log of, and that the server it would ask does not answer: creating the
// network, or being added to it, did not finish, and nobody can say which.
type unreachable struct {
	addr string
	err  error
}

func (u unreachable) Error() string {
	return fmt.Sprintf("the server at %s does not answer (%v), and this computer's admin key has no network yet", u.addr, u.err)
}
func (u unreachable) Unwrap() error { return u.err }

var errUnfinished = errors.New("'knk create' did not finish; run it again with the same claim link")

type adminState struct {
	Server    string     `json:"server"`
	ServerKey trust.Key  `json:"server_key"`
	Network   trust.Hash `json:"network"`
	// Seed is the key itself, or Sealed is: the key behind a passphrase.
	Seed   []byte  `json:"seed,omitempty"`
	Sealed *sealed `json:"sealed,omitempty"`
	// Recovery is the public half of the key in the recovery kit made here.
	Recovery trust.Key `json:"recovery,omitzero"`
}

type session struct {
	adminState
	dir    node.Dir
	key    ed25519.PrivateKey
	client *api.Client
	log    *trust.Log
	// said is what each device last announced that it runs. Requirements
	// go by it, so previews of who can open what do too.
	said map[trust.Key]trust.Report
	// away is why no server could be asked, where this computer's own copy of the
	// history does as well.
	away error
}

// hear asks for every device's last announcement and keeps what each says
// it runs. A server can hide an announcement but not write one.
func (s *session) hear(ctx context.Context) (map[trust.Key]trust.Announcement, error) {
	signed, err := s.client.Announcements(ctx)
	if err != nil {
		return nil, err
	}
	seen, said := map[trust.Key]trust.Announcement{}, map[trust.Key]trust.Report{}
	for _, x := range signed {
		if a, err := trust.OpenAnnouncement(x, s.Network); err == nil && a.Time > seen[a.Identity].Time {
			seen[a.Identity], said[a.Identity] = a, a.Report
		}
	}
	s.said = said
	return seen, nil
}

// viewOf is what access depends on in l, with what devices say they run.
func (s *session) viewOf(l *trust.Log) policy.View {
	v := policy.ViewOf(l)
	v.Reports = s.said
	return v
}

func adminDir() (node.Dir, error) {
	if d := os.Getenv("KNOCK_ADMIN_DIR"); d != "" {
		return node.Dir(d), nil
	}
	d, err := os.UserConfigDir()
	return node.Dir(filepath.Join(d, "knock-knock")), err
}

// noNetwork means that this computer holds no admin key: no network was
// created here, and none was recovered.
type noNetwork struct{ dir node.Dir }

func (e noNetwork) Error() string {
	return fmt.Sprintf("no admin key in %s; run this on the computer where you ran 'knk create'", e.dir)
}

// notAdded means that this computer made an admin key that no owner has
// added to the network so far.
type notAdded struct{ key trust.Key }

func (e notAdded) Error() string {
	return fmt.Sprintf("the network does not know this computer's admin key yet. Ask an owner to add it under Admins in their dashboard, or to run:\n\n    knk admin add %s <your name>", e.key)
}

// saved reads what this computer has of the network, without the admin key,
// which may be behind a passphrase.
func saved() (*session, error) {
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	s := &session{dir: dir}
	if err := dir.Load(adminFile, &s.adminState); errors.Is(err, fs.ErrNotExist) {
		return nil, noNetwork{dir}
	} else if err != nil {
		return nil, err
	}
	s.log, err = savedLog(dir, s.Network)
	return s, err
}

// savedLog is nil if there is none.
func savedLog(dir node.Dir, network trust.Hash) (*trust.Log, error) {
	var all []trust.Signed
	if err := dir.Load(adminLog, &all); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	l, err := trust.Load(network, all)
	if err != nil {
		return nil, fmt.Errorf("saved log: %w", err)
	}
	return l, nil
}

// load reads the admin key and the saved log, and asks no server.
func load() (*session, error) {
	s, err := saved()
	if err != nil {
		return nil, err
	}
	seed, err := s.adminState.seed()
	if err != nil {
		return nil, err
	}
	s.key = ed25519.NewKeyFromSeed(seed)
	s.client, err = api.NewClient(s.key, s.servers()...)
	return s, err
}

// open loads the admin key and brings the log up to date.
func open(ctx context.Context) (*session, error) {
	s, err := load()
	if err != nil {
		return nil, err
	}
	if err := s.connect(ctx); err != nil {
		s.client.Close()
		return nil, err
	}
	return s, nil
}

// connect brings the log up to date, and says what is wrong if that fails. It
// saves nothing that no server agreed to.
func (s *session) connect(ctx context.Context) error {
	for range rand.IntN(len(s.servers())) {
		s.client.Next()
	}
	if err := s.update(ctx); err != nil {
		if s.log == nil && api.IsStatus(err, 404) {
			return errUnfinished
		}
		if s.log != nil && api.IsStatus(err, 403) {
			return errors.New("the servers no longer accept this computer's admin key; an owner may have removed it")
		}
		if s.log == nil && api.IsStatus(err, 403) {
			return notAdded{trust.PublicKey(s.key)}
		}
		if e := new(api.Error); s.log == nil && !errors.As(err, &e) && ctx.Err() == nil {
			return unreachable{s.Server, err}
		}
		if s.log != nil && ctx.Err() == nil {
			return withoutServer(err)
		}
		return err
	}
	if !s.log.IsAdmin(trust.PublicKey(s.key)) {
		return errors.New("this computer's admin key was removed from the network by an owner")
	}
	return nil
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
	if err := s.merge(); err != nil {
		return err
	}
	_, err = s.hear(ctx)
	return err
}

var errForked = errors.New("the server has shown this computer two different histories of the network, so it may be hiding a change, such as a removed device")

// merge keeps the longer of this log and the saved one, which another knk
// command may have changed. The saved log must never lose an entry, because it
// is how this computer notices a server that hides one. Callers hold the log
// lock.
func (s *session) merge() error {
	var saved []trust.Signed
	if err := s.dir.Load(adminLog, &saved); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	n := len(saved)
	switch {
	case n > s.log.Len():
		l, err := trust.Load(s.Network, saved)
		if err != nil {
			return fmt.Errorf("saved log: %w", err)
		}
		if l.Conflicts(uint64(s.log.Len()), s.log.Head()) {
			return errForked
		}
		s.log = l
	case n > 0 && s.log.Conflicts(uint64(n), trust.EntryHash(saved[n-1])):
		return errForked
	case n < s.log.Len():
		return s.dir.Save(adminLog, s.log.Since(0))
	}
	return nil
}

// keepsChecks refuses to send an entry that the servers would refuse, or that
// would break a check in the rules.
// Every change an admin signs passes here, also a proposal and the second
// signature that makes one happen.
func keepsChecks(l *trust.Log, e trust.Signed) error {
	next, err := trust.Load(l.ID(), l.Since(0))
	if err != nil {
		return err
	}
	if err := next.Append(e); err != nil {
		return err // a server would say the same, and would then hold the entry
	}
	if p, ok := next.Proposal(trust.EntryHash(e)); ok {
		if next, err = next.After(p); err != nil {
			return err
		}
	}
	broken := policy.Broken(withInvites(policy.ViewOf(l), l), withInvites(policy.ViewOf(next), next))
	if len(broken) == 0 {
		return nil
	}
	var why []string
	for _, r := range broken {
		why = append(why, fmt.Sprintf("%s (%s)", r.Why, r.Text))
	}
	what := "a check"
	if len(broken) > 1 {
		what = "checks"
	}
	return fmt.Errorf("this would break %s in the rules: %s. Change the rules or the check first", what, strings.Join(why, "; "))
}

// withInvites adds to v the devices that the usable invites of l could still
// let in. They join with an invite's signature, which no admin sees, so the
// checks have to count them when the invite is made and for as long as it
// works.
func withInvites(v policy.View, l *trust.Log) policy.View {
	v.Devices = slices.Clone(v.Devices)
	for _, i := range l.Invites() {
		if i.Live(time.Now()) {
			d := trust.Device{Name: "a device from invite " + inviteID(i.Key), Identity: i.Key, Groups: i.Groups, Guest: i.Guest}
			if i.DevicesExpire != 0 {
				d.Expires = time.Unix(i.DevicesExpire, 0)
			}
			v.Devices = append(v.Devices, d)
		}
	}
	return v
}

func (s *session) link(kind string, secret trust.Key) link.Link {
	l := link.Link{Kind: kind, Servers: s.servers(), Network: s.Network, Secret: secret}
	if c, e := s.log.SignIn(); kind == link.Join && c.Issuer != "" {
		l.SignIn = trust.EntryHash(e)
	}
	return l
}

// created is what making a network left on this computer.
type created struct {
	Name    string `json:"name"`
	Range   string `json:"range"`
	KeyFile string `json:"key_file"`
	Kit     string `json:"kit,omitempty"` // where the recovery kit is, if one was made
}

func create(ctx context.Context, fset *flag.FlagSet) func([]string) error {
	name := fset.String("name", "home", "network name")
	cidr := fset.String("range", defaultRange, "IPv4 range for device addresses; must not overlap your other networks")
	noKit := fset.Bool("no-recovery-kit", false, "do not make a second owner key to keep offline")
	return func(args []string) error {
		raw, err := readSecret(args[0])
		if err != nil {
			return err
		}
		c, err := createNetwork(ctx, raw, *name, *cidr, !*noKit)
		if err != nil {
			return err
		}
		fmt.Printf("Created network %q (%s).\n\nYour admin key is in %s\n", c.Name, c.Range, c.KeyFile)
		if c.Kit != "" {
			fmt.Printf("\nYour recovery kit is in %s\nIt holds a second owner key, for the day this computer is lost or stolen.\nPrint it or move it to a USB stick, keep that somewhere safe, and delete the\nfile from this computer. Anyone who has it controls the network.\n", c.Kit)
		} else {
			fmt.Println("Back it up somewhere safe. Without it, nobody can add or remove devices.")
		}
		fmt.Print("\nNext: run 'knk invite' and use the link on a device. Devices cannot reach\neach other until you apply a policy; see 'knk policy show'.\n")
		return nil
	}
}

const defaultRange = "100.80.0.0/16"

// createNetwork claims the server that raw, a claim link, is for, and makes
// this computer the network's first admin.
func createNetwork(ctx context.Context, raw, name, cidr string, withKit bool) (created, error) {
	none := created{}
	l, err := link.Parse(raw)
	if err != nil {
		return none, err
	}
	if l.Kind != link.Claim {
		return none, errors.New("this is not a claim link; the server prints one when it first starts")
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return none, err
	}
	dir, err := adminDir()
	if err != nil {
		return none, err
	}
	unlock, err := dir.Lock()
	if err != nil {
		return none, err
	}
	defer unlock()
	// Never overwrite an admin key that might control a network. Reuse one
	// from an interrupted create only if the server says it is unclaimed.
	var old adminState
	if err := dir.Load(adminFile, &old); err == nil {
		if old.Sealed != nil || len(old.Seed) != ed25519.SeedSize || old.ServerKey != l.Servers[0].Key {
			return none, fmt.Errorf("%s already holds an admin key; set KNOCK_ADMIN_DIR to manage another network", dir)
		}
		// The same server under another address: the first try may have
		// failed because the address was wrong or its port was shut.
		if old.Server != l.Servers[0].Addr {
			old.Server = l.Servers[0].Addr
			if err := dir.Save(adminFile, old); err != nil {
				return none, err
			}
		}
		if _, err := open(ctx); err == nil {
			return none, errors.New("you have already created this network")
		} else if !errors.Is(err, errUnfinished) {
			return none, err
		}
		// The server says that nobody claimed it, so a kit from the
		// earlier try belongs to a network that was never made.
		if err := os.Remove(filepath.Join(string(dir), kitFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return none, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return none, err
	}
	key := trust.NewSigningKey()
	if old.Seed != nil {
		key = ed25519.NewKeyFromSeed(old.Seed)
	}
	// The second key is an owner from the first entry on, so it can do
	// everything the first can, also change the servers.
	var spare ed25519.PrivateKey
	var more []trust.Key
	if withKit {
		spare = trust.NewSigningKey()
		more = []trust.Key{trust.PublicKey(spare)}
	}
	log, err := trust.Create(key, name, prefix.Masked(), more...)
	if err != nil {
		return none, err
	}
	s := &session{adminState: adminState{Server: l.Servers[0].Addr, ServerKey: l.Servers[0].Key, Network: log.ID(), Seed: key.Seed()}, dir: dir, key: key, log: log}
	kit := ""
	if spare != nil {
		s.Recovery = more[0]
		// Before the claim: a network whose spare key was never written
		// down would have an owner nobody holds.
		if kit, err = writeKit(dir, link.Link{Kind: link.Recover, Servers: l.Servers, Network: log.ID(), Secret: trust.Key(spare.Seed())}, log.Name(), "founder-2", true); err != nil {
			return none, err
		}
	}
	if s.client, err = api.NewClient(key, l.Servers...); err != nil {
		return none, err
	}
	defer s.client.Close()
	// Save the key first: losing it after the claim would lose the network.
	if err := dir.Save(adminFile, s.adminState); err != nil {
		return none, err
	}
	if err := s.client.Claim(ctx, l.Secret, log.Since(0)[0]); err != nil {
		return none, err
	}
	if err := dir.Save(adminLog, log.Since(0)); err != nil {
		return none, err
	}
	return created{Name: log.Name(), Range: log.Prefix().String(), KeyFile: filepath.Join(string(dir), adminFile), Kit: kit}, nil
}

func invite(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	uses := fs.Int("uses", 1, "how many devices can use the link")
	expires := fs.Duration("expires", 24*time.Hour, "how long the link works")
	groupList := fs.String("groups", "none", "groups for devices that use the link")
	devices := fs.String("devices-expire", "never", "when its devices expire: 90d, 2027-01-10 or never")
	code := fs.Bool("qr", false, "also show the link as a QR code, for a phone to scan")
	return func([]string) error {
		groups, err := parseGroups(*groupList)
		if err != nil {
			return err
		}
		end, err := parseWhen(*devices)
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		l, until, err := s.invite(ctx, *uses, *expires, end, groups)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "On the device, run 'sudo knk join -' and paste this link:\n\n")
		fmt.Println(l)
		if *code {
			fmt.Fprintf(os.Stderr, "\nOr scan it with the knock app on a phone:\n\n")
			if err := printQR(os.Stderr, l.String()); err != nil {
				return err
			}
		}
		fmt.Fprintf(os.Stderr, "\nKeep it private. It enrolls %d device(s) without approval until %s.\n", *uses, until.Format("2 Jan 15:04"))
		if !end.IsZero() {
			fmt.Fprintf(os.Stderr, "They expire on %s unless you renew them with 'knk expire'.\n", end.Format("2 Jan 2006 15:04"))
		}
		return nil
	}
}

// parseWhen reads when a device expires: never, a time from now such as 90d or
// 12h, a day (the last one it works, in UTC) or an exact time.
func parseWhen(s string) (time.Time, error) {
	if s == "never" || s == "" {
		return time.Time{}, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if days, err := strconv.Atoi(n); err == nil && days > 0 && days <= 3650 {
			return time.Now().AddDate(0, 0, days), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return time.Now().Add(d), nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.AddDate(0, 0, 1), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%q is not a time; write 90d, 12h, 2027-01-10, 2027-01-10T15:00:00Z or never", s)
}

// expire sets when a device stops being a member, which also renews one.
func expire(ctx context.Context, _ *flag.FlagSet) func([]string) error {
	return func(args []string) error {
		when, err := parseWhen(args[1])
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		d, err := findDevice(s.log, args[0])
		if err != nil {
			return err
		}
		if err := s.setExpiry(ctx, d.Identity, when); err != nil {
			return err
		}
		if when.IsZero() {
			fmt.Printf("%s no longer expires.\n", d.Name)
		} else {
			fmt.Printf("%s expires on %s. Each device goes by its own clock.\n", d.Name, when.Format("2 Jan 2006 15:04"))
		}
		return nil
	}
}

func (s *session) setExpiry(ctx context.Context, id trust.Key, when time.Time) error {
	if !when.IsZero() && !when.After(time.Now()) {
		return errors.New("that time has passed; to cut a device off now, remove it")
	}
	return s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignSetExpiry(s.key, id, when) })
}

func (s *session) invite(ctx context.Context, uses int, last time.Duration, devicesExpire time.Time, groups []string) (link.Link, time.Time, error) {
	key := trust.NewSigningKey()
	until := time.Now().Add(last)
	i := trust.Invite{Key: trust.PublicKey(key), Uses: uses, Expires: until.Unix(), Groups: groups}
	if !devicesExpire.IsZero() {
		if !devicesExpire.After(until) {
			return link.Link{}, until, errors.New("devices must expire after the link itself stops working")
		}
		i.DevicesExpire = devicesExpire.Unix()
	}
	err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignInvite(s.key, i) })
	return s.link(link.Invite, trust.Key(key.Seed())), until, err
}

// share makes a link that lets one device from outside open some services on
// one device here, until a day that the link fixes.
func (s *session) share(ctx context.Context, to trust.Device, allow []trust.Access, until time.Time) (link.Link, time.Time, error) {
	key := trust.NewSigningKey()
	use := time.Now().Add(24 * time.Hour)
	if !until.After(use) {
		use = time.Now().Add(until.Sub(time.Now()) / 2)
	}
	g := &trust.Guest{To: to.Identity, Allow: allow}
	i := trust.Invite{Key: trust.PublicKey(key), Uses: 1, Expires: use.Unix(), DevicesExpire: until.Unix(), Guest: g}
	// The checks in the rules are tried in submit, on the guest that could come.
	err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignInvite(s.key, i) })
	return s.link(link.Invite, trust.Key(key.Seed())), use, err
}

func shareCommand(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	life := fs.String("for", "7d", "how long the guest may stay: 12h, 7d or a day such as 2027-01-10")
	return func(args []string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		to, err := findDevice(s.log, args[0])
		if err != nil {
			return err
		}
		var allow []trust.Access
		for _, w := range strings.Split(args[1], ",") {
			a, err := trust.ParseAccess(strings.TrimSpace(w))
			if err != nil {
				return err
			}
			allow = append(allow, a)
		}
		until, err := parseWhen(*life)
		if err != nil {
			return err
		}
		if until.IsZero() {
			return errors.New("a guest cannot stay for ever; say how long with --for")
		}
		l, use, err := s.share(ctx, to, allow, until)
		if err != nil {
			return err
		}
		fmt.Printf("Send this link to the person you are sharing %s with. It is a secret and works once, until %s:\n\n%s\n\n", to.Name, use.Format("2 Jan 15:04"), l)
		fmt.Printf("On their device they run 'sudo knk join <link>' and 'sudo knk up'.\nIt can open %s on %s until %s and nothing else. Nothing here can open anything on it.\nIt does see the names and addresses of the devices in this network.\n", args[1], to.Name, until.Format("2 Jan 2006 15:04"))
		return nil
	}
}

// guestOf names the device that a guest may open something on, or returns "".
func guestOf(l *trust.Log, g *trust.Guest) string {
	if g == nil {
		return ""
	}
	to, _ := l.Device(g.To)
	return to.Name
}

// guestText says what a guest may do, such as "tcp/22 on nas", or returns "".
func guestText(l *trust.Log, g *trust.Guest) string {
	if g == nil {
		return ""
	}
	var allow []string
	for _, a := range g.Allow {
		allow = append(allow, a.String())
	}
	to, ok := l.Device(g.To)
	if !ok {
		return "nothing: the device it was a guest of is gone"
	}
	return strings.Join(allow, ", ") + " on " + to.Name
}

func joinLink(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	code := fs.Bool("qr", false, "also show the link as a QR code, for a phone to scan")
	return func([]string) error {
		s, err := open(ctx)
		if err != nil {
			return err
		}
		l := s.link(link.Join, trust.Key{})
		fmt.Printf("sudo knk join %s\n", l)
		if *code {
			fmt.Fprintf(os.Stderr, "\nOr scan it with the knock app on a phone:\n\n")
			return printQR(os.Stderr, l.String())
		}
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
		fmt.Fprintln(w, "NAME\tCODE\tSIGNED IN AS\tTHEIR GROUPS THERE")
		offered := false
		for _, r := range reqs {
			j, err := trust.OpenJoin(r.Entry, s.Network)
			if err != nil {
				continue
			}
			p, err := who(ctx, v, s.log, r)
			owner, there := p.Email, "-"
			if err != nil {
				owner = "not verified: " + err.Error()
			} else if owner == "" {
				owner = "-"
			}
			if len(p.Groups) > 0 {
				there, offered = strings.Join(p.Groups, ","), true
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", j.Name, trust.JoinFingerprint(r.Entry), owner, there)
		}
		w.Flush()
		fmt.Println("\nApprove only if you can see the code on the device itself, or if you expect the person who signed in: knk approve <code>")
		if offered {
			fmt.Println("The provider's groups put a device in nothing. To use them, name them yourself: knk approve <code> --groups <groups>")
		}
		return nil
	}
}

func approve(ctx context.Context, fs *flag.FlagSet) func([]string) error {
	groupList := fs.String("groups", "none", "groups for the device")
	expires := fs.String("expires", "never", "when the device expires: 90d, 2027-01-10 or never")
	return func(args []string) error {
		groups, err := parseGroups(*groupList)
		if err != nil {
			return err
		}
		end, err := parseWhen(*expires)
		if err != nil {
			return err
		}
		s, err := open(ctx)
		if err != nil {
			return err
		}
		d, note, err := s.approve(ctx, args[0], groups, end)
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
func (s *session) approve(ctx context.Context, code string, groups []string, expires time.Time) (d trust.Device, note string, err error) {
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
		p, err := who(ctx, nil, s.log, r)
		if err != nil {
			p, note = oidc.Person{}, fmt.Sprintf("Its owner is not recorded, because the sign-in could not be verified: %v.", err)
		}
		d, err := s.admit(ctx, r.Entry, p.Email, groups, expires)
		return d, note, err
	}
	return none, "", errors.New("no waiting device shows that code; check it, and that the device is still waiting")
}

func (s *session) admit(ctx context.Context, r trust.Signed, owner string, groups []string, expires time.Time) (trust.Device, error) {
	if !expires.IsZero() && !expires.After(time.Now()) {
		return trust.Device{}, errors.New("the device would expire at once; choose a later time")
	}
	j, err := trust.OpenJoin(r, s.Network)
	if err != nil {
		return trust.Device{}, err
	}
	if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) {
		return l.SignOwnedDevice(s.key, r, owner, expires, groups...)
	}); err != nil {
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
		fmt.Fprintln(w, "NAME\tADDRESS\tOWNER\tGROUPS\tADDED\tEXPIRES")
		for _, d := range s.log.Devices() {
			expires := "never"
			if d.Expired(time.Now()) {
				expires = "EXPIRED " + d.Expires.Format("2006-01-02 15:04")
			} else if !d.Expires.IsZero() {
				expires = d.Expires.Format("2006-01-02 15:04")
			}
			groups := formatGroups(d.Groups)
			if d.Guest != nil {
				groups = "guest: " + guestText(s.log, d.Guest)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", d.Name, d.IP, cmp.Or(d.Owner, "-"), groups, d.Added.Format("2006-01-02 15:04"), expires)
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
			before := s.viewOf(s.log)
			if err := s.submit(ctx, func(l *trust.Log) (trust.Signed, error) { return l.SignRevokeDevice(s.key, d.Identity) }); err != nil {
				return err
			}
			fmt.Printf("Removed %s. Other devices drop it as soon as they receive this change.\n", d.Name)
			for _, r := range before.Routes {
				switch {
				case !r.Through(d.Identity):
				case len(r.Also) == 0:
					fmt.Printf("%s was reached through it and is removed too.\n", r.Name)
				default:
					fmt.Printf("%s was reached through it as well, and is still reached through the others.\n", r.Name)
				}
			}
			printLosses(before, s.viewOf(s.log))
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
