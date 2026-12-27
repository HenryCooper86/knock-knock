package trust

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Genesis creates a network.
type Genesis struct {
	Name   string       `json:"name"`
	Prefix netip.Prefix `json:"prefix"`
	Admins []Key        `json:"admins"`
	// Nonce makes the network ID unique even if everything else matches.
	Nonce Key `json:"nonce"`
}

// Invite authorizes holders of an invite key to add devices.
type Invite struct {
	Key     Key   `json:"key"`
	Expires int64 `json:"expires"` // Unix seconds
	Uses    int   `json:"uses"`
	// Groups are given to every device that uses the invite.
	Groups []string `json:"groups,omitempty"`
}

// AddDevice admits a device at a fixed overlay address.
type AddDevice struct {
	Request Signed     `json:"request"`
	IP      netip.Addr `json:"ip"`
	// Groups may be set only by an admin. An invite's groups come from the
	// invite itself, so its holder cannot choose them.
	Groups []string `json:"groups,omitempty"`
	// Owner is the email address the admin's computer verified, if any.
	Owner string `json:"owner,omitempty"`
}

// SetGroups replaces the groups a device is in.
type SetGroups struct {
	Device Key      `json:"device"`
	Groups []string `json:"groups"`
}

// payload is the signed content of an entry. Exactly one body must be set.
type payload struct {
	Seq    uint64 `json:"seq"`
	Prev   Hash   `json:"prev"`
	Time   int64  `json:"time"` // Unix seconds
	Signer Key    `json:"signer"`

	Genesis      *Genesis   `json:"genesis,omitempty"`
	Invite       *Invite    `json:"invite,omitempty"`
	RevokeInvite *Key       `json:"revoke_invite,omitempty"`
	Device       *AddDevice `json:"device,omitempty"`
	RevokeDevice *Key       `json:"revoke_device,omitempty"`
	SetGroups    *SetGroups `json:"set_groups,omitempty"`
	Policy       *Policy    `json:"policy,omitempty"`
	SetRoute     *Route     `json:"set_route,omitempty"`
	RemoveRoute  *string    `json:"remove_route,omitempty"`
	SignIn       *SignIn    `json:"sign_in,omitempty"`
	Servers      *Servers   `json:"servers,omitempty"`
}

func (p *payload) bodies() (n int) {
	for _, set := range []bool{p.Genesis != nil, p.Invite != nil, p.RevokeInvite != nil, p.Device != nil, p.RevokeDevice != nil, p.SetGroups != nil, p.Policy != nil, p.SetRoute != nil, p.RemoveRoute != nil, p.SignIn != nil, p.Servers != nil} {
		if set {
			n++
		}
	}
	return
}

// Device is an enrolled device.
type Device struct {
	Identity  Key
	WireGuard Key
	Name      string
	IP        netip.Addr
	Added     time.Time
	Groups    []string
	Owner     string // verified email address, or empty
}

// InviteState is an invite plus how much of it has been used.
type InviteState struct {
	Invite
	Used    int
	Revoked bool
}

// Live reports whether the invite can still admit a device at time t.
func (i InviteState) Live(t time.Time) bool {
	return !i.Revoked && i.Used < i.Uses && t.Unix() < i.Expires
}

// ErrConflict means the entry does not extend the current head: usually another
// admin or device got there first, and the caller should sign again.
var ErrConflict = errors.New("entry does not extend the log")

// Log is a verified log and the state it defines. It is not safe for concurrent use.
type Log struct {
	entries      []Signed
	hashes       []Hash
	id           Hash
	head         Hash
	time         int64
	genesis      Genesis
	invites      map[Key]*InviteState
	devices      map[Key]Device
	routes       map[string]Route
	signIn       SignIn
	signInEntry  Signed
	servers      []Server
	serversEntry Signed
	wasServer    map[Key]string // address of every server ever listed
	seen         map[Key]bool   // every key ever enrolled, so none can return
	lastIP       netip.Addr
	policy       *Policy // nil until the first one, which means deny everything
}

// Load replays entries and checks that they belong to the network id.
func Load(id Hash, entries []Signed) (*Log, error) {
	l := &Log{id: id, invites: map[Key]*InviteState{}, devices: map[Key]Device{}, routes: map[string]Route{}, seen: map[Key]bool{}, wasServer: map[Key]string{}}
	if len(entries) == 0 {
		return nil, errors.New("log is empty")
	}
	for _, e := range entries {
		if err := l.Append(e); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Walk replays entries, calling before with the state in force just before each
// change to who may access what.
func Walk(id Hash, entries []Signed, before func(l *Log, changed time.Time)) error {
	if len(entries) == 0 {
		return nil
	}
	l, err := Load(id, entries[:1])
	if err != nil {
		return err
	}
	for _, e := range entries[1:] {
		var p payload
		if err := decodeStrict(e.Payload, &p); err != nil {
			return err
		}
		if p.Policy != nil || p.SetGroups != nil {
			before(l, time.Unix(p.Time, 0))
		}
		if err := l.Append(e); err != nil {
			return err
		}
	}
	return nil
}

// Create starts a new network with admin as its only admin.
func Create(admin ed25519.PrivateKey, name string, prefix netip.Prefix) (*Log, error) {
	return CreateAt(admin, name, prefix, time.Now())
}

// CreateAt is Create with an explicit creation time.
func CreateAt(admin ed25519.PrivateKey, name string, prefix netip.Prefix, at time.Time) (*Log, error) {
	pub := PublicKey(admin)
	e, err := sign(domainEntry, admin, payload{
		Time: at.Unix(), Signer: pub,
		Genesis: &Genesis{Name: name, Prefix: prefix, Admins: []Key{pub}, Nonce: PublicKey(NewSigningKey())},
	})
	if err != nil {
		return nil, err
	}
	return Load(EntryHash(e), []Signed{e})
}

// EntryHash identifies an entry. The hash of the first entry is the network ID.
func EntryHash(e Signed) Hash { return hashPayload(e.Payload) }

// Precheck reports a problem with e that is quick to find. Append finds all.
func (l *Log) Precheck(e Signed) error {
	var p payload
	if err := decodeStrict(e.Payload, &p); err != nil {
		return err
	}
	if p.Seq != uint64(len(l.entries)) || p.Prev != l.head {
		return ErrConflict
	}
	return e.verify(domainEntry, p.Signer)
}

// Append verifies e and applies it. On error the log is unchanged.
func (l *Log) Append(e Signed) error {
	if err := l.append(e); err != nil {
		return fmt.Errorf("entry %d: %w", len(l.entries), err)
	}
	return nil
}

func (l *Log) append(e Signed) error {
	var p payload
	if err := decodeStrict(e.Payload, &p); err != nil {
		if l.newer(e) {
			return ErrNewer
		}
		return err
	}
	// Devices sign their own entries with an invite, so they must not be able
	// to bloat a log that everyone keeps forever.
	if p.Policy == nil && len(e.Payload) > maxSmall {
		return errors.New("is too large")
	}
	if p.Seq != uint64(len(l.entries)) || p.Prev != l.head {
		return ErrConflict
	}
	if p.bodies() != 1 {
		return errors.New("must have exactly one body")
	}
	if err := e.verify(domainEntry, p.Signer); err != nil {
		return err
	}
	if p.Time < l.time {
		return errors.New("is older than the previous entry")
	}

	// Each case validates fully before changing any state.
	if (p.Seq == 0) != (p.Genesis != nil) {
		return errors.New("genesis must be the first entry, and only the first")
	}
	if p.Device == nil && p.Genesis == nil && !l.IsAdmin(p.Signer) {
		return errors.New("signer is not an admin")
	}
	switch {
	case p.Genesis != nil:
		if err := l.checkGenesis(e, p); err != nil {
			return err
		}
		l.genesis = *p.Genesis
	case p.Invite != nil:
		i := *p.Invite
		if i.Key.IsZero() || l.invites[i.Key] != nil || l.IsAdmin(i.Key) || l.seen[i.Key] {
			return errors.New("invite key is invalid or already used")
		}
		if i.Uses < 1 || i.Uses > 1000 || i.Expires <= p.Time {
			return errors.New("invite limits are invalid")
		}
		if err := checkGroups(i.Groups); err != nil {
			return err
		}
		l.invites[i.Key] = &InviteState{Invite: i}
	case p.RevokeInvite != nil:
		i := l.invites[*p.RevokeInvite]
		if i == nil || i.Revoked {
			return errors.New("no such invite")
		}
		i.Revoked = true
	case p.Device != nil:
		if err := l.addDevice(p); err != nil {
			return err
		}
	case p.RevokeDevice != nil:
		if _, ok := l.devices[*p.RevokeDevice]; !ok {
			return errors.New("no such device")
		}
		delete(l.devices, *p.RevokeDevice)
		maps.DeleteFunc(l.routes, func(_ string, r Route) bool { return r.Via == *p.RevokeDevice })
	case p.SetGroups != nil:
		d, ok := l.devices[p.SetGroups.Device]
		if !ok {
			return errors.New("no such device")
		}
		if err := checkGroups(p.SetGroups.Groups); err != nil {
			return err
		}
		d.Groups = p.SetGroups.Groups
		l.devices[d.Identity] = d
	case p.SetRoute != nil:
		if err := l.checkRoute(*p.SetRoute); err != nil {
			return err
		}
		l.routes[p.SetRoute.Name] = *p.SetRoute
	case p.RemoveRoute != nil:
		if _, ok := l.routes[*p.RemoveRoute]; !ok {
			return errors.New("no such route")
		}
		delete(l.routes, *p.RemoveRoute)
	case p.SignIn != nil:
		if err := p.SignIn.check(); err != nil {
			return err
		}
		l.signIn, l.signInEntry = *p.SignIn, e
	case p.Servers != nil:
		if err := CheckServers(p.Servers.List); err != nil {
			return err
		}
		l.servers, l.serversEntry = p.Servers.List, e
		for _, s := range l.servers {
			l.wasServer[s.Key] = s.Addr
		}
	case p.Policy != nil:
		if err := p.Policy.Check(); err != nil {
			return err
		}
		l.policy = p.Policy
	}
	l.entries = append(l.entries, e)
	l.head = EntryHash(e)
	l.hashes = append(l.hashes, l.head)
	l.time = p.Time
	return nil
}

func (l *Log) checkGenesis(e Signed, p payload) error {
	g := p.Genesis
	switch {
	case EntryHash(e) != l.id:
		return errors.New("genesis does not match the network ID")
	case !ValidName(g.Name):
		return errors.New("invalid network name")
	case !g.Prefix.IsValid() || !g.Prefix.Addr().Is4() || g.Prefix != g.Prefix.Masked() || g.Prefix.Bits() < 8 || g.Prefix.Bits() > 29:
		return errors.New("address range must be an IPv4 network between /8 and /29")
	case len(g.Admins) == 0 || slices.ContainsFunc(g.Admins, Key.IsZero):
		return errors.New("needs an admin key")
	case !slices.Contains(g.Admins, p.Signer):
		return errors.New("genesis signer is not an admin")
	}
	return nil
}

func (l *Log) addDevice(p payload) error {
	invite := l.invites[p.Signer]
	switch {
	case l.IsAdmin(p.Signer):
		invite = nil
	case invite == nil:
		return errors.New("signer is neither an admin nor an invite")
	case !invite.Live(time.Unix(p.Time, 0)):
		return errors.New("invite is expired, used up or revoked")
	}
	r, err := OpenJoin(p.Device.Request, l.id)
	if err != nil {
		return err
	}
	if l.seen[r.Identity] || l.seen[r.WireGuard] || l.invites[r.Identity] != nil || l.IsAdmin(r.Identity) || r.Identity == r.WireGuard {
		return errors.New("device key has been used before")
	}
	ip := p.Device.IP
	if !l.usableIP(ip) {
		return errors.New("address is outside the network range")
	}
	for _, d := range l.devices {
		if d.IP == ip {
			return fmt.Errorf("address %s is taken", ip)
		}
		if d.Name == r.Name {
			return fmt.Errorf("name %q is taken", r.Name)
		}
	}
	groups := p.Device.Groups
	if err := checkGroups(groups); err != nil {
		return err
	}
	if _, ok := l.routes[r.Name]; ok {
		return fmt.Errorf("name %q is taken by a route", r.Name)
	}
	owner := p.Device.Owner
	if owner != "" && (invite != nil || !ValidOwner(owner)) {
		return errors.New("invalid owner")
	}
	if invite != nil {
		if len(groups) > 0 {
			return errors.New("an invite cannot choose groups")
		}
		groups = invite.Groups
		invite.Used++
	}
	l.seen[r.Identity], l.seen[r.WireGuard] = true, true
	l.lastIP = ip
	l.devices[r.Identity] = Device{Identity: r.Identity, WireGuard: r.WireGuard, Name: r.Name, IP: ip, Added: time.Unix(p.Time, 0), Groups: groups, Owner: owner}
	return nil
}

func (l *Log) usableIP(ip netip.Addr) bool {
	// The first and last addresses are the network and broadcast addresses.
	return l.genesis.Prefix.Contains(ip) && l.genesis.Prefix.Contains(ip.Next()) && ip != l.genesis.Prefix.Addr()
}

func (l *Log) freeIP() (netip.Addr, error) {
	taken := map[netip.Addr]bool{}
	for _, d := range l.devices {
		taken[d.IP] = true
	}
	first := l.genesis.Prefix.Addr().Next()
	// Continue after the newest address so a removed device's IP is not reused soon.
	for _, start := range []netip.Addr{l.lastIP, first} {
		for ip := start; ip.IsValid() && l.usableIP(ip); ip = ip.Next() {
			if !taken[ip] && ip != l.lastIP {
				return ip, nil
			}
		}
	}
	if l.usableIP(l.lastIP) && !taken[l.lastIP] {
		return l.lastIP, nil
	}
	return netip.Addr{}, errors.New("no free addresses")
}

func (l *Log) signNext(priv ed25519.PrivateKey, p payload) (Signed, error) {
	p.Seq, p.Prev, p.Signer = uint64(len(l.entries)), l.head, PublicKey(priv)
	// A small clock difference between signers must not make the log go backwards.
	p.Time = max(time.Now().Unix(), l.time)
	return sign(domainEntry, priv, p)
}

// The Sign methods build the next entry without appending it.

func (l *Log) SignInvite(admin ed25519.PrivateKey, i Invite) (Signed, error) {
	return l.signNext(admin, payload{Invite: &i})
}

func (l *Log) SignRevokeInvite(admin ed25519.PrivateKey, k Key) (Signed, error) {
	return l.signNext(admin, payload{RevokeInvite: &k})
}

func (l *Log) SignRevokeDevice(admin ed25519.PrivateKey, k Key) (Signed, error) {
	return l.signNext(admin, payload{RevokeDevice: &k})
}

func (l *Log) SignSetGroups(admin ed25519.PrivateKey, k Key, groups []string) (Signed, error) {
	return l.signNext(admin, payload{SetGroups: &SetGroups{Device: k, Groups: groups}})
}

func (l *Log) SignPolicy(admin ed25519.PrivateKey, p Policy) (Signed, error) {
	return l.signNext(admin, payload{Policy: &p})
}

func (l *Log) SignSetRoute(admin ed25519.PrivateKey, r Route) (Signed, error) {
	return l.signNext(admin, payload{SetRoute: &r})
}

func (l *Log) SignRemoveRoute(admin ed25519.PrivateKey, name string) (Signed, error) {
	return l.signNext(admin, payload{RemoveRoute: &name})
}

// SignDevice admits the device in req using an admin or invite key. Only an
// admin can pass groups.
func (l *Log) SignDevice(by ed25519.PrivateKey, req Signed, groups ...string) (Signed, error) {
	ip, err := l.freeIP()
	if err != nil {
		return Signed{}, err
	}
	return l.signNext(by, payload{Device: &AddDevice{Request: req, IP: ip, Groups: groups}})
}

// SignOwnedDevice is SignDevice for a device whose owner an admin has verified.
func (l *Log) SignOwnedDevice(admin ed25519.PrivateKey, req Signed, owner string, groups ...string) (Signed, error) {
	ip, err := l.freeIP()
	if err != nil {
		return Signed{}, err
	}
	return l.signNext(admin, payload{Device: &AddDevice{Request: req, IP: ip, Groups: groups, Owner: owner}})
}

// SignSignIn sets the identity provider. An empty one turns signing in off.
func (l *Log) SignSignIn(admin ed25519.PrivateKey, s SignIn) (Signed, error) {
	return l.signNext(admin, payload{SignIn: &s})
}

// EntrySigner returns who claims to have signed e and when. It does not verify.
func EntrySigner(e Signed) (Key, time.Time, error) {
	var p payload
	err := decodeStrict(e.Payload, &p)
	return p.Signer, time.Unix(p.Time, 0), err
}

func (l *Log) ID() Hash             { return l.id }
func (l *Log) Len() int             { return len(l.entries) }
func (l *Log) Name() string         { return l.genesis.Name }
func (l *Log) Prefix() netip.Prefix { return l.genesis.Prefix }
func (l *Log) IsAdmin(k Key) bool   { return slices.Contains(l.genesis.Admins, k) }
func (l *Log) Since(n int) []Signed { return slices.Clone(l.entries[n:]) }

// Conflicts reports whether a log of n entries ending in head cannot be the same
// history as this one. It is false when n is beyond what this log can check.
func (l *Log) Conflicts(n uint64, head Hash) bool {
	return n == 0 || (n <= uint64(len(l.hashes)) && l.hashes[n-1] != head)
}

// Policy returns the current policy. Nil means nothing is allowed.
func (l *Log) Policy() *Policy { return l.policy }

// Head is the hash of the newest entry.
func (l *Log) Head() Hash { return l.head }

// Device returns the current device with the given identity.
func (l *Log) Device(id Key) (Device, bool) { d, ok := l.devices[id]; return d, ok }

// Invite returns the invite with the given key.
func (l *Log) Invite(k Key) (InviteState, bool) {
	if i := l.invites[k]; i != nil {
		return *i, true
	}
	return InviteState{}, false
}

// Devices lists current devices by address.
func (l *Log) Devices() []Device {
	out := make([]Device, 0, len(l.devices))
	for _, d := range l.devices {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Device) int { return a.IP.Compare(b.IP) })
	return out
}

// Invites lists every invite, soonest expiry first.
func (l *Log) Invites() []InviteState {
	out := make([]InviteState, 0, len(l.invites))
	for _, i := range l.invites {
		out = append(out, *i)
	}
	slices.SortFunc(out, func(a, b InviteState) int { return int(a.Expires - b.Expires) })
	return out
}
