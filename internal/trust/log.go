package trust

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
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
	// DevicesExpire is when the devices it admits stop being members, in Unix
	// seconds, or 0 for never. Its holder cannot change that.
	DevicesExpire int64 `json:"devices_expire,omitempty"`
	// Guest makes the device it admits a guest of one other device.
	Guest *Guest `json:"guest,omitempty"`
}

// Guest is what a device from outside may do: open some services on one
// device. No rule applies to a guest, in either direction, so it can open
// nothing else and nothing in the network can open anything on it. A guest
// always expires.
type Guest struct {
	To    Key      `json:"to"`
	Allow []Access `json:"allow"`
}

// MaxGuestLife is the longest a guest can stay without being renewed. Devices
// hold a guest to it by their own clocks as well, since an entry's own time
// is the signer's word.
const MaxGuestLife = 366 * 24 * time.Hour

// checkGuest reports whether the admin with key k may make the invite i,
// which is for a guest.
func (l *Log) checkGuest(k Key, i Invite, now int64) error {
	g := i.Guest
	to, ok := l.devices[g.To]
	switch {
	case rank(l.admins[k].Role) < rank(needs(KindRules)):
		return errors.New("sharing a device adds a rule, which takes a manager or an owner")
	case l.NeedsTwo(KindRules):
		return errors.New("this network needs two admins to change what can be opened, so one admin cannot share a device; write a rule instead")
	case !ok || to.Guest != nil:
		return errors.New("the device to share does not exist")
	case i.Uses != 1 || len(i.Groups) > 0:
		return errors.New("an invite for a guest is for one device, in no group")
	case i.DevicesExpire == 0 || i.DevicesExpire > now+int64(MaxGuestLife/time.Second):
		return errors.New("a guest must expire, within a year")
	case len(g.Allow) < 1 || len(g.Allow) > maxPerRule:
		return fmt.Errorf("a guest needs 1 to %d services", maxPerRule)
	}
	return nil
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
	// Expires is when the device stops being a member, in Unix seconds, or 0.
	// Only an admin can set it here; an invite's devices take the invite's.
	Expires int64 `json:"expires,omitempty"`
}

// SetExpiry changes when a device stops being a member. Zero means never.
type SetExpiry struct {
	Device  Key   `json:"device"`
	Expires int64 `json:"expires"`
}

// SetGroups replaces the groups a device is in.
type SetGroups struct {
	Device Key      `json:"device"`
	Groups []string `json:"groups"`
}

// change is a body that one admin can make alone, or that one admin proposes
// and another approves if the network asks for two.
type change struct {
	RevokeDevice *Key       `json:"revoke_device,omitempty"`
	SetGroups    *SetGroups `json:"set_groups,omitempty"`
	Policy       *Policy    `json:"policy,omitempty"`
	SetRoute     *Route     `json:"set_route,omitempty"`
	RemoveRoute  *string    `json:"remove_route,omitempty"`
	SetDNS       *DNS       `json:"set_dns,omitempty"`
	RemoveDNS    *string    `json:"remove_dns,omitempty"`
	SetExpiry    *SetExpiry `json:"set_expiry,omitempty"`
	SetAdmin     *Admin     `json:"set_admin,omitempty"`
	RemoveAdmin  *Key       `json:"remove_admin,omitempty"`
	TwoPerson    *TwoPerson `json:"two_person,omitempty"`
	SetRelay     *SetRelay  `json:"set_relay,omitempty"`
}

func count(set ...bool) (n int) {
	for _, x := range set {
		if x {
			n++
		}
	}
	return
}

func (c *change) count() int {
	return count(c.RevokeDevice != nil, c.SetGroups != nil, c.Policy != nil, c.SetRoute != nil, c.RemoveRoute != nil, c.SetDNS != nil, c.RemoveDNS != nil, c.SetExpiry != nil, c.SetAdmin != nil, c.RemoveAdmin != nil, c.TwoPerson != nil, c.SetRelay != nil)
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
	SignIn       *SignIn    `json:"sign_in,omitempty"`
	Servers      *Servers   `json:"servers,omitempty"`
	// Propose holds a change that waits for another admin. Approve and Reject
	// name the entry that proposed it.
	Propose *change `json:"propose,omitempty"`
	Approve *Hash   `json:"approve,omitempty"`
	Reject  *Hash   `json:"reject,omitempty"`
	change
}

func (p *payload) bodies() int {
	return p.change.count() + count(p.Genesis != nil, p.Invite != nil, p.RevokeInvite != nil, p.Device != nil, p.SignIn != nil, p.Servers != nil, p.Propose != nil, p.Approve != nil, p.Reject != nil)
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
	// Expires is when the device stops being a member unless an admin renews
	// it. The zero time means never.
	Expires time.Time
	// Guest is set for a device from outside, and says all it may do.
	Guest *Guest
}

// Expired reports whether d is no longer a member at time t. The log cannot
// say so itself, because it holds no clock: everyone who uses a device from
// the log has to ask.
func (d Device) Expired(t time.Time) bool { return !d.Expires.IsZero() && !t.Before(d.Expires) }

func expiry(unix int64) (t time.Time) {
	if unix != 0 {
		t = time.Unix(unix, 0)
	}
	return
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
	relays       map[Key]bool // devices that may carry packets between others
	dns          map[string]DNS
	signIn       SignIn
	signInEntry  Signed
	servers      []Server
	serversEntry Signed
	wasServer    map[Key]string // address of every server ever listed
	seen         map[Key]bool   // every key ever enrolled, so none can return
	lastIP       netip.Addr
	everIP       map[netip.Addr]bool // every address a device ever had
	policy       *Policy             // nil until the first one, which means deny everything
	admins       map[Key]Admin
	wasAdmin     map[Key]bool // removed admin keys, which can never return
	twoPerson    []string     // kinds of change that need two admins
	pending      map[Hash]Proposal
}

// Load replays entries and checks that they belong to the network id.
func Load(id Hash, entries []Signed) (*Log, error) {
	l := &Log{id: id, invites: map[Key]*InviteState{}, devices: map[Key]Device{}, routes: map[string]Route{}, relays: map[Key]bool{}, dns: map[string]DNS{}, seen: map[Key]bool{}, everIP: map[netip.Addr]bool{}, wasServer: map[Key]string{}, admins: map[Key]Admin{}, wasAdmin: map[Key]bool{}, pending: map[Hash]Proposal{}}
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
		if p.Policy != nil || p.SetGroups != nil || p.Approve != nil {
			before(l, time.Unix(p.Time, 0))
		}
		if err := l.Append(e); err != nil {
			return err
		}
	}
	return nil
}

// Create starts a new network with admin as its only admin.
// More keys named here are owners from the start as well, such as one kept
// offline for when the first is lost.
func Create(admin ed25519.PrivateKey, name string, prefix netip.Prefix, more ...Key) (*Log, error) {
	return CreateAt(admin, name, prefix, time.Now(), more...)
}

// CreateAt is Create with an explicit creation time.
func CreateAt(admin ed25519.PrivateKey, name string, prefix netip.Prefix, at time.Time, more ...Key) (*Log, error) {
	pub := PublicKey(admin)
	e, err := sign(domainEntry, admin, payload{
		Time: at.Unix(), Signer: pub,
		Genesis: &Genesis{Name: name, Prefix: prefix, Admins: append([]Key{pub}, more...), Nonce: PublicKey(NewSigningKey())},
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
	if p.Policy == nil && (p.Propose == nil || p.Propose.Policy == nil) && len(e.Payload) > maxSmall {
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
	at := time.Unix(p.Time, 0)
	switch {
	case p.Genesis != nil:
		if err := l.checkGenesis(e, p); err != nil {
			return err
		}
		l.genesis = *p.Genesis
		for i, k := range l.genesis.Admins {
			name := "founder"
			if i > 0 {
				name = fmt.Sprintf("founder-%d", i+1)
			}
			l.admins[k] = Admin{Key: k, Name: name, Role: Owner}
		}
	case p.Invite != nil:
		i := *p.Invite
		if i.Key.IsZero() || l.invites[i.Key] != nil || l.everAdmin(i.Key) || l.seen[i.Key] {
			return errors.New("invite key is invalid or already used")
		}
		if i.Uses < 1 || i.Uses > 1000 || i.Expires <= p.Time {
			return errors.New("invite limits are invalid")
		}
		if err := checkGroups(i.Groups); err != nil {
			return err
		}
		if err := l.mayEnroll(p.Signer, i.Groups); err != nil {
			return err
		}
		if i.Guest != nil {
			if err := l.checkGuest(p.Signer, i, p.Time); err != nil {
				return err
			}
		}
		if i.DevicesExpire != 0 && i.DevicesExpire <= i.Expires {
			return errors.New("devices must expire after the invite does")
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
	case p.SignIn != nil:
		if l.admins[p.Signer].Role != Owner {
			return errors.New("only an owner can change how people sign in")
		}
		if err := p.SignIn.check(); err != nil {
			return err
		}
		l.signIn, l.signInEntry = *p.SignIn, e
	case p.Servers != nil:
		// Servers check this list before they have the log, with nothing but
		// the first entry to go by. So only a key named there can sign it.
		if l.admins[p.Signer].Role != Owner || !l.Founding(p.Signer) {
			return errors.New("only an owner key from when the network was created can change the servers")
		}
		if err := CheckServers(p.Servers.List); err != nil {
			return err
		}
		l.servers, l.serversEntry = p.Servers.List, e
		for _, s := range l.servers {
			l.wasServer[s.Key] = s.Addr
		}
	case p.Propose != nil:
		if p.Propose.count() != 1 {
			return errors.New("a proposal must hold exactly one change")
		}
		if err := l.may(p.Signer, p.Propose); err != nil {
			return err
		}
		if len(l.pending) >= maxPending {
			return errors.New("too many changes are waiting; approve or reject some first")
		}
		id := EntryHash(e)
		l.pending[id] = Proposal{ID: id, By: p.Signer, At: at, change: *p.Propose}
	case p.Approve != nil:
		w, ok := l.pending[*p.Approve]
		switch {
		case !ok:
			return errors.New("no such proposal; it may have been approved, rejected or withdrawn")
		case w.By == p.Signer:
			return errors.New("a proposal needs a second admin, not the one who made it")
		case w.Expired(at):
			return errors.New("the proposal is too old; propose it again")
		}
		// Both must hold the right now, not only when it was proposed.
		if err := errors.Join(l.may(w.By, &w.change), l.may(p.Signer, &w.change)); err != nil {
			return err
		}
		if err := l.apply(&w.change, p.Time); err != nil {
			return err
		}
		delete(l.pending, w.ID)
	case p.Reject != nil:
		w, ok := l.pending[*p.Reject]
		if !ok {
			return errors.New("no such proposal; it may have been approved, rejected or withdrawn")
		}
		if w.By != p.Signer {
			if err := l.may(p.Signer, &w.change); err != nil {
				return err
			}
		}
		delete(l.pending, w.ID)
	default:
		if l.NeedsTwo(l.kindOf(&p.change)) {
			return fmt.Errorf("this network needs two admins to change %s: one proposes, another approves", l.kindOf(&p.change))
		}
		if err := l.may(p.Signer, &p.change); err != nil {
			return err
		}
		if err := l.apply(&p.change, p.Time); err != nil {
			return err
		}
	}
	l.entries = append(l.entries, e)
	l.head = EntryHash(e)
	l.hashes = append(l.hashes, l.head)
	l.time = p.Time
	return nil
}

// apply makes a change that its signers were allowed to make. Each case
// validates fully before changing any state.
func (l *Log) apply(c *change, now int64) error {
	switch {
	case c.RevokeDevice != nil:
		if _, ok := l.devices[*c.RevokeDevice]; !ok {
			return errors.New("no such device")
		}
		delete(l.devices, *c.RevokeDevice)
		delete(l.relays, *c.RevokeDevice)
		// A network goes with the last device that leads to it. While
		// another does, that one moves up.
		for name, r := range l.routes {
			if !r.Through(*c.RevokeDevice) {
				continue
			}
			if left, ok := r.without(*c.RevokeDevice); ok {
				l.routes[name] = left
			} else {
				delete(l.routes, name)
			}
		}
	case c.SetGroups != nil:
		d, ok := l.devices[c.SetGroups.Device]
		if !ok {
			return errors.New("no such device")
		}
		if err := checkGroups(c.SetGroups.Groups); err != nil {
			return err
		}
		if d.Guest != nil && len(c.SetGroups.Groups) > 0 {
			return errors.New("a guest cannot be in a group: no rule applies to it")
		}
		d.Groups = c.SetGroups.Groups
		l.devices[d.Identity] = d
	case c.SetExpiry != nil:
		d, ok := l.devices[c.SetExpiry.Device]
		if !ok {
			return errors.New("no such device")
		}
		// A time in the past would say that a device was expired before anyone
		// signed that. Remove the device instead.
		if x := c.SetExpiry.Expires; x != 0 && x <= now {
			return errors.New("expiry must be later than the entry itself")
		}
		if x := c.SetExpiry.Expires; d.Guest != nil && (x == 0 || x > now+int64(MaxGuestLife/time.Second)) {
			return errors.New("a guest must expire, within a year")
		}
		d.Expires = expiry(c.SetExpiry.Expires)
		l.devices[d.Identity] = d
	case c.SetRoute != nil:
		if err := l.checkRoute(*c.SetRoute); err != nil {
			return err
		}
		for _, name := range l.MovesWith(c.SetRoute.Name) {
			o := l.routes[name]
			o.Via, o.Also = c.SetRoute.Via, slices.Clone(c.SetRoute.Also)
			l.routes[name] = o
		}
		l.routes[c.SetRoute.Name] = *c.SetRoute
	case c.RemoveRoute != nil:
		if _, ok := l.routes[*c.RemoveRoute]; !ok {
			return errors.New("no such route")
		}
		delete(l.routes, *c.RemoveRoute)
	case c.SetDNS != nil:
		if err := l.checkDNS(*c.SetDNS); err != nil {
			return err
		}
		l.dns[c.SetDNS.Domain] = *c.SetDNS
	case c.RemoveDNS != nil:
		if _, ok := l.dns[*c.RemoveDNS]; !ok {
			return errors.New("no DNS servers are set for that domain")
		}
		delete(l.dns, *c.RemoveDNS)
	case c.Policy != nil:
		if err := c.Policy.Check(); err != nil {
			return err
		}
		l.policy = c.Policy
	case c.SetAdmin != nil:
		return l.setAdmin(*c.SetAdmin)
	case c.RemoveAdmin != nil:
		return l.removeAdmin(*c.RemoveAdmin)
	case c.TwoPerson != nil:
		return l.setTwoPerson(c.TwoPerson.Kinds)
	case c.SetRelay != nil:
		if err := l.checkRelay(*c.SetRelay); err != nil {
			return err
		}
		if c.SetRelay.On {
			l.relays[c.SetRelay.Device] = true
		} else {
			delete(l.relays, c.SetRelay.Device)
		}
	}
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
		if err := l.mayEnroll(p.Signer, p.Device.Groups); err != nil {
			return err
		}
	case invite == nil:
		return errors.New("signer is neither an admin nor an invite")
	case !invite.Live(time.Unix(p.Time, 0)):
		return errors.New("invite is expired, used up or revoked")
	case invite.Guest != nil && l.NeedsTwo(KindRules):
		// The invite is from before two admins were needed for this.
		return errors.New("this network now needs two admins to change what can be opened, so this invite for a guest no longer works")
	}
	r, err := OpenJoin(p.Device.Request, l.id)
	if err != nil {
		return err
	}
	if l.seen[r.Identity] || l.seen[r.WireGuard] || l.invites[r.Identity] != nil || l.everAdmin(r.Identity) || l.everAdmin(r.WireGuard) || r.Identity == r.WireGuard {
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
	expires := p.Device.Expires
	if expires != 0 && (invite != nil || expires <= p.Time) {
		return errors.New("invalid expiry")
	}
	var guest *Guest
	if invite != nil {
		if len(groups) > 0 {
			return errors.New("an invite cannot choose groups")
		}
		groups, expires, guest = invite.Groups, invite.DevicesExpire, invite.Guest
		invite.Used++
	}
	l.seen[r.Identity], l.seen[r.WireGuard] = true, true
	l.lastIP = ip
	l.everIP[ip] = true
	l.devices[r.Identity] = Device{Identity: r.Identity, WireGuard: r.WireGuard, Name: r.Name, IP: ip, Added: time.Unix(p.Time, 0), Groups: groups, Owner: owner, Expires: expiry(expires), Guest: guest}
	return nil
}

func (l *Log) usableIP(ip netip.Addr) bool {
	// The first and last addresses are the network and broadcast addresses.
	return l.genesis.Prefix.Contains(ip) && l.genesis.Prefix.Contains(ip.Next()) && ip != l.genesis.Prefix.Addr()
}

// freeIP chooses the address for a new device. One that a device had before
// is not given to another while any is left that nobody ever had: firewalls,
// allow lists and logs outside this program know a device by its address,
// and would take the new one for the old. Only when every address has been
// used once do they come round again, the newest last.
func (l *Log) freeIP() (netip.Addr, error) {
	taken := map[netip.Addr]bool{}
	for _, d := range l.devices {
		taken[d.IP] = true
	}
	first := l.genesis.Prefix.Addr().Next()
	for _, fresh := range []bool{true, false} {
		for _, start := range []netip.Addr{l.lastIP, first} {
			for ip := start; ip.IsValid() && l.usableIP(ip); ip = ip.Next() {
				if !taken[ip] && ip != l.lastIP && !(fresh && l.everIP[ip]) {
					return ip, nil
				}
			}
		}
	}
	if l.usableIP(l.lastIP) && !taken[l.lastIP] {
		return l.lastIP, nil
	}
	return netip.Addr{}, errors.New("no free addresses")
}

// signNext signs p as the next entry. If the network needs two admins for it,
// what is signed is a proposal instead: Proposed tells the two apart.
func (l *Log) signNext(priv ed25519.PrivateKey, p payload) (Signed, error) {
	if p.change.count() == 1 && l.NeedsTwo(l.kindOf(&p.change)) {
		c := p.change
		p = payload{Propose: &c}
	}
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
	return l.signNext(admin, payload{change: change{RevokeDevice: &k}})
}

func (l *Log) SignSetGroups(admin ed25519.PrivateKey, k Key, groups []string) (Signed, error) {
	return l.signNext(admin, payload{change: change{SetGroups: &SetGroups{Device: k, Groups: groups}}})
}

func (l *Log) SignPolicy(admin ed25519.PrivateKey, p Policy) (Signed, error) {
	return l.signNext(admin, payload{change: change{Policy: &p}})
}

func (l *Log) SignSetRoute(admin ed25519.PrivateKey, r Route) (Signed, error) {
	return l.signNext(admin, payload{change: change{SetRoute: &r}})
}

// SignSetDNS names the DNS servers for a domain, replacing any it had.
func (l *Log) SignSetDNS(admin ed25519.PrivateKey, d DNS) (Signed, error) {
	return l.signNext(admin, payload{change: change{SetDNS: &d}})
}

func (l *Log) SignRemoveDNS(admin ed25519.PrivateKey, domain string) (Signed, error) {
	return l.signNext(admin, payload{change: change{RemoveDNS: &domain}})
}

func (l *Log) SignRemoveRoute(admin ed25519.PrivateKey, name string) (Signed, error) {
	return l.signNext(admin, payload{change: change{RemoveRoute: &name}})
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

// SignOwnedDevice is SignDevice for a device whose owner an admin has verified,
// and which may expire.
func (l *Log) SignOwnedDevice(admin ed25519.PrivateKey, req Signed, owner string, expires time.Time, groups ...string) (Signed, error) {
	ip, err := l.freeIP()
	if err != nil {
		return Signed{}, err
	}
	d := &AddDevice{Request: req, IP: ip, Groups: groups, Owner: owner}
	if !expires.IsZero() {
		d.Expires = expires.Unix()
	}
	return l.signNext(admin, payload{Device: d})
}

// SignSetExpiry changes when a device expires. The zero time means never.
func (l *Log) SignSetExpiry(admin ed25519.PrivateKey, k Key, expires time.Time) (Signed, error) {
	s := SetExpiry{Device: k}
	if !expires.IsZero() {
		s.Expires = expires.Unix()
	}
	return l.signNext(admin, payload{change: change{SetExpiry: &s}})
}

// Passed reports whether a device expired or a rule ended after from and no
// later than to, so that what is enforced has to be worked out again.
func (l *Log) Passed(from, to time.Time) bool {
	in := func(t time.Time) bool { return !t.IsZero() && t.After(from) && !t.After(to) }
	for _, d := range l.devices {
		if in(d.Expires) {
			return true
		}
	}
	if l.policy != nil {
		for _, r := range l.policy.Rules {
			if in(expiry(r.Until)) {
				return true
			}
		}
	}
	return false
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

// SameChange reports whether a and b say the same in the same place of the
// log. Only the time at which they were signed may differ.
func SameChange(a, b Signed) bool {
	var p, q payload
	if decodeStrict(a.Payload, &p) != nil || decodeStrict(b.Payload, &q) != nil {
		return false
	}
	p.Time, q.Time = 0, 0
	x, xerr := json.Marshal(p)
	y, yerr := json.Marshal(q)
	return xerr == nil && yerr == nil && bytes.Equal(x, y)
}

// Fate is what became of an entry that was signed to extend this log.
type Fate int

const (
	Open  Fate = iota // nothing is in its place yet, so it can still be made
	Made              // it is in the log
	Lost              // something else took its place
	Apart             // it belongs to a history that this log does not hold
)

// FateOf says what became of e.
func (l *Log) FateOf(e Signed) Fate {
	seq, _ := Peek(e)
	switch {
	case l.Contains(EntryHash(e)):
		return Made
	case l.Precheck(e) == nil:
		return Open
	case seq < uint64(len(l.entries)):
		return Lost
	}
	return Apart
}

func (l *Log) ID() Hash             { return l.id }
func (l *Log) Len() int             { return len(l.entries) }
func (l *Log) Name() string         { return l.genesis.Name }
func (l *Log) Prefix() netip.Prefix { return l.genesis.Prefix }
func (l *Log) IsAdmin(k Key) bool   { _, ok := l.admins[k]; return ok }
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
	// Two made in the same second keep one order, so that a list of them
	// does not change places each time it is read.
	slices.SortFunc(out, func(a, b InviteState) int {
		return cmp.Or(cmp.Compare(a.Expires, b.Expires), bytes.Compare(a.Key[:], b.Key[:]))
	})
	return out
}
