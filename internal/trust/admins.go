package trust

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What an admin key may sign. Every device checks this for every entry, so a
// key cannot do more than its role by talking to a willing server.
const (
	// Owner may sign anything, including who the other admins are.
	Owner = "owner"
	// Manager may sign everything about devices and access, but nothing about
	// admins, servers or signing in.
	Manager = "manager"
	// Enroller may add, renew and remove devices, and only into the groups it
	// was given. It cannot change what any group may reach.
	Enroller = "enroller"
)

// Admin is a key that may sign changes, and how much.
type Admin struct {
	Key  Key    `json:"key"`
	Name string `json:"name"`
	Role string `json:"role"`
	// Groups are the only ones an enroller may put devices in.
	Groups []string `json:"groups,omitempty"`
}

// Kinds of change that a network can require two admins for.
const (
	KindRules    = "rules"    // replacing the access rules
	KindGroups   = "groups"   // changing a device's groups
	KindNetworks = "networks" // networks behind devices, exits, DNS servers and relays
	KindDevices  = "devices"  // removing a device or changing when it expires
	KindAdmins   = "admins"   // admins, their roles, and this setting itself
)

// Kinds lists them in the order people read them.
var Kinds = []string{KindRules, KindGroups, KindNetworks, KindDevices, KindAdmins}

// TwoPerson lists the kinds of change that need two admins. An empty list
// turns the rule off.
type TwoPerson struct {
	Kinds []string `json:"kinds"`
}

// A proposal that nobody approves lapses, so that an old one cannot be
// approved long after everyone forgot what it was for.
const (
	proposalLife = 7 * 24 * time.Hour
	maxPending   = 50
	maxAdmins    = 50
)

// Proposal is a change one admin signed that waits for another.
type Proposal struct {
	ID Hash // of the entry that proposed it
	By Key
	At time.Time
	change
}

// Expired reports whether it is too late to approve p at time t.
func (p Proposal) Expired(t time.Time) bool { return t.After(p.At.Add(proposalLife)) }

// Kind says which kind of change p is.
func (p Proposal) Kind() string { return p.change.kind() }

func (c *change) kind() string {
	switch {
	case c.Policy != nil:
		return KindRules
	case c.SetGroups != nil:
		return KindGroups
	case c.SetRoute != nil, c.RemoveRoute != nil, c.SetDNS != nil, c.RemoveDNS != nil, c.SetRelay != nil:
		return KindNetworks
	case c.RevokeDevice != nil, c.SetExpiry != nil:
		return KindDevices
	}
	return KindAdmins
}

// needs is the least role that may sign a kind of change.
func needs(kind string) string {
	switch kind {
	case KindAdmins:
		return Owner
	case KindDevices:
		return Enroller
	}
	return Manager
}

func rank(role string) int { return slices.Index([]string{Enroller, Manager, Owner}, role) + 1 }

// may reports whether an admin key may sign c, alone or as one of two.
func (l *Log) may(k Key, c *change) error {
	a, ok := l.admins[k]
	if !ok {
		return errors.New("signer is not an admin")
	}
	if kind := l.kindOf(c); rank(a.Role) < rank(needs(kind)) {
		want := needs(kind)
		return fmt.Errorf("%s is %s %s, and changing %s takes %s %s", a.Name, article(a.Role), a.Role, kind, article(want), want)
	}
	return nil
}

// kindOf is the kind of c in this network. Letting a guest stay longer keeps
// a door open, so it counts as a change to the rules: an enroller may not, and
// where the rules need two admins, so does this.
func (l *Log) kindOf(c *change) string {
	if c.SetExpiry != nil && l.devices[c.SetExpiry.Device].Guest != nil {
		return KindRules
	}
	return c.kind()
}

func article(role string) string {
	if role == Manager {
		return "a"
	}
	return "an"
}

// mayEnroll reports whether an admin key may put new devices in these groups.
func (l *Log) mayEnroll(k Key, groups []string) error {
	a := l.admins[k]
	if a.Role != Enroller {
		return nil
	}
	for _, g := range groups {
		if !slices.Contains(a.Groups, g) {
			return fmt.Errorf("%s is an enroller and may not put devices in group %q", a.Name, g)
		}
	}
	return nil
}

// everAdmin reports whether k is or was an admin key.
func (l *Log) everAdmin(k Key) bool { return l.IsAdmin(k) || l.wasAdmin[k] }

// Founding reports whether k was named when the network was created.
func (l *Log) Founding(k Key) bool { return slices.Contains(l.genesis.Admins, k) }

// enough checks that admins could still run the network: an owner exists,
// and every kind that needs two admins has two who may sign it.
func enough(admins map[Key]Admin, kinds []string) error {
	can := func(role string) (n int) {
		for _, a := range admins {
			if rank(a.Role) >= rank(role) {
				n++
			}
		}
		return
	}
	if can(Owner) == 0 {
		return errors.New("the network must keep at least one owner")
	}
	for _, k := range kinds {
		if can(needs(k)) < 2 {
			return fmt.Errorf("changing %s needs two admins, and fewer than two could then sign it; add one first, or turn that off", k)
		}
	}
	return nil
}

func (l *Log) setAdmin(a Admin) error {
	old, exists := l.admins[a.Key]
	switch {
	case a.Key.IsZero() || l.wasAdmin[a.Key] || l.seen[a.Key] || l.invites[a.Key] != nil:
		return errors.New("that key was removed as an admin or belongs to a device or invite, so it cannot be an admin")
	case !ValidName(a.Name):
		return errors.New("an admin needs a name of lower-case letters, digits and hyphens")
	case rank(a.Role) == 0:
		return fmt.Errorf("role must be %s, %s or %s", Owner, Manager, Enroller)
	case a.Role != Enroller && len(a.Groups) > 0:
		return errors.New("only an enroller is limited to groups")
	case !exists && len(l.admins) >= maxAdmins:
		return errors.New("too many admins")
	}
	if err := checkGroups(a.Groups); err != nil {
		return err
	}
	for _, o := range l.admins {
		if o.Name == a.Name && o.Key != a.Key {
			return fmt.Errorf("an admin named %q exists already", a.Name)
		}
	}
	after := map[Key]Admin{a.Key: a}
	for k, o := range l.admins {
		if k != a.Key {
			after[k] = o
		}
	}
	if err := enough(after, l.twoPerson); err != nil {
		return err
	}
	// Someone who was demoted does not keep a say through an old proposal.
	if exists && rank(a.Role) < rank(old.Role) {
		l.dropProposals(a.Key)
	}
	l.admins[a.Key] = a
	return nil
}

func (l *Log) removeAdmin(k Key) error {
	if _, ok := l.admins[k]; !ok {
		return errors.New("no such admin")
	}
	after := map[Key]Admin{}
	for o, a := range l.admins {
		if o != k {
			after[o] = a
		}
	}
	if err := enough(after, l.twoPerson); err != nil {
		return err
	}
	delete(l.admins, k)
	l.wasAdmin[k] = true
	l.dropProposals(k)
	return nil
}

func (l *Log) dropProposals(by Key) {
	for id, p := range l.pending {
		if p.By == by {
			delete(l.pending, id)
		}
	}
}

func (l *Log) setTwoPerson(kinds []string) error {
	for i, k := range kinds {
		if !slices.Contains(Kinds, k) || slices.Contains(kinds[:i], k) {
			return fmt.Errorf("%q is not a kind of change, or is repeated; the kinds are %s", k, strings.Join(Kinds, ", "))
		}
	}
	if err := enough(l.admins, kinds); err != nil {
		return err
	}
	l.twoPerson = slices.Clone(kinds)
	return nil
}

// Admins lists the admin keys by name.
func (l *Log) Admins() []Admin {
	out := make([]Admin, 0, len(l.admins))
	for _, a := range l.admins {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b Admin) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Admin returns the admin with this key.
func (l *Log) Admin(k Key) (Admin, bool) { a, ok := l.admins[k]; return a, ok }

// TwoPerson lists the kinds of change that need two admins.
func (l *Log) TwoPerson() []string { return slices.Clone(l.twoPerson) }

// NeedsTwo reports whether a kind of change needs two admins.
func (l *Log) NeedsTwo(kind string) bool { return slices.Contains(l.twoPerson, kind) }

// Proposals lists the changes that wait for a second admin, oldest first.
func (l *Log) Proposals() []Proposal {
	out := make([]Proposal, 0, len(l.pending))
	for _, p := range l.pending {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Proposal) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		return strings.Compare(a.ID.String(), b.ID.String())
	})
	return out
}

// Proposal returns the waiting change that this entry proposed.
func (l *Log) Proposal(id Hash) (Proposal, bool) { p, ok := l.pending[id]; return p, ok }

// After returns the network as it would be once p is approved, for showing
// what that changes. The result is a picture, not a log: it cannot be extended.
func (l *Log) After(p Proposal) (*Log, error) {
	next, err := Load(l.id, l.entries)
	if err != nil {
		return nil, err
	}
	return next, next.apply(&p.change, max(time.Now().Unix(), l.time))
}

// Proposed reports whether e, which a Sign method returned, only proposes its
// change because the network needs a second admin for it.
func Proposed(e Signed) bool {
	var p payload
	return decodeStrict(e.Payload, &p) == nil && p.Propose != nil
}

// Describe says in words what p would change, with the names in use now.
func (l *Log) Describe(p Proposal) string { _, _, text := l.describe(&p.change); return text }

// MayApprove reports whether the admin with key k can be the second to sign p.
func (l *Log) MayApprove(k Key, p Proposal) error {
	if p.By == k {
		return errors.New("a proposal needs a second admin, not the one who made it")
	}
	return l.may(k, &p.change)
}

func (l *Log) SignSetAdmin(owner ed25519.PrivateKey, a Admin) (Signed, error) {
	return l.signNext(owner, payload{change: change{SetAdmin: &a}})
}

func (l *Log) SignRemoveAdmin(owner ed25519.PrivateKey, k Key) (Signed, error) {
	return l.signNext(owner, payload{change: change{RemoveAdmin: &k}})
}

// SignTwoPerson sets the kinds of change that need two admins.
func (l *Log) SignTwoPerson(owner ed25519.PrivateKey, kinds []string) (Signed, error) {
	return l.signNext(owner, payload{change: change{TwoPerson: &TwoPerson{Kinds: kinds}}})
}

// SignApprove is the second signature on a proposal, which makes the change.
func (l *Log) SignApprove(admin ed25519.PrivateKey, id Hash) (Signed, error) {
	return l.signNext(admin, payload{Approve: &id})
}

// SignReject ends a proposal without making its change.
func (l *Log) SignReject(admin ed25519.PrivateKey, id Hash) (Signed, error) {
	return l.signNext(admin, payload{Reject: &id})
}
