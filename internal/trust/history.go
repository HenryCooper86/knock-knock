package trust

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Event is one entry of the log in words. Every event was verified with its
// signature, so a server cannot invent, change or reorder one.
type Event struct {
	Seq  int
	Time time.Time
	Hash Hash
	Kind string // the entry's type, such as "device" or "policy"
	// Applied is, for an approval, the type of the change it made.
	Applied string
	About   string // the device, invite, network, admin or server it concerns, if any
	Text    string
	// By names who signed: an admin, by the name it had then, or the invite
	// that a device used.
	By string
}

// History replays entries and describes each. Names are the ones in force when
// the entry was made, so a removed device or admin is still named.
func History(id Hash, entries []Signed) ([]Event, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	l, err := Load(id, entries[:1])
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, len(entries))
	for i, e := range entries {
		var p payload
		if err := decodeStrict(e.Payload, &p); err != nil {
			return nil, err
		}
		ev := Event{Seq: i, Time: time.Unix(p.Time, 0), Hash: EntryHash(e), By: l.admins[p.Signer].Name}
		waiting := func(id Hash) string {
			w, ok := l.pending[id]
			if !ok {
				return "a change"
			}
			_, _, text := l.describe(&w.change)
			return fmt.Sprintf("what %s proposed: %s", l.admins[w.By].Name, lowerFirst(text))
		}
		switch {
		case p.Genesis != nil:
			ev.Kind, ev.About = "genesis", p.Genesis.Name
			ev.Text = fmt.Sprintf("Created the network %s with addresses in %s", p.Genesis.Name, p.Genesis.Prefix)
		case p.Invite != nil:
			ev.Kind, ev.About = "invite", p.Invite.Key.String()[:10]
			ev.Text = fmt.Sprintf("Made an invite for %d %s, into %s", p.Invite.Uses, plural(p.Invite.Uses, "device"), groupNames(p.Invite.Groups))
			if g := p.Invite.Guest; g != nil {
				var allow []string
				for _, a := range g.Allow {
					allow = append(allow, a.String())
				}
				ev.Text = fmt.Sprintf("Made an invite for a guest, who may open %s on %s until %s", strings.Join(allow, ", "), l.devices[g.To].Name, day(p.Invite.DevicesExpire))
				break
			}
			if p.Invite.DevicesExpire != 0 {
				ev.Text += ", which expire on " + day(p.Invite.DevicesExpire)
			}
		case p.RevokeInvite != nil:
			ev.Kind, ev.About = "revoke_invite", p.RevokeInvite.String()[:10]
			ev.Text = "Cancelled an invite"
		case p.Device != nil:
			ev.Kind = "device"
			if !l.IsAdmin(p.Signer) {
				ev.By = "invite " + p.Signer.String()[:10]
			}
		case p.SignIn != nil:
			ev.Kind = "sign_in"
			if ev.Text = "Turned signing in off"; p.SignIn.Issuer != "" {
				ev.Text = "Set signing in to " + p.SignIn.Issuer
				if p.SignIn.ByCode {
					ev.Text += ", also by a code typed on another device"
				}
			}
		case p.Servers != nil:
			ev.Kind = "servers"
			addrs := make([]string, len(p.Servers.List))
			for i, s := range p.Servers.List {
				addrs[i] = s.Addr
			}
			ev.Text = "Set the servers to " + strings.Join(addrs, ", ")
		case p.Propose != nil:
			_, about, text := l.describe(p.Propose)
			ev.Kind, ev.About, ev.Text = "propose", about, "Proposed, for a second admin to approve: "+lowerFirst(text)
		case p.Approve != nil:
			ev.Kind, ev.Text = "approve", "Approved "+waiting(*p.Approve)
			if w, ok := l.pending[*p.Approve]; ok {
				ev.Applied, ev.About, _ = l.describe(&w.change)
			}
		case p.Reject != nil:
			ev.Kind, ev.Text = "reject", "Rejected "+waiting(*p.Reject)
			if w, ok := l.pending[*p.Reject]; ok && w.By == p.Signer {
				ev.Text = "Withdrew " + waiting(*p.Reject)
			}
		default:
			ev.Kind, ev.About, ev.Text = l.describe(&p.change)
		}
		if i > 0 {
			if err := l.Append(e); err != nil {
				return nil, err
			}
		}
		if p.Genesis != nil {
			ev.By = l.admins[p.Signer].Name
		}
		if p.Device != nil {
			if j, err := OpenJoin(p.Device.Request, id); err == nil {
				d := l.devices[j.Identity]
				ev.About = d.Name
				ev.Text = fmt.Sprintf("Added %s at %s, in %s", d.Name, d.IP, groupNames(d.Groups))
				if d.Owner != "" {
					ev.Text += ", owned by " + d.Owner
				}
				if !d.Expires.IsZero() {
					ev.Text += ", until " + day(d.Expires.Unix())
				}
			}
		}
		out = append(out, ev)
	}
	return out, nil
}

// InWords says what e does, or would have done, in the place it was signed for.
func (l *Log) InWords(e Signed) string {
	if seq, _ := Peek(e); seq > 0 && seq <= uint64(len(l.entries)) {
		if h, err := History(l.id, append(l.Since(0)[:seq:seq], e)); err == nil {
			return h[seq].Text
		}
	}
	return "a change"
}

// describe says what c does, before it is applied.
func (l *Log) describe(c *change) (kind, about, text string) {
	name := func(k Key) string {
		if d, ok := l.devices[k]; ok {
			return d.Name
		}
		return "a device"
	}
	admin := func(k Key) string {
		if a, ok := l.admins[k]; ok {
			return a.Name
		}
		return "an admin"
	}
	switch {
	case c.RevokeDevice != nil:
		about = name(*c.RevokeDevice)
		return "revoke_device", about, "Removed " + about
	case c.SetGroups != nil:
		about = name(c.SetGroups.Device)
		return "set_groups", about, fmt.Sprintf("Put %s in %s", about, groupNames(c.SetGroups.Groups))
	case c.Policy != nil:
		text := fmt.Sprintf("Replaced the rules: now %d %s", len(c.Policy.Rules), plural(len(c.Policy.Rules), "rule"))
		if n := len(c.Policy.Off); n > 0 {
			text += fmt.Sprintf(", and %d turned off", n)
		}
		if n := len(c.Policy.Checks); n > 0 {
			text += fmt.Sprintf(" and %d %s", n, plural(n, "check"))
		}
		if n := len(c.Policy.Needs); n > 0 {
			text += fmt.Sprintf(" and %d %s", n, plural(n, "requirement"))
		}
		return "policy", "", text
	case c.SetExpiry != nil:
		about = name(c.SetExpiry.Device)
		if c.SetExpiry.Expires == 0 {
			return "set_expiry", about, fmt.Sprintf("Let %s stay with no end date", about)
		}
		return "set_expiry", about, fmt.Sprintf("Set %s to expire on %s", about, day(c.SetExpiry.Expires))
	case c.SetRoute != nil && c.SetRoute.Exit():
		return "set_route", c.SetRoute.Name, fmt.Sprintf("Added the exit %s: internet traffic can leave through %s", c.SetRoute.Name, name(c.SetRoute.Via))
	case c.SetDNS != nil && c.SetDNS.Domain == AllNames:
		return "set_dns", AllNames, "Set the DNS servers for devices that use an exit to " + addrs(c.SetDNS.Servers)
	case c.SetDNS != nil:
		return "set_dns", c.SetDNS.Domain, fmt.Sprintf("Set the DNS servers for %s to %s", c.SetDNS.Domain, addrs(c.SetDNS.Servers))
	case c.RemoveDNS != nil && *c.RemoveDNS == AllNames:
		return "remove_dns", AllNames, "Removed the DNS servers for devices that use an exit"
	case c.RemoveDNS != nil:
		return "remove_dns", *c.RemoveDNS, "Removed the DNS servers for " + *c.RemoveDNS
	case c.SetRoute != nil:
		through := name(c.SetRoute.Via)
		for _, k := range c.SetRoute.Also {
			through += ", then " + name(k)
		}
		if _, exists := l.routes[c.SetRoute.Name]; exists {
			and := ""
			if with := l.MovesWith(c.SetRoute.Name); len(with) > 0 {
				and = ", and to " + strings.Join(with, ", ") + ", which share its addresses"
			}
			return "set_route", c.SetRoute.Name, fmt.Sprintf("Changed which devices lead to the network %s%s: %s", c.SetRoute.Name, and, through)
		}
		return "set_route", c.SetRoute.Name, fmt.Sprintf("Added the network %s (%s) through %s", c.SetRoute.Name, c.SetRoute.Prefix, through)
	case c.RemoveRoute != nil:
		return "remove_route", *c.RemoveRoute, "Removed the network " + *c.RemoveRoute
	case c.SetRelay != nil && c.SetRelay.On:
		about = name(c.SetRelay.Device)
		return "set_relay", about, fmt.Sprintf("Made %s a relay: devices that cannot reach each other directly can send through it", about)
	case c.SetRelay != nil:
		about = name(c.SetRelay.Device)
		return "set_relay", about, fmt.Sprintf("%s is no longer a relay", about)
	case c.SetAdmin != nil:
		a := c.SetAdmin
		role := article(a.Role) + " " + a.Role
		if a.Role == Enroller {
			role += " for " + groupNames(a.Groups)
		}
		if old, ok := l.admins[a.Key]; ok {
			return "set_admin", a.Name, fmt.Sprintf("Made %s %s (was %s, %s)", a.Name, role, old.Name, old.Role)
		}
		return "set_admin", a.Name, fmt.Sprintf("Added %s as %s, with key %s", a.Name, role, a.Key.String()[:10])
	case c.RemoveAdmin != nil:
		about = admin(*c.RemoveAdmin)
		return "remove_admin", about, "Removed the admin " + about
	case c.TwoPerson != nil:
		if len(c.TwoPerson.Kinds) == 0 {
			return "two_person", "", "Let one admin alone make every change"
		}
		return "two_person", "", "Required two admins to change " + strings.Join(c.TwoPerson.Kinds, ", ")
	}
	return "", "", ""
}

func groupNames(gs []string) string {
	if len(gs) == 0 {
		return "no groups"
	}
	return "@" + strings.Join(gs, " @")
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func day(unix int64) string { return time.Unix(unix, 0).UTC().Format("2 Jan 2006 15:04 UTC") }

func addrs(ips []netip.Addr) string {
	var s []string
	for _, ip := range ips {
		s = append(s, ip.String())
	}
	return strings.Join(s, ", ")
}

func plural(n int, one string) string {
	if n == 1 {
		return one
	}
	return one + "s"
}
