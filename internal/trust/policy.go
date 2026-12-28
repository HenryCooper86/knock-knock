package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Policy lists what is allowed. Anything else is denied. Each policy entry
// replaces the previous policy completely.
type Policy struct {
	Rules []Rule `json:"rules"`
	// Off are rules that are kept and allow nothing, so that an admin can
	// shut a door without forgetting how it was opened. Nothing but the
	// rules text reads them. A device from before they existed stops at a
	// policy that has any, as it does at everything it does not know.
	Off []Rule `json:"off,omitempty"`
	// Checks say what the rules must and must not allow. An admin's program
	// refuses to sign a change that breaks one. Devices carry them and do not
	// enforce them: they enforce the rules.
	Checks []Check `json:"checks,omitempty"`
	// Needs say what devices must report about themselves to open anything.
	// Devices enforce them on each other.
	Needs []Need `json:"needs,omitempty"`
}

// Check says that From must be able to open Allow on To, or with Not that it
// must not. With Not and no Allow it must not be able to open anything.
type Check struct {
	From  Subject  `json:"from"`
	To    Subject  `json:"to"`
	Allow []Access `json:"allow,omitempty"`
	Not   bool     `json:"not,omitempty"`
	Note  string   `json:"note,omitempty"`
}

// Rule lets every From device open connections to every To device.
type Rule struct {
	From  []Subject `json:"from"`
	To    []Subject `json:"to"`
	Allow []Access  `json:"allow"`
	Note  string    `json:"note,omitempty"`
	// Until is when the rule stops allowing anything, in Unix seconds, or 0
	// for never. Each device goes by its own clock.
	Until int64 `json:"until,omitempty"`
}

// Ended reports whether the rule no longer allows anything at time t.
func (r Rule) Ended(t time.Time) bool { return r.Until != 0 && t.Unix() >= r.Until }

// Subject selects devices: everyone, a group, or one device. As a destination
// it can also be a route, which is never included in "everyone". A device is
// identified by key, never by name, because a removed device's name can be
// taken by a new one.
type Subject struct {
	Group  string // without the @
	Device Key
	Route  string
}

// Everyone is the subject that matches all devices.
var Everyone = Subject{}

func (s Subject) String() string {
	switch {
	case s.Group != "":
		return "@" + s.Group
	case !s.Device.IsZero():
		return s.Device.String()
	case s.Route != "":
		return routePrefix + s.Route
	}
	return "*"
}

const routePrefix = "route:"

func (s Subject) MarshalText() ([]byte, error) { return []byte(s.String()), nil }
func (s *Subject) UnmarshalText(b []byte) (err error) {
	*s = Subject{}
	t := string(b)
	if t == "*" {
		return nil
	}
	if g, ok := strings.CutPrefix(t, "@"); ok {
		if !ValidName(g) {
			return errors.New("invalid group name")
		}
		s.Group = g
		return nil
	}
	if r, ok := strings.CutPrefix(t, routePrefix); ok {
		if !ValidName(r) {
			return errors.New("invalid route name")
		}
		s.Route = r
		return nil
	}
	if s.Device, err = ParseKey(t); err == nil && s.Device.IsZero() {
		err = errors.New("invalid device key")
	}
	return err
}

// Matches reports whether the device d is selected.
func (s Subject) Matches(d Device) bool {
	switch {
	case d.Guest != nil:
		// Not even by its own key: a guest has what its invite gave it.
		return false
	case s.Group != "":
		return slices.Contains(d.Groups, s.Group)
	case !s.Device.IsZero():
		return s.Device == d.Identity
	}
	return s.Route == ""
}

// Protocols an Access can name.
const (
	Any  = "any"
	TCP  = "tcp"
	UDP  = "udp"
	ICMP = "icmp"
)

// Access is a protocol and, for TCP and UDP, an inclusive destination port range.
type Access struct {
	Proto    string
	From, To uint16
}

func (a Access) String() string {
	switch {
	case a.Proto != TCP && a.Proto != UDP, a.From == 0 && a.To == 65535:
		return a.Proto
	case a.From == a.To:
		return fmt.Sprintf("%s/%d", a.Proto, a.From)
	}
	return fmt.Sprintf("%s/%d-%d", a.Proto, a.From, a.To)
}

// ParseAccess reads any, icmp, tcp, tcp/22, udp/8000-8999 and so on.
func ParseAccess(s string) (a Access, err error) {
	bad := fmt.Errorf("%q is not valid; use any, icmp, tcp, udp, tcp/22 or udp/8000-8999", s)
	proto, ports, ranged := strings.Cut(s, "/")
	a.Proto = proto
	switch proto {
	case Any, ICMP:
		if ranged {
			return a, bad
		}
		return a, nil
	case TCP, UDP:
	default:
		return a, bad
	}
	if !ranged {
		a.To = 65535
		return a, nil
	}
	lo, hi, two := strings.Cut(ports, "-")
	if !two {
		hi = lo
	}
	x, e1 := strconv.ParseUint(lo, 10, 16)
	y, e2 := strconv.ParseUint(hi, 10, 16)
	if e1 != nil || e2 != nil || x == 0 || x > y {
		return a, bad
	}
	a.From, a.To = uint16(x), uint16(y)
	return a, nil
}

func (a Access) MarshalText() ([]byte, error) { return []byte(a.String()), nil }
func (a *Access) UnmarshalText(b []byte) (err error) {
	*a, err = ParseAccess(string(b))
	return err
}

const (
	maxRules    = 1000
	maxPerRule  = 200
	maxGroups   = 32
	maxNoteSize = 200
	maxChecks   = 200
	maxNeeds    = 100
	maxPolicy   = 256 << 10
)

// Check reports whether devices will accept the policy.
func (p *Policy) Check() error {
	if b, err := json.Marshal(p); err != nil {
		return err
	} else if len(b) > maxPolicy {
		return fmt.Errorf("policy is too large: %d KB, the limit is %d KB", len(b)>>10, maxPolicy>>10)
	}
	if len(p.Rules)+len(p.Off) > maxRules {
		return fmt.Errorf("policy has more than %d rules", maxRules)
	}
	plain := func(note string) bool {
		// Notes are printed on terminals, so no control characters.
		return len(note) <= maxNoteSize && !strings.ContainsFunc(note, func(c rune) bool { return c < ' ' || c == 0x7f || c >= 0x80 && c < 0xa0 })
	}
	if len(p.Checks) > maxChecks {
		return fmt.Errorf("policy has more than %d checks", maxChecks)
	}
	for i, c := range p.Checks {
		switch {
		case c.From.Route != "":
			return fmt.Errorf("check %d: a route can only be a destination", i+1)
		case !c.Not && len(c.Allow) == 0:
			return fmt.Errorf("check %d must say what has to be open, for example tcp/22", i+1)
		case len(c.Allow) > maxPerRule:
			return fmt.Errorf("check %d names more than %d services", i+1, maxPerRule)
		case !plain(c.Note):
			return fmt.Errorf("check %d has an invalid note; use up to %d bytes of plain text", i+1, maxNoteSize)
		}
	}
	if len(p.Needs) > maxNeeds {
		return fmt.Errorf("policy has more than %d requirements", maxNeeds)
	}
	for i, n := range p.Needs {
		if err := n.check(); err != nil {
			return fmt.Errorf("requirement %d: %w", i+1, err)
		}
		if !plain(n.Note) {
			return fmt.Errorf("requirement %d has an invalid note; use up to %d bytes of plain text", i+1, maxNoteSize)
		}
	}
	for i, r := range slices.Concat(p.Rules, p.Off) {
		for _, n := range []int{len(r.From), len(r.To), len(r.Allow)} {
			if n < 1 || n > maxPerRule {
				return fmt.Errorf("rule %d needs 1 to %d sources, destinations and services", i+1, maxPerRule)
			}
		}
		if r.Until < 0 {
			return fmt.Errorf("rule %d ends at an invalid time", i+1)
		}
		if slices.ContainsFunc(r.From, func(s Subject) bool { return s.Route != "" }) {
			return fmt.Errorf("rule %d: a route can only be a destination", i+1)
		}
		if !plain(r.Note) {
			return fmt.Errorf("rule %d has an invalid note; use up to %d bytes of plain text", i+1, maxNoteSize)
		}
	}
	return nil
}

func checkGroups(gs []string) error {
	if len(gs) > maxGroups {
		return fmt.Errorf("a device can be in at most %d groups", maxGroups)
	}
	for i, g := range gs {
		if !ValidName(g) || slices.Contains(gs[:i], g) {
			return fmt.Errorf("group %q is invalid or repeated", g)
		}
	}
	return nil
}
