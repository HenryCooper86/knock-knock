package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Policy lists what is allowed. Anything else is denied. Each policy entry
// replaces the previous policy completely.
type Policy struct {
	Rules []Rule `json:"rules"`
}

// Rule lets every From device open connections to every To device.
type Rule struct {
	From  []Subject `json:"from"`
	To    []Subject `json:"to"`
	Allow []Access  `json:"allow"`
	Note  string    `json:"note,omitempty"`
}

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
	maxPolicy   = 256 << 10
)

// Check reports whether devices will accept the policy.
func (p *Policy) Check() error {
	if b, err := json.Marshal(p); err != nil {
		return err
	} else if len(b) > maxPolicy {
		return fmt.Errorf("policy is too large: %d KB, the limit is %d KB", len(b)>>10, maxPolicy>>10)
	}
	if len(p.Rules) > maxRules {
		return fmt.Errorf("policy has more than %d rules", maxRules)
	}
	for i, r := range p.Rules {
		for _, n := range []int{len(r.From), len(r.To), len(r.Allow)} {
			if n < 1 || n > maxPerRule {
				return fmt.Errorf("rule %d needs 1 to %d sources, destinations and services", i+1, maxPerRule)
			}
		}
		if slices.ContainsFunc(r.From, func(s Subject) bool { return s.Route != "" }) {
			return fmt.Errorf("rule %d: a route can only be a destination", i+1)
		}
		// Notes are printed on terminals, so no control characters.
		if len(r.Note) > maxNoteSize || strings.ContainsFunc(r.Note, func(c rune) bool { return c < ' ' || c == 0x7f || c >= 0x80 && c < 0xa0 }) {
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
