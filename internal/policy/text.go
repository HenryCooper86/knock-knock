package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// Example shows the file format.
const Example = `# Nothing is allowed unless a line here allows it.
#
#   allow <who> -> <where>: <services>
#
# who, where   a device name, a @group, or * for every device
#              where can also be a route name; * does not include routes
# services     any, icmp, tcp, udp, tcp/22, udp/8000-8999
# Separate several with commas. Text after # is a note.
# A rule can end by itself:  ... : tcp/5432 until 2027-01-10
# The day named is the last one it works, in UTC. A time works too: 2027-01-10T15:00Z
#
#
# A check says what must stay true. No change that breaks one can be signed:
#
#   check <who> -> <where>: <services>     must be able to open them
#   check not <who> -> <where>             must not be able to open anything
#
# A requirement says what devices must run to open anything at all:
#
#   require <who>: knock 0.4+, system macos linux, macos 14+
#
# knock 0.4+           knock version 0.4 or newer
# system macos linux   one of these systems
# macos 14+            for a device on macOS, version 14 or newer
# A device says these things about itself, so this stops an outdated or
# forgotten device. It does not stop a device that lies.
#
# allow @admins -> @servers: tcp/22, icmp   # administration
# allow * -> dns: udp/53, tcp/53
# check not @guests -> @servers
`

// Parse reads a policy file. Device names are resolved to keys.
// Warnings describe rules that are valid but currently match nothing.
func Parse(text string, devices []trust.Device, routes []trust.Route) (p trust.Policy, warnings []string, err error) {
	byName := map[string]trust.Key{}
	groups := map[string]bool{}
	guest := map[string]bool{}
	for _, d := range devices {
		if guest[d.Name] = d.Guest != nil; d.Guest != nil {
			continue
		}
		byName[d.Name] = d.Identity
		for _, g := range d.Groups {
			groups[g] = true
		}
	}
	isRoute := map[string]bool{}
	for _, r := range routes {
		isRoute[r.Name] = true
	}
	p.Rules = []trust.Rule{}
	var errs []error
	for i, line := range strings.Split(text, "\n") {
		n := i + 1
		line, note, _ := strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		bad := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("line %d: %s", n, fmt.Sprintf(format, a...)))
		}
		var warned []string
		subjects := func(s string, dest bool) (out []trust.Subject) {
			for _, w := range strings.Split(s, ",") {
				w = strings.TrimSpace(w)
				var x trust.Subject
				if w == "*" || strings.HasPrefix(w, "@") {
					if err := x.UnmarshalText([]byte(w)); err != nil {
						bad("%q is not a valid group name", w)
						continue
					}
					if x.Group != "" && !groups[x.Group] {
						warned = append(warned, fmt.Sprintf("line %d: no device is in group %s yet", n, w))
					}
				} else if k, ok := byName[w]; ok {
					x.Device = k
				} else if isRoute[w] && dest {
					x.Route = w
				} else if isRoute[w] {
					bad("%q is a route, which can only be a destination", w)
					continue
				} else if w == "" {
					bad("a name is missing")
					continue
				} else if guest[w] {
					bad("%q is a guest, and no rule applies to a guest; it has what it was given when it was let in", w)
					continue
				} else {
					bad("there is no device or route named %q (write @%s for a group)", w, w)
					continue
				}
				out = append(out, x)
			}
			return
		}
		if body, ok := strings.CutPrefix(line, "require "); ok {
			who, wants, ok := strings.Cut(body, ":")
			from := subjects(who, false)
			if !ok || len(from) != 1 {
				if !ok || strings.Contains(who, ",") {
					bad("expected 'require <who>: <what>' with one device, one @group or *, for example 'require @staff: knock 0.4+'")
				}
				continue
			}
			need, err := parseNeed(wants)
			if err != nil {
				bad("%v", err)
				continue
			}
			need.Who, need.Note = from[0], strings.TrimSpace(note)
			warnings = append(warnings, warned...)
			p.Needs = append(p.Needs, need)
			continue
		}
		if body, ok := strings.CutPrefix(line, "check "); ok {
			c := trust.Check{Note: strings.TrimSpace(note)}
			body, c.Not = strings.CutPrefix(strings.TrimSpace(body), "not ")
			who, rest, ok := strings.Cut(body, "->")
			where, services, some := strings.Cut(rest, ":")
			from, to := subjects(who, false), subjects(where, true)
			switch {
			case !ok:
				bad("expected 'check [not] <who> -> <where>: <services>'")
				continue
			case len(from) != 1 || len(to) != 1:
				if strings.Contains(who+where, ",") {
					bad("a check names one device or group on each side; write one check for each")
				}
				continue
			}
			c.From, c.To = from[0], to[0]
			for _, w := range strings.Split(services, ",") {
				if !some {
					break
				}
				a, err := trust.ParseAccess(strings.TrimSpace(w))
				if err != nil {
					bad("%v", err)
					continue
				}
				c.Allow = append(c.Allow, a)
			}
			if !c.Not && len(c.Allow) == 0 {
				bad("say what must be open, for example 'check %s -> %s: tcp/22'", strings.TrimSpace(who), strings.TrimSpace(where))
				continue
			}
			// A mistyped group would make the check say nothing.
			warnings = append(warnings, warned...)
			p.Checks = append(p.Checks, c)
			continue
		}
		warnings = append(warnings, warned...)
		// A rule that is off stays in the file and opens nothing.
		line, off := strings.CutPrefix(line, "off ")
		line = strings.TrimSpace(line)
		body, ok := strings.CutPrefix(line, "allow ")
		if off && !ok {
			bad("only a rule can be turned off: 'off allow <who> -> <where>: <services>'")
			continue
		}
		who, rest, ok2 := strings.Cut(body, "->")
		where, services, ok3 := strings.Cut(rest, ":")
		if !ok || !ok2 || !ok3 {
			bad("expected 'allow <who> -> <where>: <services>'")
			continue
		}
		r := trust.Rule{Note: strings.TrimSpace(note)}
		if s, end, ok := strings.Cut(services, " until "); ok {
			services = s
			if r.Until, err = parseUntil(strings.TrimSpace(end)); err != nil {
				bad("%v", err)
				err = nil
				continue
			}
			if r.Ended(now()) && !off {
				warnings = append(warnings, fmt.Sprintf("line %d: this rule has already ended, so it allows nothing", n))
			}
		}
		r.From, r.To = subjects(who, false), subjects(where, true)
		warnings = append(warnings, warned...)
		warned = nil
		for _, w := range strings.Split(services, ",") {
			a, err := trust.ParseAccess(strings.TrimSpace(w))
			if err != nil {
				bad("%v", err)
				continue
			}
			r.Allow = append(r.Allow, a)
		}
		if off {
			p.Off = append(p.Off, r)
			continue
		}
		p.Rules = append(p.Rules, r)
	}
	if len(errs) == 0 {
		errs = append(errs, p.Check())
	}
	return p, warnings, errors.Join(errs...)
}

// OffSince is the first knock that reads a rule that is turned off.
const OffSince = "0.2.0"

// TooOld names the devices that said they run a knock from before a policy
// like p could be read. Such a device stops taking changes at p, as it does
// at anything it does not know, and keeps the rules it had. Devices that are
// not heard from are left out: nobody knows what they run.
func TooOld(p *trust.Policy, devices []trust.Device, said map[trust.Key]trust.Report) (names []string) {
	if p == nil || len(p.Off) == 0 {
		return nil
	}
	for _, d := range devices {
		// One that is heard from and names no version is from before
		// devices said what they run, which is older still.
		if r, ok := said[d.Identity]; ok && (r.Knock == "" || !trust.AtLeast(r.Knock, OffSince)) {
			names = append(names, d.Name)
		}
	}
	return
}

// FormatRule writes a rule as it would appear in a file.
func FormatRule(r trust.Rule, devices []trust.Device) string {
	subjects := func(ss []trust.Subject) string { return names(ss, devices) }
	var allow []string
	for _, a := range r.Allow {
		allow = append(allow, a.String())
	}
	s := fmt.Sprintf("allow %s -> %s: %s", subjects(r.From), subjects(r.To), strings.Join(allow, ", "))
	if r.Until != 0 {
		s += " until " + formatUntil(r.Until)
	}
	if r.Note != "" {
		s += "   # " + r.Note
	}
	return s
}

// FormatCheck writes a check as it would appear in a file.
func FormatCheck(c trust.Check, devices []trust.Device) string {
	s := "check "
	if c.Not {
		s += "not "
	}
	s += names([]trust.Subject{c.From}, devices) + " -> " + names([]trust.Subject{c.To}, devices)
	var allow []string
	for _, a := range c.Allow {
		allow = append(allow, a.String())
	}
	if len(allow) > 0 {
		s += ": " + strings.Join(allow, ", ")
	}
	if c.Note != "" {
		s += "   # " + c.Note
	}
	return s
}

// parseNeed reads what a requirement asks for: "knock 0.4+, system macos linux, macos 14+".
func parseNeed(s string) (n trust.Need, err error) {
	least := func(w string) (string, error) {
		v, ok := strings.CutSuffix(w, "+")
		if !ok || v == "" {
			return "", fmt.Errorf("%q is not a least version; write it with a plus, as in 14+", w)
		}
		return v, nil
	}
	for _, part := range strings.Split(s, ",") {
		f := strings.Fields(part)
		switch {
		case len(f) == 0:
			return n, errors.New("something is missing between the commas")
		case f[0] == "system" && len(f) > 1:
			for _, x := range f[1:] {
				if !slices.Contains(trust.Systems, x) {
					return n, fmt.Errorf("%q is not a system; the systems are %s", x, strings.Join(trust.Systems, ", "))
				}
				if !slices.Contains(n.Systems, x) {
					n.Systems = append(n.Systems, x)
				}
			}
		case f[0] == "knock" && len(f) == 2 && n.Knock == "":
			if n.Knock, err = least(f[1]); err != nil {
				return n, err
			}
		case slices.Contains(trust.Systems, f[0]) && len(f) == 2 && !slices.ContainsFunc(n.Least, func(l trust.Least) bool { return l.System == f[0] }):
			v, err := least(f[1])
			if err != nil {
				return n, err
			}
			n.Least = append(n.Least, trust.Least{System: f[0], Version: v})
		default:
			return n, fmt.Errorf("%q is not something a device can be required to run; write knock 0.4+, system macos linux, or macos 14+", strings.TrimSpace(part))
		}
	}
	return n, nil
}

// FormatNeed writes a requirement as it would appear in a file.
func FormatNeed(n trust.Need, devices []trust.Device) string {
	var parts []string
	if n.Knock != "" {
		parts = append(parts, "knock "+n.Knock+"+")
	}
	if len(n.Systems) > 0 {
		parts = append(parts, "system "+strings.Join(n.Systems, " "))
	}
	for _, l := range n.Least {
		parts = append(parts, l.System+" "+l.Version+"+")
	}
	s := "require " + names([]trust.Subject{n.Who}, devices) + ": " + strings.Join(parts, ", ")
	if n.Note != "" {
		s += "   # " + n.Note
	}
	return s
}

// names writes subjects as a file would: devices by the name they have now.
func names(ss []trust.Subject, devices []trust.Device) string {
	var out []string
	for _, s := range ss {
		t := s.String()
		if s.Route != "" {
			t = s.Route
		}
		if !s.Device.IsZero() {
			t = "removed-device"
			for _, d := range devices {
				if d.Identity == s.Device {
					t = d.Name
				}
			}
		}
		out = append(out, t)
	}
	return strings.Join(out, ", ")
}

// parseUntil reads a day, which is the last one a rule works, or an exact time.
func parseUntil(s string) (int64, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.AddDate(0, 0, 1).Unix(), nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(layout, s); err == nil && t.Unix() > 0 {
			return t.Unix(), nil
		}
	}
	return 0, fmt.Errorf("%q is not a date; write until 2027-01-10 or until 2027-01-10T15:00Z", s)
}

func formatUntil(unix int64) string {
	t := time.Unix(unix, 0).UTC()
	if t.Equal(t.Truncate(24 * time.Hour)) {
		return t.AddDate(0, 0, -1).Format(time.DateOnly)
	}
	return t.Format(time.RFC3339)
}

// Format writes a policy as a file that Parse accepts. Removed devices can never
// return, so what refers only to them is left out. A removed route's name can be
// used again, which would bring its rules back, so those become comments.
func Format(p *trust.Policy, devices []trust.Device, routes []trust.Route) string {
	split := func(ss []trust.Subject) (now, later []trust.Subject) {
		for _, s := range ss {
			switch {
			case s.Route != "" && !slices.ContainsFunc(routes, func(r trust.Route) bool { return r.Name == s.Route }):
				later = append(later, s)
			case s.Device.IsZero() || slices.ContainsFunc(devices, func(d trust.Device) bool { return d.Identity == s.Device }):
				now = append(now, s)
			}
		}
		return
	}
	var b strings.Builder
	for _, r := range rules(p) {
		from, _ := split(r.From)
		to, later := split(r.To)
		if len(from) == 0 {
			continue
		}
		if len(to) > 0 && r.Ended(now()) {
			r.From, r.To = from, to
			b.WriteString("# ended, delete this line: " + FormatRule(r, devices) + "\n")
			continue
		}
		if len(to) > 0 {
			r.From, r.To = from, to
			b.WriteString(FormatRule(r, devices) + "\n")
		}
		if len(later) > 0 {
			r.From, r.To = from, later
			b.WriteString("# applies again if a route gets this name: " + FormatRule(r, devices) + "\n")
		}
	}
	if p != nil {
		for _, r := range p.Off {
			from, _ := split(r.From)
			to, later := split(r.To)
			if len(from) == 0 {
				continue
			}
			if len(to) > 0 {
				r.From, r.To = from, to
				b.WriteString("off " + FormatRule(r, devices) + "\n")
			}
			if len(later) > 0 {
				r.From, r.To = from, later
				b.WriteString("# was turned off, and leads to a route that is gone: " + FormatRule(r, devices) + "\n")
			}
		}
	}
	known := func(x trust.Subject) bool {
		return x.Device.IsZero() || slices.ContainsFunc(devices, func(d trust.Device) bool { return d.Identity == x.Device })
	}
	for _, c := range checks(p) {
		switch {
		case !known(c.From) || !known(c.To):
		case c.To.Route != "" && !slices.ContainsFunc(routes, func(r trust.Route) bool { return r.Name == c.To.Route }):
			b.WriteString("# applies again if a route gets this name: " + FormatCheck(c, devices) + "\n")
		default:
			b.WriteString(FormatCheck(c, devices) + "\n")
		}
	}
	for _, n := range needs(p) {
		if known(n.Who) {
			b.WriteString(FormatNeed(n, devices) + "\n")
		}
	}
	return b.String()
}
