package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"knock-knock/internal/trust"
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
#
# allow @admins -> @servers: tcp/22, icmp   # administration
# allow * -> dns: udp/53, tcp/53
`

// Parse reads a policy file. Device names are resolved to keys.
// Warnings describe rules that are valid but currently match nothing.
func Parse(text string, devices []trust.Device, routes []trust.Route) (p trust.Policy, warnings []string, err error) {
	byName := map[string]trust.Key{}
	groups := map[string]bool{}
	for _, d := range devices {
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
		body, ok := strings.CutPrefix(line, "allow ")
		who, rest, ok2 := strings.Cut(body, "->")
		where, services, ok3 := strings.Cut(rest, ":")
		if !ok || !ok2 || !ok3 {
			bad("expected 'allow <who> -> <where>: <services>'")
			continue
		}
		r := trust.Rule{Note: strings.TrimSpace(note)}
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
						warnings = append(warnings, fmt.Sprintf("line %d: no device is in group %s yet", n, w))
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
				} else {
					bad("there is no device or route named %q (write @%s for a group)", w, w)
					continue
				}
				out = append(out, x)
			}
			return
		}
		r.From, r.To = subjects(who, false), subjects(where, true)
		for _, w := range strings.Split(services, ",") {
			a, err := trust.ParseAccess(strings.TrimSpace(w))
			if err != nil {
				bad("%v", err)
				continue
			}
			r.Allow = append(r.Allow, a)
		}
		p.Rules = append(p.Rules, r)
	}
	if len(errs) == 0 {
		errs = append(errs, p.Check())
	}
	return p, warnings, errors.Join(errs...)
}

// FormatRule writes a rule as it would appear in a file.
func FormatRule(r trust.Rule, devices []trust.Device) string {
	subjects := func(ss []trust.Subject) string {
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
	var allow []string
	for _, a := range r.Allow {
		allow = append(allow, a.String())
	}
	s := fmt.Sprintf("allow %s -> %s: %s", subjects(r.From), subjects(r.To), strings.Join(allow, ", "))
	if r.Note != "" {
		s += "   # " + r.Note
	}
	return s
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
		if len(to) > 0 {
			r.From, r.To = from, to
			b.WriteString(FormatRule(r, devices) + "\n")
		}
		if len(later) > 0 {
			r.From, r.To = from, later
			b.WriteString("# applies again if a route gets this name: " + FormatRule(r, devices) + "\n")
		}
	}
	return b.String()
}
