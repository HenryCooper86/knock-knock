// Package policy reads, evaluates and explains access rules.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

type ports struct{ lo, hi uint16 }

// Set is the services one device may reach on another. Ranges are sorted and
// never touch, so equal sets have equal contents.
type Set struct {
	any      bool // every protocol, including ones that cannot be named
	icmp     bool
	tcp, udp []ports
}

// Empty reports whether nothing is allowed.
func (s Set) Empty() bool { return !s.any && !s.icmp && len(s.tcp) == 0 && len(s.udp) == 0 }

func merge(rs []ports, r ports) []ports {
	var out []ports
	for _, x := range rs {
		// Compare as ints: ports 65535 and 0 are not neighbours.
		if int(x.hi)+1 < int(r.lo) || int(r.hi)+1 < int(x.lo) {
			out = append(out, x)
		} else {
			r = ports{min(r.lo, x.lo), max(r.hi, x.hi)}
		}
	}
	out = append(out, r)
	slices.SortFunc(out, func(a, b ports) int { return int(a.lo) - int(b.lo) })
	return out
}

func (s *Set) add(a trust.Access) {
	switch a.Proto {
	case trust.Any:
		s.any = true
	case trust.ICMP:
		s.icmp = true
	case trust.TCP:
		s.tcp = merge(s.tcp, ports{a.From, a.To})
	case trust.UDP:
		s.udp = merge(s.udp, ports{a.From, a.To})
	}
}

// Union returns everything allowed by s or o.
func (s Set) Union(o Set) Set {
	u := Set{any: s.any || o.any, icmp: s.icmp || o.icmp, tcp: s.tcp, udp: s.udp}
	for _, r := range o.tcp {
		u.tcp = merge(u.tcp, r)
	}
	for _, r := range o.udp {
		u.udp = merge(u.udp, r)
	}
	return u
}

func in(rs []ports, p uint16) bool {
	for _, r := range rs {
		if p >= r.lo && p <= r.hi {
			return true
		}
	}
	return false
}

// Any reports whether every protocol is allowed.
func (s Set) Any() bool { return s.any }

// TCP reports whether a TCP destination port is allowed.
func (s Set) TCP(port uint16) bool { return s.any || in(s.tcp, port) }

// UDP reports whether a UDP destination port is allowed.
func (s Set) UDP(port uint16) bool { return s.any || in(s.udp, port) }

// ICMP reports whether ping is allowed.
func (s Set) ICMP() bool { return s.any || s.icmp }

// covers reports whether all of a is allowed.
func (s Set) covers(a trust.Access) bool {
	whole := func(rs []ports) bool {
		return slices.ContainsFunc(rs, func(r ports) bool { return a.From >= r.lo && a.To <= r.hi })
	}
	switch a.Proto {
	case trust.TCP:
		return s.any || whole(s.tcp)
	case trust.UDP:
		return s.any || whole(s.udp)
	case trust.ICMP:
		return s.ICMP()
	}
	return s.any
}

// overlaps reports whether some of a is allowed.
func (s Set) overlaps(a trust.Access) bool {
	if a.Proto == trust.Any {
		return !s.Empty()
	}
	var asked Set
	asked.add(a)
	return s.any || asked.minus(s).String() != asked.String()
}

func subtract(rs, cut []ports) (out []ports) {
	for _, r := range rs {
		lo := int(r.lo)
		for _, c := range cut {
			if int(c.hi) < lo || c.lo > r.hi {
				continue
			}
			if int(c.lo) > lo {
				out = append(out, ports{uint16(lo), c.lo - 1})
			}
			lo = int(c.hi) + 1
		}
		if lo <= int(r.hi) {
			out = append(out, ports{uint16(lo), r.hi})
		}
	}
	return
}

// minus returns what s allows and o does not.
func (s Set) minus(o Set) Set {
	if o.any {
		return Set{}
	}
	if s.any {
		return Set{any: true}
	}
	return Set{icmp: s.icmp && !o.icmp, tcp: subtract(s.tcp, o.tcp), udp: subtract(s.udp, o.udp)}
}

func (s Set) String() string {
	if s.any {
		return trust.Any
	}
	var out []string
	for _, p := range []struct {
		name string
		rs   []ports
	}{{trust.TCP, s.tcp}, {trust.UDP, s.udp}} {
		for _, r := range p.rs {
			out = append(out, trust.Access{Proto: p.name, From: r.lo, To: r.hi}.String())
		}
	}
	if s.icmp {
		out = append(out, trust.ICMP)
	}
	if len(out) == 0 {
		return "nothing"
	}
	return strings.Join(out, ", ")
}

func matches(ss []trust.Subject, d trust.Device) bool {
	return slices.ContainsFunc(ss, func(s trust.Subject) bool { return s.Matches(d) })
}

// Target is a destination: a device, or a route if Route has a name.
type Target struct {
	trust.Device
	Route  trust.Route
	within []string // routes whose network includes this one
}

// RouteTarget returns r as a destination. A rule for a network also applies to
// routes inside it, because all lists every route.
func RouteTarget(r trust.Route, all []trust.Route) Target {
	t := Target{Route: r}
	for _, o := range all {
		// An exit contains every address, but a rule for it must not open the
		// private networks: it stands for what is left over.
		if o.Exit() || r.Exit() {
			continue
		}
		if o.Name != r.Name && o.Prefix.Bits() <= r.Prefix.Bits() && o.Prefix.Overlaps(r.Prefix) {
			t.within = append(t.within, o.Name)
		}
	}
	return t
}

// Name returns the target's name.
func (t Target) Name() string {
	if t.Route.Name != "" {
		return t.Route.Name
	}
	return t.Device.Name
}

func (t Target) in(ss []trust.Subject) bool {
	if t.Route.Name == "" {
		return matches(ss, t.Device)
	}
	return slices.ContainsFunc(ss, func(s trust.Subject) bool {
		return s.Route != "" && (s.Route == t.Route.Name || slices.Contains(t.within, s.Route))
	})
}

// Targets lists every possible destination. A route through an expired device
// leads nowhere, so it is left out.
func Targets(devices []trust.Device, routes []trust.Route) []Target {
	return TargetsAt(devices, routes, now())
}

// TargetsAt is Targets as it was, or will be, at time t.
func TargetsAt(devices []trust.Device, routes []trust.Route, t time.Time) (out []Target) {
	gone := map[trust.Key]bool{}
	for _, d := range devices {
		out = append(out, Target{Device: d})
		gone[d.Identity] = d.Expired(t)
	}
	for _, r := range routes {
		// A network is there while any device that leads to it is.
		if slices.ContainsFunc(r.Routers(), func(k trust.Key) bool { return !gone[k] }) {
			out = append(out, RouteTarget(r, routes))
		}
	}
	return
}

// now is the clock that decides whether a device has expired or a rule has
// ended. Every device asks its own.
var now = time.Now

// Between returns what one device may open on another.
func Between(p *trust.Policy, from, to trust.Device) Set { return To(p, from, Target{Device: to}) }

// To returns what from may open on a target.
func To(p *trust.Policy, from trust.Device, to Target) Set { return ToAt(p, from, to, now()) }

// ToAt is To as it was, or will be, at time t. Devices never use it: each
// enforces what holds by its own clock. It is for looking at another day.
func ToAt(p *trust.Policy, from trust.Device, to Target, t time.Time) (s Set) {
	if from.Expired(t) || to.Device.Expired(t) {
		return
	}
	if g := from.Guest; g != nil {
		// A guest has what its invite named, on that one device, whatever
		// the rules say. Nothing here depends on the policy. A guest that
		// would stay longer than any may was dated by a clock that lied.
		if to.Route.Name == "" && to.Identity == g.To && to.Device.Guest == nil && !from.Expires.IsZero() && from.Expires.Sub(t) <= trust.MaxGuestLife+24*time.Hour {
			for _, a := range g.Allow {
				s.add(a)
			}
		}
		return
	}
	for _, r := range rules(p) {
		if !r.Ended(t) && matches(r.From, from) && to.in(r.To) {
			for _, a := range r.Allow {
				s.add(a)
			}
		}
	}
	return
}

func needs(p *trust.Policy) []trust.Need {
	if p == nil {
		return nil
	}
	return p.Needs
}

// Unmet lists, in words, the requirements d does not meet with what it reports
// about itself. A device with any may open nothing: To and Between give what
// the rules allow and leave this to the caller, who knows the report.
func Unmet(p *trust.Policy, d trust.Device, r trust.Report) (out []string) {
	for _, n := range needs(p) {
		if n.Covers(d) {
			out = append(out, n.Unmet(r)...)
		}
	}
	return
}

// Fit reports whether d meets every requirement for it.
func Fit(p *trust.Policy, d trust.Device, r trust.Report) bool { return len(Unmet(p, d, r)) == 0 }

func rules(p *trust.Policy) []trust.Rule {
	if p == nil {
		return nil
	}
	return p.Rules
}

// Reason is one rule that contributes to an answer.
type Reason struct {
	Number int // from 1
	Rule   trust.Rule
}

// Explain returns the rules that let from open some or all of a on to. With a nil access it
// returns every rule connecting them in that direction.
func Explain(p *trust.Policy, from trust.Device, to Target, a *trust.Access) (allowed bool, why []Reason) {
	t := now()
	if from.Expired(t) || to.Device.Expired(t) {
		return false, nil
	}
	for i, r := range rules(p) {
		if r.Ended(t) || !matches(r.From, from) || !to.in(r.To) {
			continue
		}
		var s Set
		for _, x := range r.Allow {
			s.add(x)
		}
		if a == nil || s.overlaps(*a) {
			why = append(why, Reason{i + 1, r})
		}
	}
	all := To(p, from, to)
	if a == nil {
		return !all.Empty(), why
	}
	// Several rules can cover a port range together.
	return all.covers(*a), why
}

// Change is a difference in what one device may reach.
type Change struct {
	From         trust.Device
	To           Target
	Gained, Lost Set
	Now          Set
}

// View is what access depends on.
type View struct {
	Policy  *trust.Policy
	Devices []trust.Device
	Routes  []trust.Route
	// Reports is what each device says it runs. Without it, the view is of
	// the rules alone, as if every device met its requirements.
	Reports map[trust.Key]trust.Report
	// At is the moment the view is of. Zero is now.
	At time.Time
}

func (v View) at() time.Time {
	if v.At.IsZero() {
		return now()
	}
	return v.At
}

// Targets lists every possible destination in this view.
func (v View) Targets() []Target { return TargetsAt(v.Devices, v.Routes, v.at()) }

// Open returns what from may open on a target in this view: what the rules
// allow, or nothing for a device that does not meet a requirement.
func (v View) Open(from trust.Device, to Target) Set {
	if v.Reports != nil && !Fit(v.Policy, from, v.Reports[from.Identity]) {
		return Set{}
	}
	return ToAt(v.Policy, from, to, v.at())
}

// ViewOf returns the current state of a log.
func ViewOf(l *trust.Log) View {
	return View{Policy: l.Policy(), Devices: l.Devices(), Routes: l.Routes()}
}

// Diff lists how access changes from one view to another.
func Diff(before, after View) (out []Change) {
	devices := map[trust.Key]trust.Device{}
	for _, d := range before.Devices {
		devices[d.Identity] = d
	}
	// A route that now stands for other addresses counts as new. One that
	// other devices lead to is the same network.
	type network struct {
		name   string
		prefix netip.Prefix
	}
	routes := map[network]Target{}
	for _, r := range before.Routes {
		routes[network{r.Name, r.Prefix}] = RouteTarget(r, before.Routes)
	}
	targets := Targets(after.Devices, after.Routes)
	for _, from := range after.Devices {
		for _, to := range targets {
			if from.Identity == to.Identity || to.Route.Through(from.Identity) {
				continue
			}
			old, existed := routes[network{to.Route.Name, to.Route.Prefix}]
			if to.Route.Name == "" {
				old.Device, existed = devices[to.Identity]
			}
			var x Set
			if f, ok := devices[from.Identity]; ok && existed {
				x = before.Open(f, old)
			}
			y := after.Open(from, to)
			if c := (Change{from, to, y.minus(x), x.minus(y), y}); !c.Gained.Empty() || !c.Lost.Empty() {
				out = append(out, c)
			}
		}
	}
	return
}

func (c Change) String() string {
	s := c.From.Name + " -> " + c.To.Name() + ":"
	if !c.Gained.Empty() {
		s += fmt.Sprintf(" +[%s]", c.Gained)
	}
	if !c.Lost.Empty() {
		s += fmt.Sprintf(" -[%s]", c.Lost)
	}
	return s
}
