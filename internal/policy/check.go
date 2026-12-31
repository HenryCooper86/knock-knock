package policy

import (
	"fmt"
	"slices"

	"github.com/HenryCooper86/knock-knock/internal/trust"
)

func checks(p *trust.Policy) []trust.Check {
	if p == nil {
		return nil
	}
	return p.Checks
}

// Result is one check and whether it holds.
type Result struct {
	Text string // the check as a file would have it
	OK   bool
	Why  string // what breaks it, if something does
	all  []string
}

// Checks tries every check of the policy against the network as it is in v.
// A check about a group covers each device in it; a device is never checked
// against itself or against a network it leads to, and an expired device
// counts as absent. Checks about a removed device or network are left out.
func Checks(v View) (out []Result) {
	t := now()
	targets := Targets(v.Devices, v.Routes)
	here := func(x trust.Subject) bool {
		switch {
		case !x.Device.IsZero():
			return slices.ContainsFunc(v.Devices, func(d trust.Device) bool { return d.Identity == x.Device })
		case x.Route != "":
			return slices.ContainsFunc(v.Routes, func(r trust.Route) bool { return r.Name == x.Route })
		}
		return true
	}
	for _, c := range checks(v.Policy) {
		// A check about a device or network that is gone says nothing.
		if !here(c.From) || !here(c.To) {
			continue
		}
		r := Result{Text: FormatCheck(c, v.Devices)}
		for _, from := range v.Devices {
			// "Nobody" includes a guest, who is in no group and under no rule.
			guest := from.Guest != nil && c.Not && c.From == trust.Everyone
			if !c.From.Matches(from) && !guest || from.Expired(t) {
				continue
			}
			for _, to := range targets {
				switch {
				case !to.in([]trust.Subject{c.To}):
				case to.Route.Name == "" && (to.Identity == from.Identity || to.Device.Expired(t)):
				case to.Route.Name != "" && to.Route.Through(from.Identity):
				default:
					if why := breaks(c, To(v.Policy, from, to), from.Name, to.Name()); why != "" {
						r.all = append(r.all, why)
					}
				}
			}
		}
		r.OK = len(r.all) == 0
		r.Why = summary(r.all)
		out = append(out, r)
	}
	return
}

func summary(all []string) string {
	switch len(all) {
	case 0:
		return ""
	case 1:
		return all[0]
	}
	return fmt.Sprintf("%s, and %d more like it", all[0], len(all)-1)
}

// breaks says how what from can open on to goes against c, or returns "".
func breaks(c trust.Check, open Set, from, to string) string {
	if c.Not && len(c.Allow) == 0 && !open.Empty() {
		return fmt.Sprintf("%s can open %s on %s", from, open, to)
	}
	for _, a := range c.Allow {
		switch {
		case c.Not && open.overlaps(a):
			return fmt.Sprintf("%s can open %s on %s", from, a, to)
		case !c.Not && !open.covers(a):
			return fmt.Sprintf("%s cannot open %s on %s", from, a, to)
		}
	}
	return ""
}

// Broken returns the checks that after breaks in a way before did not: a
// device that can newly open what it must not, or no longer open what it
// must. What was broken already is left out, so that a check which time has
// broken, such as by a rule that ended, does not stop every later change.
func Broken(before, after View) (out []Result) {
	was := map[string][]string{}
	for _, r := range Checks(before) {
		was[r.Text] = r.all
	}
	for _, r := range Checks(after) {
		var fresh []string
		for _, why := range r.all {
			if !slices.Contains(was[r.Text], why) {
				fresh = append(fresh, why)
			}
		}
		if len(fresh) > 0 {
			r.all, r.Why = fresh, summary(fresh)
			out = append(out, r)
		}
	}
	return
}
