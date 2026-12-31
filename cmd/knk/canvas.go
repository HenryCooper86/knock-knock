package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/HenryCooper86/knock-knock/internal/node"
	"github.com/HenryCooper86/knock-knock/internal/policy"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

const planFile = "plan.json"

// plan is what someone has drawn on the canvas and not made real yet, and
// where they put things. It is a file on this computer. Nobody signs it and no
// device or server ever sees it: a planned device joins like any other, and a
// planned rule is signed like any other. So the plan can be wrong, lost or
// changed by another program here without opening a single door.
type plan struct {
	// Rev counts saves, so that two windows cannot overwrite each other unseen.
	Rev int `json:"rev"`
	// Name is what the network will be called, until it exists.
	Name   string    `json:"name"`
	Things []planned `json:"things"`
	// Groups were drawn and have nothing in them yet.
	Groups []string `json:"groups"`
	// Held are rules and checks that cannot be signed yet, because there is no
	// network or because they name a planned thing.
	Held []string `json:"held"`
	// Draft holds edits to the rules in force that are not signed yet, and
	// Base the rules they were made on: if the rules in force are others by
	// now, signing the draft as it is would undo someone's change unseen.
	Draft *string `json:"draft"`
	Base  *string `json:"base"`
	// Places says where things sit on the canvas, and Looks which picture a
	// device has. Both are for the eye only.
	Places map[string][2]float64 `json:"places"`
	Looks  map[string]string     `json:"looks"`
	// Wants names the groups a device was planned to be in but joined
	// without, by its identity key.
	Wants map[string][]string `json:"wants"`
}

// planned is a device, a network behind a device or an exit that does not
// exist yet.
type planned struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"` // device, network or exit
	Name   string   `json:"name"`
	Look   string   `json:"look"`
	Groups []string `json:"groups"`
	Prefix string   `json:"prefix"` // of a network
	Via    string   `json:"via"`    // the device a network or exit is behind, by name
	Invite string   `json:"invite"` // the invite made for a device, if any
}

var (
	thingID = regexp.MustCompile(`^[a-z0-9]{1,24}$`)
	lookRE  = regexp.MustCompile(`^[a-z]{0,16}$`)
)

// fill makes every list and map exist, so that the page never gets null.
func (p *plan) fill() {
	if p.Things == nil {
		p.Things = []planned{}
	}
	for i := range p.Things {
		if p.Things[i].Groups == nil {
			p.Things[i].Groups = []string{}
		}
	}
	if p.Groups == nil {
		p.Groups = []string{}
	}
	if p.Held == nil {
		p.Held = []string{}
	}
	if p.Places == nil {
		p.Places = map[string][2]float64{}
	}
	if p.Looks == nil {
		p.Looks = map[string]string{}
	}
	if p.Wants == nil {
		p.Wants = map[string][]string{}
	}
}

func validGroups(gs []string) bool {
	for i, g := range gs {
		if !trust.ValidName(g) || slices.Contains(gs[:i], g) {
			return false
		}
	}
	return len(gs) <= 16
}

// check refuses a plan that the page could not have made. The page shows all
// of it as text, so this is about size and about names that later go into
// commands, not about trust.
func (p *plan) check() error {
	const key = 120
	switch {
	case p.Name != "" && !trust.ValidName(p.Name):
		return errors.New("a network's name is made of lower-case letters, digits and hyphens, such as home")
	case len(p.Things) > 500 || len(p.Groups) > 200 || len(p.Held) > 2000 || len(p.Places) > 5000 || len(p.Looks) > 5000 || len(p.Wants) > 5000:
		return errors.New("the plan is too large")
	case p.Draft != nil && len(*p.Draft) > 200<<10, p.Base != nil && len(*p.Base) > 200<<10:
		return errors.New("the rules are too long")
	}
	for i, g := range p.Groups {
		if !trust.ValidName(g) || slices.Contains(p.Groups[:i], g) {
			return fmt.Errorf("group %q is invalid or repeated", g)
		}
	}
	names, ids := map[string]bool{}, map[string]bool{}
	for _, t := range p.Things {
		switch {
		case !thingID.MatchString(t.ID) || ids[t.ID]:
			return errors.New("malformed plan")
		case !trust.ValidName(t.Name):
			return fmt.Errorf("%q cannot be a name: use lower-case letters, digits and hyphens, such as living-room-tv", t.Name)
		case names[t.Name]:
			return fmt.Errorf("two things are named %q; names must differ, because rules use them", t.Name)
		case !lookRE.MatchString(t.Look) || len(t.Invite) > 20 || t.Via != "" && !trust.ValidName(t.Via):
			return errors.New("malformed plan")
		}
		switch t.Kind {
		case "device":
			if !validGroups(t.Groups) {
				return fmt.Errorf("the groups of %s are invalid or repeated", t.Name)
			}
			if t.Prefix != "" || t.Via != "" {
				return errors.New("malformed plan")
			}
		case "network":
			if p, err := parsePrefix(t.Prefix); err != nil {
				return err
			} else if p == trust.Internet {
				return errors.New("a network behind a device has an address or a range of its own; for the internet, add an exit")
			}
			if len(t.Groups) > 0 || t.Invite != "" {
				return errors.New("malformed plan")
			}
		case "exit":
			if len(t.Groups) > 0 || t.Invite != "" || t.Prefix != "" {
				return errors.New("malformed plan")
			}
		default:
			return errors.New("malformed plan")
		}
		ids[t.ID], names[t.Name] = true, true
	}
	for _, line := range p.Held {
		if len(line) > 600 || strings.ContainsAny(line, "\r\n") {
			return errors.New("malformed plan")
		}
	}
	for k, at := range p.Places {
		if len(k) > key || math.IsNaN(at[0]+at[1]) || math.Abs(at[0]) > 1e6 || math.Abs(at[1]) > 1e6 {
			return errors.New("malformed plan")
		}
	}
	for k, look := range p.Looks {
		if len(k) > key || !lookRE.MatchString(look) {
			return errors.New("malformed plan")
		}
	}
	for k, gs := range p.Wants {
		if len(k) > key || !validGroups(gs) {
			return errors.New("malformed plan")
		}
	}
	return nil
}

func loadPlan(dir node.Dir) (p plan, err error) {
	if err = dir.Load(planFile, &p); errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	p.fill()
	// Names in the plan go into commands that the page offers to copy, so a
	// file that the page could not have written is not used.
	if err == nil {
		err = p.check()
	}
	if err != nil {
		return plan{}, fmt.Errorf("the plan in %s cannot be used: %w. Delete that file to start the canvas again", planFile, err)
	}
	return
}

// planGet and planSave work before there is a network, so they get no session.
func (d *dash) planGet(_ context.Context, _ *session, body []byte) (any, error) {
	if _, err := read[struct{}](body); err != nil {
		return nil, err
	}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return loadPlan(dir)
}

func (d *dash) planSave(_ context.Context, _ *session, body []byte) (any, error) {
	in, err := read[plan](body)
	if err != nil {
		return nil, err
	}
	in.fill()
	if err := in.check(); err != nil {
		return nil, err
	}
	dir, err := adminDir()
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old, err := loadPlan(dir)
	if err != nil {
		return nil, err
	}
	if in.Rev != old.Rev {
		return nil, errors.New("the canvas was changed in another window. Reload this page to see it")
	}
	in.Rev++
	return map[string]int{"rev": in.Rev}, dir.Save(planFile, in)
}

// trial is what the rules would do if everything drawn were real.
type trial struct {
	// Problems say why there is no answer: a rule that cannot be read, or a
	// planned thing that could not exist. Nothing else is set then.
	Problems []string    `json:"problems"`
	Notes    []string    `json:"notes"`
	Access   []webAccess `json:"access"` // null if there are too many devices
	Checks   []webCheck  `json:"checks"`
}

// plannedKey stands in for the key that a planned device will have. No device
// can hold it.
func plannedKey(name string) trust.Key {
	return trust.Key(sha256.Sum256([]byte("knock-knock planned device\n" + name)))
}

// world returns the devices and routes there would be if every planned thing
// were real, next to those of l, which is nil before a network exists. A
// planned thing whose name is taken has become real, or cannot.
func world(l *trust.Log, things []planned) (devices []trust.Device, routes []trust.Route, problems []string) {
	taken := map[string]bool{}
	if l != nil {
		devices, routes = l.Devices(), l.Routes()
		for _, d := range devices {
			taken[d.Name] = true
		}
		for _, r := range routes {
			taken[r.Name] = true
		}
	}
	for _, t := range things {
		if t.Kind == "device" && !taken[t.Name] {
			devices = append(devices, trust.Device{Identity: plannedKey(t.Name), Name: t.Name, Groups: t.Groups})
			taken[t.Name] = true
		}
	}
	for _, t := range things {
		if t.Kind == "device" || taken[t.Name] {
			continue
		}
		taken[t.Name] = true
		at := slices.IndexFunc(devices, func(d trust.Device) bool { return d.Name == t.Via })
		if at < 0 {
			problems = append(problems, fmt.Sprintf("%s is behind %q, which is not a device here", t.Name, t.Via))
			continue
		}
		r := trust.Route{Name: t.Name, Prefix: trust.Internet, Via: devices[at].Identity}
		if t.Kind == "network" {
			p, err := parsePrefix(t.Prefix)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", t.Name, err))
				continue
			}
			r.Prefix = p
		}
		routes = append(routes, r)
	}
	return
}

// planTry reads rules as they would be read if everything planned were real,
// and says who could then open what. The same code that every device runs
// gives the answer, so the canvas never has to guess.
func planTry(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		Rules  string
		Things []planned
	}](body)
	if err != nil {
		return nil, err
	}
	if err := (&plan{Things: in.Things}).check(); err != nil {
		return nil, err
	}
	var l *trust.Log
	if s != nil {
		l = s.log
	}
	out := trial{Problems: []string{}, Notes: []string{}, Checks: []webCheck{}}
	devices, routes, problems := world(l, in.Things)
	p, notes, err := policy.Parse(in.Rules, devices, routes)
	if err != nil {
		problems = append(problems, strings.Split(err.Error(), "\n")...)
	}
	if len(problems) > 0 {
		out.Problems = problems
		return out, nil
	}
	out.Notes = append(out.Notes, notes...)
	v := policy.View{Policy: &p, Devices: devices, Routes: routes}
	if l != nil {
		v = withInvites(v, l)
	}
	out.Checks = webChecks(policy.Checks(v))
	if len(devices) <= gridMax {
		out.Access = []webAccess{}
		for _, from := range devices {
			for _, to := range policy.Targets(devices, routes) {
				if from.Identity == to.Identity || to.Route.Through(from.Identity) {
					continue
				}
				if a := policy.To(&p, from, to); !a.Empty() {
					out.Access = append(out.Access, webAccess{from.Name, to.Name(), a.String()})
				}
			}
		}
	}
	return out, nil
}

// groupsPreview is what an admin sees before a device changes groups. The ID
// also covers the device, the groups and the state of the network.
type groupsPreview struct {
	ID      string      `json:"id"`
	Changes []webChange `json:"changes"`
	Broken  []webCheck  `json:"broken"` // checks in the rules that it would break
}

func previewGroups(s *session, id trust.Key, groups []string) (groupsPreview, error) {
	if _, ok := s.log.Device(id); !ok {
		return groupsPreview{}, errors.New("no such device")
	}
	before := s.viewOf(s.log)
	after := before
	after.Devices = slices.Clone(before.Devices)
	for i, d := range after.Devices {
		if d.Identity == id {
			after.Devices[i].Groups = groups
		}
	}
	v := groupsPreview{Changes: webChanges(policy.Diff(before, after)), Broken: webChecks(policy.Broken(withInvites(before, s.log), withInvites(after, s.log)))}
	v.ID = digest(id, groups, s.log.Head(), v)
	return v, nil
}

func checkGroupChange(_ context.Context, s *session, body []byte) (any, error) {
	in, err := read[struct {
		ID     trust.Key
		Groups []string
	}](body)
	if err != nil {
		return nil, err
	}
	return previewGroups(s, in.ID, in.Groups)
}
