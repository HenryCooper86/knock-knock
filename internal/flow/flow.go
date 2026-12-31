// Package flow runs a device's workflows: when something happens that this
// device verified or saw, tell somebody, and prepare a change for an admin to
// sign.
//
// A workflow cannot change the network. It holds no admin key, and what it
// prepares is a note on this device that an admin reads, checks and signs in
// the usual way, or throws away. The device runs its workflows, not the
// server: a server that was taken over cannot start one, stop one, or learn
// where the messages go.
package flow

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/HenryCooper86/knock-knock/internal/stream"
)

// Soon is the kind of an event that a clock makes, and not a change or
// something seen: a device that is about to expire.
const Soon = "time"

// Triggers lists what can start a workflow.
var Triggers = []struct {
	Event, Words, About string
	// Device says that the event names a device, which a step can then
	// prepare a change for.
	Device bool
	match  func(stream.Event) bool
}{
	{"device_added", "A device is added", "An admin let a device in, or it came with an invite.", true, change("device")},
	{"device_removed", "A device is removed", "An admin removed a device from the network.", true, change("revoke_device")},
	{"expires_soon", "A device expires soon", "A number of days before a device's end date. Once for each device and date.", true,
		func(e stream.Event) bool { return e.Kind == Soon && e.Action == "expires_soon" }},
	{"access_changed", "Rules, groups or networks change", "Who may open what changed: the rules, a device's groups, or a network behind a device.", false,
		change("policy", "set_groups", "set_route", "remove_route")},
	{"admins_changed", "Who runs the network changes", "Admins, the two-person rule, how people sign in, or the list of servers.", false,
		change("set_admin", "remove_admin", "two_person", "sign_in", "servers")},
	{"proposed", "A change waits for a second admin", "One admin proposed a change that needs another's signature.", false, change("propose")},
	{"change", "Anything is signed", "Every signed change to the network, whatever it is.", false, func(e stream.Event) bool { return e.Kind == stream.Change }},
	{"refused", "This device refuses a connection", "Another device tried something that no rule allows.", true,
		func(e stream.Event) bool { return e.Kind == stream.Refused && e.Inbound != nil && *e.Inbound }},
	{"alarm", "The server may be hiding or forging", "This device was shown a different history than another, is kept behind, or cannot reach a server.", false,
		func(e stream.Event) bool { return e.Kind == stream.Alarm && e.Severity != "info" }},
	{"device_left", "A device stops answering", "A device that was connected to this one is not any more.", true,
		func(e stream.Event) bool { return e.Kind == stream.Device && e.Action == "left" }},
	{"network_moved", "A network moves to another device", "One of several devices that lead to a network stopped answering or came back, so this device now reaches the network through another.", false,
		func(e stream.Event) bool { return e.Kind == stream.Device && e.Action == "network_moved" }},
	{"device_connected", "A device connects", "A device connected to this one.", true,
		func(e stream.Event) bool { return e.Kind == stream.Device && e.Action == "connected" }},
}

func change(actions ...string) func(stream.Event) bool {
	return func(e stream.Event) bool { return e.Kind == stream.Change && slices.Contains(actions, made(e)) }
}

// made is what a signed change did. Under the two-person rule a change is
// made by the second admin's approval, and it counts as what was approved.
func made(e stream.Event) string {
	if e.Action == "approve" && e.Applied != "" {
		return e.Applied
	}
	return e.Action
}

func trigger(event string) int {
	return slices.IndexFunc(Triggers, func(t struct {
		Event, Words, About string
		Device              bool
		match               func(stream.Event) bool
	}) bool {
		return t.Event == event
	})
}

// Subject is the device an event is about, by name, or nothing.
func Subject(e stream.Event) string {
	switch e.Kind {
	case stream.Change:
		if slices.Contains([]string{"device", "revoke_device", "set_expiry", "set_groups"}, made(e)) {
			return e.About
		}
		return ""
	case Soon:
		return e.About
	}
	return e.Peer
}

// Trigger is what starts a workflow.
type Trigger struct {
	Event string `json:"event"`
	// Days is how long before a device's end date "expires_soon" happens.
	Days int `json:"days,omitempty"`
}

// Cond narrows a workflow to some of its trigger's events.
type Cond struct {
	Field string `json:"field"` // device, group, by or text
	Op    string `json:"op"`    // is or is_not
	Value string `json:"value"`
}

// Fields lists what a condition can look at.
var Fields = []struct{ Field, Is, IsNot, About string }{
	{"device", "the device is", "the device is not", "The name of the device the event is about."},
	{"group", "the device is in", "the device is not in", "A group of the device the event is about."},
	{"by", "it was signed by", "it was not signed by", "The admin who signed the change, by name."},
	{"text", "the text contains", "the text does not contain", "Words in what happened, whatever their case."},
}

// Step is one thing a workflow does.
type Step struct {
	Kind string `json:"kind"` // tell or prepare

	// Of tell: the channel, and what to say. Without Text the event says it.
	Channel string `json:"channel,omitempty"`
	Text    string `json:"text,omitempty"`

	// Of prepare: the change, for the device the event is about.
	Change string `json:"change,omitempty"` // remove, renew, add_group or remove_group
	Days   int    `json:"days,omitempty"`   // renew: for how long, from the day it is signed
	Group  string `json:"group,omitempty"`
}

// Changes lists what a workflow can prepare.
var Changes = []struct{ Change, Words, About string }{
	{"remove", "Remove the device", "The device leaves the network once an admin signs."},
	{"renew", "Let the device stay longer", "A new end date, a number of days after the admin signs."},
	{"add_group", "Put the device in a group", "The rules for the group then apply to it."},
	{"remove_group", "Take the device out of a group", "The rules for the group no longer apply to it."},
}

// Flow is one workflow: when this happens, and only if, do these.
type Flow struct {
	Name string  `json:"name"`
	On   Trigger `json:"on"`
	If   []Cond  `json:"if,omitempty"`
	Do   []Step  `json:"do"`
	// Off keeps a workflow without running it.
	Off bool `json:"off,omitempty"`
	// Every is the least number of minutes between two runs. What happens
	// in between is counted and not acted on.
	Every int `json:"every,omitempty"`
}

// Limits on what a device keeps and does.
const (
	MaxFlows    = 50
	MaxSteps    = 8
	MaxConds    = 8
	MaxChannels = 20
	maxText     = 2000
)

var (
	nameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	groupRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
)

// Config is every channel and workflow of a device. It holds addresses and
// passwords, so only the device's own user can read the file.
type Config struct {
	Channels []Channel `json:"channels"`
	Flows    []Flow    `json:"flows"`
}

// Channel returns the channel of a name.
func (c Config) Channel(name string) (Channel, bool) {
	i := slices.IndexFunc(c.Channels, func(x Channel) bool { return x.Name == name })
	if i < 0 {
		return Channel{}, false
	}
	return c.Channels[i], true
}

// Check reports what is wrong with a configuration, in words for the person
// who made it.
func (c *Config) Check() error {
	if len(c.Channels) > MaxChannels {
		return fmt.Errorf("a device keeps up to %d channels", MaxChannels)
	}
	if len(c.Flows) > MaxFlows {
		return fmt.Errorf("a device keeps up to %d workflows", MaxFlows)
	}
	seen := map[string]bool{}
	for i := range c.Channels {
		ch := &c.Channels[i]
		if err := ch.Check(); err != nil {
			return fmt.Errorf("the channel %s: %w", ch.Name, err)
		}
		if seen[ch.Name] {
			return fmt.Errorf("two channels are named %s", ch.Name)
		}
		seen[ch.Name] = true
	}
	seen = map[string]bool{}
	for i := range c.Flows {
		f := &c.Flows[i]
		if err := f.check(*c); err != nil {
			return fmt.Errorf("the workflow %s: %w", f.Name, err)
		}
		if seen[f.Name] {
			return fmt.Errorf("two workflows are named %s", f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

func (f *Flow) check(c Config) error {
	if !nameRE.MatchString(f.Name) {
		return fmt.Errorf("%q cannot be a name: use lower-case letters, digits and hyphens, such as tell-me-about-new-devices", f.Name)
	}
	t := trigger(f.On.Event)
	if t < 0 {
		return fmt.Errorf("%q is not something that happens", f.On.Event)
	}
	if f.On.Event == "expires_soon" {
		if f.On.Days == 0 {
			f.On.Days = 7
		}
		if f.On.Days < 1 || f.On.Days > 365 {
			return errors.New("the days before a device expires are 1 to 365")
		}
	} else {
		f.On.Days = 0
	}
	if f.Every < 0 || f.Every > 7*24*60 {
		return errors.New("the least time between two runs is up to a week")
	}
	if len(f.If) > MaxConds {
		return fmt.Errorf("a workflow has up to %d conditions", MaxConds)
	}
	for i := range f.If {
		k := &f.If[i]
		k.Value = strings.TrimSpace(k.Value)
		if !slices.ContainsFunc(Fields, func(x struct{ Field, Is, IsNot, About string }) bool { return x.Field == k.Field }) {
			return fmt.Errorf("%q is not something a condition can look at", k.Field)
		}
		if k.Op != "is" && k.Op != "is_not" {
			return fmt.Errorf("a condition says is or is_not, not %q", k.Op)
		}
		if k.Value == "" || len(k.Value) > 200 || strings.ContainsAny(k.Value, "\r\n") {
			return errors.New("a condition needs a value on one line")
		}
		if (k.Field == "device" || k.Field == "group") && !Triggers[t].Device {
			return fmt.Errorf("%q names no device, so a condition cannot ask about one", Triggers[t].Words)
		}
	}
	if len(f.Do) == 0 {
		return errors.New("it does nothing yet: add something to tell or to prepare")
	}
	if len(f.Do) > MaxSteps {
		return fmt.Errorf("a workflow has up to %d steps", MaxSteps)
	}
	for i := range f.Do {
		s := &f.Do[i]
		switch s.Kind {
		case "tell":
			if _, ok := c.Channel(s.Channel); !ok {
				if s.Channel == "" {
					return errors.New("a step that tells needs a channel")
				}
				return fmt.Errorf("there is no channel named %s", s.Channel)
			}
			if len(s.Text) > maxText {
				return fmt.Errorf("a message has up to %d characters", maxText)
			}
			s.Change, s.Days, s.Group = "", 0, ""
		case "prepare":
			if !Triggers[t].Device {
				return fmt.Errorf("%q names no device, so there is no change to prepare for one", Triggers[t].Words)
			}
			switch s.Change {
			case "remove":
				s.Days, s.Group = 0, ""
			case "renew":
				if s.Days == 0 {
					s.Days = 90
				}
				if s.Days < 1 || s.Days > 3650 {
					return errors.New("a device is renewed for 1 to 3650 days")
				}
				s.Group = ""
			case "add_group", "remove_group":
				if !groupRE.MatchString(s.Group) {
					return fmt.Errorf("%q cannot be a group: use lower-case letters, digits and hyphens", s.Group)
				}
				s.Days = 0
			default:
				return fmt.Errorf("%q is not a change a workflow can prepare", s.Change)
			}
			s.Channel, s.Text = "", ""
		default:
			return fmt.Errorf("a step tells or prepares; %q is neither", s.Kind)
		}
	}
	return nil
}

// Member is a device of the network, as far as workflows need to know it.
type Member struct {
	Name    string
	Groups  []string
	Expires time.Time
	Guest   bool
}

// matches reports whether e starts f. groups gives the groups of a device,
// also of one that has just been removed.
func (f Flow) matches(e stream.Event, groups func(string) []string) bool {
	t := trigger(f.On.Event)
	if t < 0 || !Triggers[t].match(e) {
		return false
	}
	if f.On.Event == "expires_soon" && e.Count != f.On.Days {
		return false // made for a workflow that asks for another number of days
	}
	for _, k := range f.If {
		var yes bool
		switch k.Field {
		case "device":
			yes = Subject(e) == k.Value
		case "group":
			yes = slices.Contains(groups(Subject(e)), k.Value)
		case "by":
			yes = e.By == k.Value
		case "text":
			yes = strings.Contains(strings.ToLower(e.Text), strings.ToLower(k.Value))
		}
		if yes != (k.Op == "is") {
			return false
		}
	}
	return true
}

// Message is what a channel is asked to pass on.
type Message struct {
	Flow  string       `json:"flow"`
	Text  string       `json:"text"`
	Event stream.Event `json:"event"`
}

// say is what a step tells about an event: its own words, with the event's
// filled in, or the event's. What comes from the event goes through safe
// first, if there is one: some of it was written by other computers.
func (s Step) say(flow string, e stream.Event, safe func(string) string) string {
	if safe == nil {
		safe = func(s string) string { return s }
	}
	if strings.TrimSpace(s.Text) == "" {
		return safe(e.Text)
	}
	return strings.NewReplacer(
		"{text}", safe(e.Text), "{device}", safe(Subject(e)), "{network}", safe(e.Network), "{reporter}", safe(e.Reporter),
		"{by}", safe(e.By), "{time}", e.Time.UTC().Format("2 Jan 2006 15:04 UTC"), "{workflow}", flow,
	).Replace(s.Text)
}

// safe is how a channel wants an event's words written, or nil. A chat reads
// <…> as a link or as a call to everybody, and what a server answered or a
// device is named must not become one.
func (c Channel) safe() func(string) string {
	if c.Kind != "slack" {
		return nil
	}
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
}

// Draft is a change that a workflow prepared. It is a note, not a change:
// nothing happens until an admin signs the change it describes.
type Draft struct {
	ID     string    `json:"id"`
	Flow   string    `json:"flow"`
	Made   time.Time `json:"made"`
	Change string    `json:"change"`
	Device string    `json:"device"`
	Days   int       `json:"days,omitempty"`
	Group  string    `json:"group,omitempty"`
	// Why is what happened, in the event's words.
	Why string `json:"why"`
	// Expires is the device's end date when this was prepared. A renewal is
	// done with once that date has changed.
	Expires time.Time `json:"expires,omitzero"`
}

// Text says what the draft asks for.
func (d Draft) Text() string {
	switch d.Change {
	case "remove":
		return "Remove " + d.Device
	case "renew":
		return fmt.Sprintf("Let %s stay for %d more days", d.Device, d.Days)
	case "add_group":
		return fmt.Sprintf("Put %s in the group %s", d.Device, d.Group)
	case "remove_group":
		return fmt.Sprintf("Take %s out of the group %s", d.Device, d.Group)
	}
	return d.Change + " " + d.Device
}

// settled reports whether there is nothing left to sign: the change was
// made, by whoever, or the device it is for has gone.
func (d Draft) settled(members map[string]Member, now time.Time) bool {
	m, ok := members[d.Device]
	switch {
	case now.Sub(d.Made) > 30*24*time.Hour:
		return true
	case !ok:
		return true
	case d.Change == "renew":
		return !m.Expires.Equal(d.Expires)
	case d.Change == "add_group":
		return slices.Contains(m.Groups, d.Group)
	case d.Change == "remove_group":
		return !slices.Contains(m.Groups, d.Group)
	}
	return false
}

// Channel is one place to tell: a chat, a web address or a mailbox.
type Channel struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // slack, web or email
	// URL is the chat's webhook, the web address, or the mail server as
	// smtp://host:587 or smtps://host:465.
	URL string `json:"url"`
	// User and Secret sign in to the mail server. For a web address Secret
	// is what goes in the Authorization header.
	User   string `json:"user,omitempty"`
	Secret string `json:"secret,omitempty"`
	// Sign is a secret shared with a web address, which can then check that
	// a request comes from this device.
	Sign string   `json:"sign,omitempty"`
	From string   `json:"from,omitempty"`
	To   []string `json:"to,omitempty"`
	// Plain allows sending without encryption to an address that is not on
	// this computer or its own network.
	Plain bool      `json:"plain,omitempty"`
	Made  time.Time `json:"made"`
}

// ChannelKinds lists the kinds of channel, with what each needs.
var ChannelKinds = []struct{ Kind, Name, Needs string }{
	{"slack", "Slack", "an incoming webhook address; Mattermost and Rocket.Chat take the same"},
	{"web", "A web address", "an address that accepts a POST of JSON"},
	{"email", "Email", "a mail server, an account on it, and who to write to"},
}

// Check reports what is wrong with a channel.
func (c *Channel) Check() error {
	if !nameRE.MatchString(c.Name) {
		return fmt.Errorf("%q cannot be a name: use lower-case letters, digits and hyphens, such as team-chat", c.Name)
	}
	all := c.URL + c.User + c.Secret + c.Sign + c.From + strings.Join(c.To, "")
	if strings.ContainsAny(all, "\r\n") {
		return errors.New("nothing in a channel can span lines")
	}
	if len(all) > 4000 || len(c.User) > 200 || strings.ContainsFunc(c.User, unicode.IsControl) {
		return errors.New("an account's name is up to 200 characters, and a channel's settings up to 4000")
	}
	switch c.Kind {
	case "slack", "web":
		probe := stream.Dest{Name: c.Name, Kind: "http", URL: c.URL, Plain: c.Plain}
		if err := probe.Check(); err != nil {
			return errors.New(strings.Replace(err.Error(), "an HTTP endpoint", "it", 1))
		}
		c.User, c.From, c.To = "", "", nil
		if c.Kind == "slack" {
			c.Secret, c.Sign = "", ""
		}
	case "email":
		u, err := url.Parse(c.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("a mail server looks like smtp://mail.example.com:587 or smtps://mail.example.com:465")
		}
		if u.Port() == "" {
			u.Host += map[string]string{"smtp": ":587", "smtps": ":465"}[u.Scheme]
			c.URL = u.String()
		}
		from, err := mail.ParseAddress(c.From)
		if err != nil {
			return errors.New("it needs the address the mail comes from, such as knock@example.com")
		}
		c.From = from.Address
		if len(c.To) == 0 || len(c.To) > 20 {
			return errors.New("it needs who to write to: 1 to 20 addresses")
		}
		for i, to := range c.To {
			a, err := mail.ParseAddress(to)
			if err != nil {
				return fmt.Errorf("%q is not an email address", to)
			}
			c.To[i] = a.Address
		}
		if (c.User == "") != (c.Secret == "") {
			return errors.New("signing in to the mail server takes an account and its password, or neither")
		}
		c.Sign = ""
	default:
		return fmt.Errorf("%q is not a kind of channel", c.Kind)
	}
	return nil
}

// Where says where a channel leads, without anything secret: a webhook's
// address holds a token, so only its host is said.
func (c Channel) Where() string {
	u, _ := url.Parse(c.URL)
	host := ""
	if u != nil {
		host = u.Hostname()
	}
	switch c.Kind {
	case "slack":
		return "a chat at " + host
	case "email":
		return strings.Join(c.To, ", ") + " by " + host
	}
	return host
}
