package flow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/stream"
)

// The files in a device's directory.
const (
	File      = "workflows.json"
	stateFile = "workflows-state.json"
)

// Load reads a device's channels and workflows. None is not an error.
func Load(dir string) (Config, error) {
	var c Config
	b, err := os.ReadFile(filepath.Join(dir, File))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s cannot be read: %w", File, err)
	}
	if err := c.Check(); err != nil {
		return c, fmt.Errorf("%s: %w", File, err)
	}
	return c, nil
}

// Save writes the channels and workflows so that a crash leaves the old or
// the new file.
func (c Config) Save(dir string) error {
	if c.Channels == nil {
		c.Channels = []Channel{}
	}
	if c.Flows == nil {
		c.Flows = []Flow{}
	}
	return stream.SaveFile(dir, File, c)
}

// Source is what a device knows: the changes it verified, and who is in the
// network according to them.
type Source interface {
	// Changes returns up to max changes from number from on, and how many
	// changes there are in all.
	Changes(from, max int) (events []stream.Event, total int, err error)
	Members() []Member
	// Here names the network and this device, for events that a clock makes.
	Here() (network, device string)
}

// Status is how a workflow is doing.
type Status struct {
	Name string `json:"name"`
	Off  bool   `json:"off,omitempty"`
	Runs int    `json:"runs"`
	// Held counts what happened too soon after a run to be acted on.
	Held    int       `json:"held,omitempty"`
	Last    time.Time `json:"last,omitzero"`
	Waiting int       `json:"waiting,omitempty"` // messages not delivered yet
	// Dropped counts messages that were let go because too many waited.
	Dropped int       `json:"dropped,omitempty"`
	Error   string    `json:"error,omitempty"`
	Since   time.Time `json:"failing_since,omitzero"`
}

// Place is a channel as it may be shown: without its address or password.
type Place struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Where string `json:"where"`
}

type counters struct {
	Runs    int       `json:"runs"`
	Held    int       `json:"held,omitempty"`
	Dropped int       `json:"dropped,omitempty"`
	Last    time.Time `json:"last,omitzero"`
	// From is the number of the first change the workflow acts on: the one
	// after it was made, or switched on again. Off is how it was last seen.
	From int  `json:"from"`
	Off  bool `json:"off,omitempty"`

	// fails is, for each channel, what went wrong with the last message.
	fails map[string]failure
}

type failure struct {
	text  string
	since time.Time
}

// problem is what goes wrong with a workflow's messages, and since when.
func (c *counters) problem() (string, time.Time) {
	var text []string
	var since time.Time
	for _, name := range slices.Sorted(maps.Keys(c.fails)) {
		f := c.fails[name]
		text = append(text, f.text)
		if since.IsZero() || f.since.Before(since) {
			since = f.since
		}
	}
	return strings.Join(text, "; "), since
}

// saved is what is remembered between runs.
type saved struct {
	// Next is the number of the first change not looked at yet.
	Next  *int                 `json:"next"`
	Flows map[string]*counters `json:"flows"`
	// Told is, for a workflow and a device, the end date that was last
	// acted on: one notice for each date.
	Told   map[string]int64 `json:"told,omitempty"`
	Drafts []Draft          `json:"drafts,omitempty"`
}

// job is a message on its way.
type job struct {
	flow    string
	channel string
	msg     Message
	tries   int
	after   time.Time
}

const (
	batch     = 200
	maxQueue  = 2000
	maxJobs   = 500
	maxDrafts = 200
	maxTries  = 6
)

// Runner runs the workflows of a device.
type Runner struct {
	loading sync.Mutex // one reload at a time
	dir     string
	src     Source
	// Tick is how often the runner looks for news and for a changed
	// configuration. Tests shorten it.
	Tick time.Duration

	mu     sync.Mutex
	cfg    Config
	stamp  time.Time
	loaded bool
	bad    string
	st     saved
	queue  []stream.Event    // what is not a change, and not looked at yet
	jobs   []job             // messages not delivered yet
	going  []job             // messages that are being delivered now
	known  map[string]Member // the members at the last look, so that a removed device still has its groups
	dirty  bool
	wake   chan struct{}
	now    func() time.Time
	send   func(context.Context, Channel, Message) error
}

// NewRunner makes a runner for the workflows in dir.
func NewRunner(dir string, src Source) *Runner {
	return &Runner{dir: dir, src: src, Tick: 5 * time.Second, wake: make(chan struct{}, 1), now: time.Now,
		send: func(ctx context.Context, c Channel, m Message) error { return c.Send(ctx, m) }}
}

// Active reports whether any workflow would act on an event.
func (r *Runner) Active() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.cfg.Flows, func(f Flow) bool { return !f.Off })
}

// Add hands the runner what this device saw that is not a change.
func (r *Runner) Add(events ...stream.Event) {
	if len(events) == 0 {
		return
	}
	r.mu.Lock()
	if slices.ContainsFunc(r.cfg.Flows, func(f Flow) bool { return !f.Off }) {
		for _, e := range events {
			if len(r.queue) >= maxQueue {
				// The oldest goes, but an alarm goes last: a scan that fills
				// the queue with refusals must not push one out.
				i := max(0, slices.IndexFunc(r.queue, func(q stream.Event) bool { return q.Kind != stream.Alarm }))
				r.queue = slices.Delete(r.queue, i, i+1)
			}
			r.queue = append(r.queue, e)
		}
	}
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Status says how each workflow is doing.
func (r *Runner) Status() []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Status, 0, len(r.cfg.Flows))
	for _, f := range r.cfg.Flows {
		s := Status{Name: f.Name, Off: f.Off}
		if c := r.st.Flows[f.Name]; c != nil {
			s.Runs, s.Held, s.Dropped, s.Last = c.Runs, c.Held, c.Dropped, c.Last
			s.Error, s.Since = c.problem()
		}
		for _, list := range [][]job{r.jobs, r.going} {
			for _, j := range list {
				if j.flow == f.Name {
					s.Waiting++
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// Places lists the channels, without what is secret about them.
func (r *Runner) Places() []Place {
	r.mu.Lock()
	defer r.mu.Unlock()
	return places(r.cfg)
}

func places(c Config) []Place {
	out := make([]Place, 0, len(c.Channels))
	for _, ch := range c.Channels {
		out = append(out, Place{ch.Name, ch.Kind, ch.Where()})
	}
	return out
}

// Places lists a configuration's channels, without what is secret.
func (c Config) Places() []Place { return places(c) }

// Flows returns the workflows as they are in use. They hold nothing secret.
func (r *Runner) Flows() []Flow {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.cfg.Flows)
}

// Drafts returns the changes that wait for an admin.
func (r *Runner) Drafts() []Draft {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.st.Drafts)
}

// Problem says why the workflows are not in use, if they are not.
func (r *Runner) Problem() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bad
}

// Refresh takes the configuration again if its file changed, so that
// whoever asks next is told what was just saved.
func (r *Runner) Refresh() { r.reload() }

// reload takes the configuration again if its file changed.
func (r *Runner) reload() {
	r.loading.Lock()
	defer r.loading.Unlock()
	var stamp time.Time
	if fi, err := os.Stat(filepath.Join(r.dir, File)); err == nil {
		stamp = fi.ModTime()
	}
	r.mu.Lock()
	same := r.loaded && stamp.Equal(r.stamp)
	r.mu.Unlock()
	if same {
		return
	}
	c, err := Load(r.dir)
	var st saved
	first := false
	r.mu.Lock()
	first = !r.loaded
	r.mu.Unlock()
	if first {
		if b, err := os.ReadFile(filepath.Join(r.dir, stateFile)); err == nil {
			json.Unmarshal(b, &st)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if first {
		r.st = st
	}
	r.loaded, r.stamp = true, stamp
	if err != nil {
		// What was in use stays in use: a file that cannot be read must not
		// silence an alarm.
		r.bad = err.Error()
		return
	}
	r.bad = ""
	r.cfg = c
	if r.st.Flows == nil {
		r.st.Flows = map[string]*counters{}
	}
	if r.st.Told == nil {
		r.st.Told = map[string]int64{}
	}
	has := func(name string) bool {
		return slices.ContainsFunc(c.Flows, func(f Flow) bool { return f.Name == name })
	}
	for name, k := range r.st.Flows {
		if !has(name) {
			delete(r.st.Flows, name)
			r.dirty = true
			continue
		}
		for channel := range k.fails {
			if _, ok := c.Channel(channel); !ok {
				delete(k.fails, channel)
			}
		}
	}
	for key := range r.st.Told {
		if flow, _, _ := strings.Cut(key, "\x00"); !has(flow) {
			delete(r.st.Told, key)
			r.dirty = true
		}
	}
	// Messages for a channel that is gone have nowhere to go.
	r.jobs = slices.DeleteFunc(r.jobs, func(j job) bool { _, ok := c.Channel(j.channel); return !ok })
}

// adopt gives each workflow that is new, or was switched on again, the place
// in the log from which it acts: what was signed before is not its business.
// It returns the names of those workflows.
func (r *Runner) adopt() map[string]bool {
	r.mu.Lock()
	var need []string
	for _, f := range r.cfg.Flows {
		c := r.st.Flows[f.Name]
		switch {
		case c == nil || (c.Off && !f.Off):
			need = append(need, f.Name)
		case f.Off && !c.Off:
			c.Off, r.dirty = true, true
		}
	}
	r.mu.Unlock()
	if len(need) == 0 {
		return nil
	}
	// Until the log can be counted, these workflows do not run.
	_, total, err := r.src.Changes(0, 0)
	if err != nil {
		return nil
	}
	fresh := map[string]bool{}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.cfg.Flows {
		if !slices.Contains(need, f.Name) {
			continue
		}
		c := r.st.Flows[f.Name]
		if c == nil {
			c = &counters{}
			r.st.Flows[f.Name] = c
		}
		c.From, c.Off, r.dirty = total, f.Off, true
		fresh[f.Name] = true
	}
	return fresh
}

// Run runs the workflows until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	t := time.NewTicker(r.Tick)
	defer t.Stop()
	for {
		r.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.wake:
		}
	}
}

// Flush looks once more, after Run has ended: a device that was just removed
// still says so.
func (r *Runner) Flush(ctx context.Context) { r.step(ctx) }

// step looks once at everything that is new.
func (r *Runner) step(ctx context.Context) {
	r.reload()
	fresh := r.adopt()
	now := r.now()
	r.mu.Lock()
	idle := !slices.ContainsFunc(r.cfg.Flows, func(f Flow) bool { return !f.Off })
	known := maps.Clone(r.known)
	r.mu.Unlock()
	if known == nil {
		known = map[string]Member{}
	}
	// Who is in the network is asked after the changes were read, so that a
	// device is known by the time its own arrival is looked at. One that is
	// gone keeps the groups it had.
	var members map[string]Member
	look := func() {
		maps.Copy(known, members)
		members = map[string]Member{}
		for _, m := range r.src.Members() {
			members[m.Name] = m
		}
	}
	look()
	groups := func(name string) []string {
		if m, ok := members[name]; ok {
			return m.Groups
		}
		return known[name].Groups
	}

	// The changes. With no workflow to run they are passed over.
	for {
		r.mu.Lock()
		next := r.st.Next
		r.mu.Unlock()
		from, max := 0, batch
		if next != nil {
			from = *next
		}
		if next == nil || idle {
			max = 0
		}
		events, total, err := r.src.Changes(from, max)
		if err != nil {
			break
		}
		if len(events) > 0 {
			look()
		}
		for _, e := range events {
			r.handle(e, groups, members, now, nil)
		}
		to := from + len(events)
		if next == nil || idle || to > total {
			to = total
		}
		r.mu.Lock()
		if r.st.Next == nil || *r.st.Next != to {
			r.st.Next, r.dirty = &to, true
		}
		r.mu.Unlock()
		if to >= total || len(events) == 0 {
			break
		}
	}

	// What was seen. A workflow that is new in this look was not there yet
	// when these were.
	r.mu.Lock()
	queue := r.queue
	r.queue = nil
	r.mu.Unlock()
	for _, e := range queue {
		r.handle(e, groups, members, now, func(f Flow) bool { return !fresh[f.Name] })
	}

	// What a clock says: devices that expire soon. Each workflow is told for
	// itself, once it may run again, and a date counts as told when it ran.
	r.mu.Lock()
	flows := slices.Clone(r.cfg.Flows)
	r.mu.Unlock()
	for _, f := range flows {
		if f.Off || f.On.Event != "expires_soon" {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(members)) {
			m := members[name]
			key := f.Name + "\x00" + m.Name
			until := m.Expires.Sub(now)
			r.mu.Lock()
			told := r.st.Told[key]
			r.mu.Unlock()
			if m.Expires.IsZero() || until <= 0 || until > time.Duration(f.On.Days)*24*time.Hour || told == m.Expires.Unix() || r.resting(f, now) {
				continue
			}
			left := int(until.Hours()/24 + 0.5)
			in := fmt.Sprintf("in %d days", left)
			if until < 36*time.Hour {
				in = fmt.Sprintf("in %d hours", max(1, int(until.Hours())))
			}
			network, here := r.src.Here()
			e := stream.Event{ID: stream.NewID(), Time: now, Kind: Soon, Action: "expires_soon", Severity: "warning", About: m.Name, Count: f.On.Days, Network: network, Reporter: here,
				Text: fmt.Sprintf("%s expires on %s, %s. It can open nothing after that until an admin renews it.", m.Name, m.Expires.UTC().Format("2 Jan 2006"), in)}
			if r.handle(e, groups, members, now, func(x Flow) bool { return x.Name == f.Name }) {
				r.mu.Lock()
				r.st.Told[key], r.dirty = m.Expires.Unix(), true
				r.mu.Unlock()
			}
		}
	}

	// Drafts with nothing left to sign, and notices for devices that are gone.
	r.mu.Lock()
	n := len(r.st.Drafts)
	r.st.Drafts = slices.DeleteFunc(r.st.Drafts, func(d Draft) bool { return d.settled(members, now) })
	if len(r.st.Drafts) != n {
		r.dirty = true
	}
	for key := range r.st.Told {
		if _, ok := members[lastPart(key)]; !ok && len(members) > 0 {
			delete(r.st.Told, key)
			r.dirty = true
		}
	}
	r.known = members
	r.mu.Unlock()

	// What was looked at is written down before anything is sent: sending
	// can take long, and a device that stops meanwhile must not act on the
	// same change again when it starts. The messages that wait are then lost.
	r.mu.Lock()
	var b []byte
	if r.dirty {
		b, _ = json.Marshal(r.st)
	}
	r.dirty = false
	r.mu.Unlock()
	if b != nil {
		if err := stream.SaveFile(r.dir, stateFile, json.RawMessage(b)); err != nil {
			r.mu.Lock()
			r.dirty = true // and again at the next look
			r.mu.Unlock()
		}
	}

	r.deliver(ctx)
}

func lastPart(key string) string {
	for i := len(key) - 1; i >= 0; i-- {
		if key[i] == 0 {
			return key[i+1:]
		}
	}
	return key
}

// resting reports whether a workflow may not run now: it is not in use yet,
// or it ran too short a while ago.
func (r *Runner) resting(f Flow, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.st.Flows[f.Name]
	return c == nil || c.Off || f.Every > 0 && !c.Last.IsZero() && now.Sub(c.Last) < time.Duration(f.Every)*time.Minute
}

func draftID() string {
	id := make([]byte, 8)
	rand.Read(id)
	return "draft-" + hex.EncodeToString(id)
}

// handle gives one event to every workflow it starts, of those that want
// says to ask, and reports whether any ran.
func (r *Runner) handle(e stream.Event, groups func(string) []string, members map[string]Member, now time.Time, want func(Flow) bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ran := false
	for _, f := range r.cfg.Flows {
		c := r.st.Flows[f.Name]
		// One that is new or was off waits for adopt to say from where it acts.
		if f.Off || c == nil || c.Off || (want != nil && !want(f)) || (e.Seq != nil && *e.Seq < c.From) || !f.matches(e, groups) {
			continue
		}
		r.dirty = true
		if f.Every > 0 && !c.Last.IsZero() && now.Sub(c.Last) < time.Duration(f.Every)*time.Minute {
			c.Held++
			continue
		}
		c.Runs++
		c.Last = now
		ran = true
		for _, s := range f.Do {
			switch s.Kind {
			case "tell":
				ch, ok := r.cfg.Channel(s.Channel)
				if !ok {
					continue
				}
				if len(r.jobs) >= maxJobs {
					// The oldest goes, but an alarm goes last.
					i := max(0, slices.IndexFunc(r.jobs, func(j job) bool { return j.msg.Event.Kind != stream.Alarm }))
					if k := r.st.Flows[r.jobs[i].flow]; k != nil {
						k.Dropped++
					}
					r.jobs = slices.Delete(r.jobs, i, i+1)
				}
				r.jobs = append(r.jobs, job{flow: f.Name, channel: s.Channel, msg: Message{Flow: f.Name, Text: s.say(f.Name, e, ch.safe()), Event: e}})
			case "prepare":
				device := Subject(e)
				m, ok := members[device]
				if !ok {
					continue // nothing to prepare for a device that is not in the network
				}
				d := Draft{Flow: f.Name, Made: now, Change: s.Change, Device: device, Days: s.Days, Group: s.Group, Why: e.Text, Expires: m.Expires}
				if d.settled(members, now) {
					continue
				}
				if i := slices.IndexFunc(r.st.Drafts, func(x Draft) bool {
					return x.Change == d.Change && x.Device == d.Device && x.Group == d.Group
				}); i >= 0 {
					// It waits already. After a day it is asked again as a
					// new one, so that one that was put aside on a dashboard
					// shows again when its reason comes back.
					if x := &r.st.Drafts[i]; now.Sub(x.Made) >= 24*time.Hour {
						d.ID = draftID()
						*x = d
					}
					continue
				}
				if len(r.st.Drafts) >= maxDrafts {
					continue
				}
				d.ID = draftID()
				r.st.Drafts = append(r.st.Drafts, d)
			}
		}
	}
	return ran
}

// deliver sends the messages that are due, each channel for itself, so that
// one that does not answer holds up only its own.
func (r *Runner) deliver(ctx context.Context) {
	now := r.now()
	r.mu.Lock()
	jobs := r.jobs
	r.jobs = nil
	r.going = jobs
	cfg := r.cfg
	r.mu.Unlock()
	// A channel that is waiting to be tried again is left alone with all its
	// messages, so that they arrive in the order they were made.
	waits := map[string]bool{}
	for _, j := range jobs {
		if j.after.After(now) {
			waits[j.channel] = true
		}
	}
	var keep []job
	due := map[string][]job{}
	for _, j := range jobs {
		if waits[j.channel] || ctx.Err() != nil {
			keep = append(keep, j)
		} else {
			due[j.channel] = append(due[j.channel], j)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for name, list := range due {
		ch, ok := cfg.Channel(name)
		if !ok {
			continue
		}
		wg.Go(func() {
			left := r.sendAll(ctx, ch, list)
			mu.Lock()
			keep = append(keep, left...)
			mu.Unlock()
		})
	}
	wg.Wait()
	r.mu.Lock()
	r.going = nil
	r.jobs = slices.DeleteFunc(append(keep, r.jobs...), func(j job) bool { _, ok := r.cfg.Channel(j.channel); return !ok })
	r.mu.Unlock()
}

// sendAll sends a channel its messages in order and returns those to keep. A
// message the channel refuses is given up. When the channel does not answer
// or says to come back, that counts for every message that waits for it:
// each is tried again later, with longer and longer waits, a few times.
func (r *Runner) sendAll(ctx context.Context, ch Channel, list []job) []job {
	for i, j := range list {
		if ctx.Err() != nil {
			return list[i:]
		}
		err := r.send(ctx, ch, j.msg)
		if ctx.Err() != nil && err != nil {
			return list[i:]
		}
		now := r.now()
		var no stream.Rejected
		switch {
		case err == nil:
			r.note(j.flow, ch.Name, "", now)
			continue
		case errors.As(err, &no):
			r.note(j.flow, ch.Name, fmt.Sprintf("a message for %s was given up: %v", ch.Name, err), now)
			continue
		}
		var left []job
		for _, w := range list[i:] {
			if w.tries++; w.tries >= maxTries {
				r.note(w.flow, ch.Name, fmt.Sprintf("a message for %s was given up: %v", ch.Name, err), now)
				continue
			}
			w.after = now.Add(min(time.Hour, 30*time.Second<<w.tries))
			r.note(w.flow, ch.Name, fmt.Sprintf("%s did not take a message, and knock tries again: %v", ch.Name, err), now)
			left = append(left, w)
		}
		return left
	}
	return nil
}

// note keeps what went wrong with a workflow's last message to a channel, or
// with no text that it arrived.
func (r *Runner) note(flow, channel, text string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.st.Flows[flow]
	if c == nil {
		return
	}
	if text == "" {
		delete(c.fails, channel)
		return
	}
	if c.fails == nil {
		c.fails = map[string]failure{}
	}
	f := failure{text, now}
	if old, ok := c.fails[channel]; ok {
		f.since = old.since
	}
	c.fails[channel] = f
}

// Sample is an event of the kind that starts a workflow, for trying one out.
func Sample(f Flow, network, reporter string) stream.Event {
	in, seq := true, 0
	e := stream.Event{ID: stream.NewID(), Time: time.Now(), Network: network, Reporter: reporter, Severity: "info", By: "an admin"}
	device := "example-device"
	for _, k := range f.If {
		if k.Field == "device" && k.Op == "is" {
			device = k.Value
		}
		if k.Field == "by" && k.Op == "is" {
			e.By = k.Value
		}
	}
	switch f.On.Event {
	case "device_added":
		e.Kind, e.Action, e.About, e.Text, e.Seq = stream.Change, "device", device, "Added "+device+" at 100.80.0.9, in no group", &seq
	case "device_removed":
		e.Kind, e.Action, e.About, e.Text, e.Seq = stream.Change, "revoke_device", device, "Removed "+device, &seq
	case "expires_soon":
		e.Kind, e.Action, e.About, e.Count, e.By = Soon, "expires_soon", device, f.On.Days, ""
		e.Text = fmt.Sprintf("%s expires on %s, in %d days. It can open nothing after that until an admin renews it.", device, time.Now().AddDate(0, 0, f.On.Days).UTC().Format("2 Jan 2006"), f.On.Days)
	case "access_changed":
		e.Kind, e.Action, e.Text, e.Seq = stream.Change, "policy", "Changed the rules", &seq
	case "admins_changed":
		e.Kind, e.Action, e.About, e.Text, e.Seq = stream.Change, "set_admin", "sam", "Made sam an admin", &seq
	case "proposed":
		e.Kind, e.Action, e.Text, e.Seq = stream.Change, "propose", "Proposed, for a second admin to approve: remove "+device, &seq
	case "refused":
		e.Kind, e.Action, e.Severity, e.Peer, e.Service, e.Inbound, e.Count, e.By = stream.Refused, "inbound", "warning", device, "tcp/22", &in, 1, ""
		e.Text = "Refused tcp/22 from " + device + ": no rule allows it"
	case "alarm":
		e.Kind, e.Action, e.Severity, e.Peer, e.By = stream.Alarm, "behind", "warning", device, ""
		e.Text = device + " has had changes for 2m0s that this device was not given. A server may be holding something back, such as a removal."
	case "device_left":
		e.Kind, e.Action, e.Peer, e.By, e.Text = stream.Device, "left", device, "", device+" is no longer connected to this device"
	case "device_connected":
		e.Kind, e.Action, e.Peer, e.By, e.Text = stream.Device, "connected", device, "", device+" connected to this device (directly)"
	case "network_moved":
		e.Kind, e.Action, e.Severity, e.Route, e.Peer, e.By = stream.Device, "network_moved", "warning", "office", device, ""
		e.Text = "The network office is now reached through " + device + ". Before it was nas: does not answer. What was open through it has to be opened again."
	default:
		e.Kind, e.Action, e.Text, e.Seq = stream.Change, "policy", "Changed the rules", &seq
	}
	return e
}

// Try runs the steps of one workflow once, with a sample event. Messages are
// sent; a change is not prepared but described. It returns what each step
// did, and an error for the first that failed.
func Try(ctx context.Context, c Config, name, network, reporter string) ([]string, error) {
	i := slices.IndexFunc(c.Flows, func(f Flow) bool { return f.Name == name })
	if i < 0 {
		return nil, fmt.Errorf("there is no workflow named %q", name)
	}
	f := c.Flows[i]
	e := Sample(f, network, reporter)
	var did []string
	for _, s := range f.Do {
		switch s.Kind {
		case "tell":
			ch, _ := c.Channel(s.Channel)
			// Whatever the workflow says in its own words, a trial says that it is one.
			text := "This is a test of the workflow " + f.Name + ", and nothing happened. A real message would say: " + s.say(f.Name, e, ch.safe())
			if err := ch.Send(ctx, Message{Flow: f.Name, Text: text, Event: e}); err != nil {
				return did, fmt.Errorf("%s did not take the test message: %w", s.Channel, err)
			}
			did = append(did, "A test message went to "+s.Channel+" ("+ch.Where()+").")
		case "prepare":
			d := Draft{Change: s.Change, Device: "the device", Days: s.Days, Group: s.Group}
			did = append(did, "It would prepare this for an admin to sign: "+d.Text()+".")
		}
	}
	return did, nil
}
