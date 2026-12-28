// Package stream sends what a device saw to a log system: Datadog, Elastic,
// Wazuh, any syslog collector, any HTTP endpoint or a file.
//
// The device does the sending, not the server. A change is sent only after
// this device verified its signature and its place in the log, so a server
// cannot invent an event, and one that hides a change from this device is
// what the alarms are for. Each change carries its hash: two devices that
// report different hashes for one number have been shown different histories.
package stream

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Kinds of event, and what a person calls them when choosing what to send.
const (
	Change  = "change"  // a signed change to the network, verified here
	Refused = "refused" // traffic that this device refused
	Alarm   = "alarm"   // a sign that this device is not being told everything
	Device  = "device"  // another device came or went, as seen from here
	test    = "test"
)

// Kinds lists what a destination can ask for, with the word for each.
var Kinds = []struct{ Kind, Word, About string }{
	{Change, "changes", "every signed change: devices, rules, groups, admins, networks"},
	{Refused, "refused", "connections this device refused"},
	{Alarm, "alarms", "signs that the server hides or forges something, and expiry"},
	{Device, "devices", "other devices connecting to this one and leaving"},
}

// Event is one thing that happened, as the reporting device saw or verified it.
type Event struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Action   string    `json:"action"`
	Severity string    `json:"severity"` // info, warning or critical
	Text     string    `json:"text"`
	Network  string    `json:"network"`
	Reporter string    `json:"reporter"` // the device that says so

	// Of a change: its number in the log, its hash, who signed it and what
	// it is about.
	Seq   *int   `json:"seq,omitempty"`
	Hash  string `json:"hash,omitempty"`
	By    string `json:"by,omitempty"`
	About string `json:"about,omitempty"`
	// Applied is, where a second admin approved a change, what that change is.
	Applied string `json:"applied,omitempty"`

	// Of refused traffic and of devices that come and go.
	Peer    string `json:"peer,omitempty"`
	Route   string `json:"route,omitempty"`
	Service string `json:"service,omitempty"`
	Inbound *bool  `json:"inbound,omitempty"`
	Count   int    `json:"count,omitempty"`
	Path    string `json:"path,omitempty"`
}

// NewID names an event that has no hash of its own.
func NewID() string {
	b := make([]byte, 10)
	rand.Read(b)
	return "evt-" + hex.EncodeToString(b)
}

// Dest is one place to send events to.
type Dest struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // datadog, elastic, wazuh, syslog, http or file
	// URL is the address: of Elasticsearch, of the HTTP endpoint, of the
	// syslog collector (udp://host:514, tcp://, tls://), or the file's path.
	URL   string `json:"url,omitempty"`
	Site  string `json:"site,omitempty"`  // Datadog: datadoghq.com, datadoghq.eu, ...
	Index string `json:"index,omitempty"` // Elasticsearch: an index or a data stream
	// Secret is the API key. For Elasticsearch it may be "user:password";
	// for HTTP it is what goes in the Authorization header.
	Secret string `json:"secret,omitempty"`
	// Sign is a secret shared with an HTTP endpoint, which can then check
	// that a request comes from this device.
	Sign string `json:"sign,omitempty"`
	// Send names the kinds of event to send. None means all.
	Send []string `json:"send,omitempty"`
	// History also sends every change made before the destination was added.
	History bool `json:"history,omitempty"`
	// Start is how many changes there were when the destination was added:
	// without History, sending starts after them.
	Start *int `json:"start,omitempty"`
	// Plain allows sending without encryption to an address that is not on
	// this computer or its own network.
	Plain bool      `json:"plain,omitempty"`
	Made  time.Time `json:"made"`
}

// DatadogSites are the sites Datadog documents for its logs intake.
var DatadogSites = []string{"datadoghq.com", "datadoghq.eu", "us3.datadoghq.com", "us5.datadoghq.com", "ap1.datadoghq.com", "ap2.datadoghq.com", "ddog-gov.com"}

// DestKinds lists the kinds of destination, with what each needs.
var DestKinds = []struct{ Kind, Name, Needs string }{
	{"datadog", "Datadog", "a site and an API key"},
	{"elastic", "Elastic", "the address of Elasticsearch and an API key"},
	{"wazuh", "Wazuh", "the address of a syslog input, such as udp://wazuh.example:514"},
	{"http", "Any HTTP endpoint", "an address that accepts a POST of JSON"},
	{"syslog", "Any syslog collector", "an address such as tcp://logs.example:514"},
	{"file", "A file", "a path; a log agent on this device can read it"},
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// Local reports whether a host is this computer or on a network of its own,
// where sending without encryption gives nothing away to the internet.
func Local(host string) bool { return local(host) }

func local(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// Check says what is wrong with a destination, and fills in what has a default.
func (d *Dest) Check() error {
	if !nameRE.MatchString(d.Name) {
		return fmt.Errorf("%q cannot be a name: use lower-case letters, digits and hyphens, such as datadog", d.Name)
	}
	for _, k := range d.Send {
		if !slices.ContainsFunc(Kinds, func(x struct{ Kind, Word, About string }) bool { return x.Kind == k }) {
			return fmt.Errorf("%q is not something to send", k)
		}
	}
	if strings.ContainsAny(d.Secret+d.Sign, "\r\n") {
		return errors.New("a key cannot span lines")
	}
	web := func(what string, query bool) error {
		u, err := url.Parse(d.URL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("%s needs an address that starts with https://, without a name or password in it", what)
		}
		if !query && u.RawQuery != "" {
			return fmt.Errorf("%s needs its address without what follows the question mark", what)
		}
		if u.Scheme == "http" && !d.Plain && !local(u.Hostname()) {
			return fmt.Errorf("%s would get the events and the key without encryption. Use https://, or allow sending without encryption (--plain)", u.Host)
		}
		return nil
	}
	switch d.Kind {
	case "datadog":
		if d.Site == "" {
			d.Site = DatadogSites[0]
		}
		if !slices.Contains(DatadogSites, d.Site) {
			return fmt.Errorf("%q is not a Datadog site; they are %s", d.Site, strings.Join(DatadogSites, ", "))
		}
		if d.Secret == "" {
			return errors.New("Datadog needs an API key")
		}
		d.URL = ""
	case "elastic":
		if d.Index == "" {
			d.Index = "logs-knock-default"
		}
		if strings.ContainsAny(d.Index, "/\\*?\"<>| ,#") || strings.ToLower(d.Index) != d.Index {
			return fmt.Errorf("%q cannot be the name of an index or a data stream", d.Index)
		}
		if d.Secret == "" {
			return errors.New("Elasticsearch needs an API key, or user:password")
		}
		return web("Elasticsearch", false)
	case "http":
		return web("an HTTP endpoint", true)
	case "wazuh", "syslog":
		u, err := url.Parse(d.URL)
		if err != nil || u.Hostname() == "" || !slices.Contains([]string{"udp", "tcp", "tls"}, u.Scheme) || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("a syslog address looks like udp://host:514, tcp://host:514 or tls://host:6514")
		}
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), map[string]string{"udp": "514", "tcp": "514", "tls": "6514"}[u.Scheme])
			d.URL = u.String()
		}
		if u.Scheme != "tls" && !d.Plain && !local(u.Hostname()) {
			return fmt.Errorf("%s would get the events without encryption. Use tls://, or allow sending without encryption (--plain)", u.Host)
		}
	case "file":
		if !filepath.IsAbs(d.URL) || strings.ContainsAny(d.URL, "\r\n") {
			return errors.New("a file needs its whole path, such as " + examplePath)
		}
	default:
		return fmt.Errorf("%q is not a kind of destination", d.Kind)
	}
	return nil
}

// Wants reports whether events of a kind go to this destination.
func (d Dest) Wants(kind string) bool {
	return kind == test || len(d.Send) == 0 || slices.Contains(d.Send, kind)
}

// To says where a destination sends to, without its secrets. The address of
// an endpoint may carry a token in its path or after its question mark, and
// status is read by more people than the settings are, so only the host is
// said.
func (d Dest) To() string {
	switch d.Kind {
	case "datadog":
		return d.Site
	case "elastic":
		return strings.TrimRight(d.URL, "/") + "/" + d.Index
	case "http":
		if u, err := url.Parse(d.URL); err == nil {
			rest := ""
			if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
				rest = "/…"
			}
			return u.Scheme + "://" + u.Host + rest
		}
		return "an endpoint"
	}
	return d.URL
}

// Config is every destination of a device. It holds keys, so only the
// device's own user can read the file.
type Config struct {
	Streams []Dest `json:"streams"`
}

// File is the name of the configuration in a device's directory.
const (
	File      = "streams.json"
	stateFile = "streams-state.json"
)

// Load reads a device's destinations. None is not an error.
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
	seen := map[string]bool{}
	for i := range c.Streams {
		if err := c.Streams[i].Check(); err != nil {
			return c, fmt.Errorf("%s: %s: %w", File, c.Streams[i].Name, err)
		}
		if seen[c.Streams[i].Name] {
			return c, fmt.Errorf("%s: two destinations are named %s", File, c.Streams[i].Name)
		}
		seen[c.Streams[i].Name] = true
	}
	return c, nil
}

// Save writes the destinations so that a crash leaves the old or the new file.
func (c Config) Save(dir string) error { return save(dir, File, c) }

// SaveFile writes v as JSON to a file in dir that only the device's own user
// can read, so that a crash leaves the old or the new file.
func SaveFile(dir, name string, v any) error { return save(dir, name, v) }

func save(dir, name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+"-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return replace(f.Name(), filepath.Join(dir, name))
}

// Status is how a destination is doing.
type Status struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	To      string    `json:"to"`
	Send    []string  `json:"send,omitempty"`
	Sent    int       `json:"sent"`
	Waiting int       `json:"waiting"`
	Dropped int       `json:"dropped,omitempty"` // lost because the destination did not answer for too long
	Skipped int       `json:"skipped,omitempty"` // left out because the destination refuses them for good
	Refusal string    `json:"refusal,omitempty"` // why the last one was skipped
	LastOK  time.Time `json:"last_ok,omitzero"`
	Error   string    `json:"error,omitempty"`
	Since   time.Time `json:"failing_since,omitzero"`
}

// Source is where changes come from: the log that the device verified.
type Source interface {
	// Changes returns up to max changes from number from on, and how many
	// changes there are in all.
	Changes(from, max int) (events []Event, total int, err error)
}

// state is what is remembered about a destination between runs.
type state struct {
	Made    time.Time `json:"made"`
	Next    int       `json:"next"` // the number of the first change not sent yet
	Sent    int       `json:"sent"`
	Dropped int       `json:"dropped,omitempty"`
	Skipped int       `json:"skipped,omitempty"`
	Refusal string    `json:"refusal,omitempty"`
	LastOK  time.Time `json:"last_ok,omitzero"`

	queue  []Event // what is not a change, and not sent yet
	single int     // how many events are still sent one at a time, to find the one that is refused
	skips  int     // how many were skipped since the last that was taken
	err    string
	since  time.Time
	fails  int
	retry  time.Time
	total  int // changes there are
}

const (
	batch    = 200
	maxQueue = 2000
	// A destination that refuses event after event is not one bad event: it
	// is broken, and skipping on would empty the log into nothing.
	maxSkips = 3
	// A change is never lost: it is read from the log again. Anything else
	// waits in memory, up to maxQueue, while a destination does not answer.
)

// Runner delivers events to every destination of a device.
type Runner struct {
	dir string
	src Source
	// Tick is how often the runner looks for news and for a changed
	// configuration. Tests shorten it.
	Tick time.Duration

	mu     sync.Mutex
	dests  []Dest
	states map[string]*state
	stamp  time.Time // of the configuration that is loaded
	loaded bool
	bad    string // why the configuration is not in use
	dirty  bool   // there is something to remember that is not saved yet
	wake   chan struct{}
}

// NewRunner makes a runner for the destinations in dir.
func NewRunner(dir string, src Source) *Runner {
	return &Runner{dir: dir, src: src, Tick: 5 * time.Second, states: map[string]*state{}, wake: make(chan struct{}, 1)}
}

// Add hands the runner events that are not changes. Each goes to the
// destinations that asked for its kind.
func (r *Runner) Add(events ...Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.dests {
		s := r.states[d.Name]
		for _, e := range events {
			if !d.Wants(e.Kind) {
				continue
			}
			if len(s.queue) >= maxQueue {
				// The oldest goes, but an alarm goes last: a scan that
				// fills the queue with refusals must not push one out.
				i := max(0, slices.IndexFunc(s.queue, func(q Event) bool { return q.Kind != Alarm }))
				s.queue = slices.Delete(s.queue, i, i+1)
				s.Dropped++
			}
			s.queue = append(s.queue, e)
		}
	}
	if len(events) > 0 {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// Status reports on every destination.
func (r *Runner) Status() []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Status, 0, len(r.dests))
	for _, d := range r.dests {
		s := r.states[d.Name]
		st := Status{Name: d.Name, Kind: d.Kind, To: d.To(), Send: d.Send, Sent: s.Sent, Waiting: len(s.queue), Dropped: s.Dropped, Skipped: s.Skipped, Refusal: s.Refusal, LastOK: s.LastOK, Error: s.err, Since: s.since}
		if d.Wants(Change) && s.Next >= 0 {
			st.Waiting += max(0, s.total-s.Next)
		}
		out = append(out, st)
	}
	return out
}

// Problem says why the configuration on disk is not in use, if it is not.
func (r *Runner) Problem() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bad
}

// reload reads the configuration again if the file changed.
func (r *Runner) reload() {
	fi, err := os.Stat(filepath.Join(r.dir, File))
	var stamp time.Time
	if err == nil {
		stamp = fi.ModTime()
	}
	r.mu.Lock()
	same := r.loaded && stamp.Equal(r.stamp)
	r.mu.Unlock()
	if same {
		return
	}
	c, err := Load(r.dir)
	var saved map[string]*state
	if b, e := os.ReadFile(filepath.Join(r.dir, stateFile)); e == nil {
		json.Unmarshal(b, &saved)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loaded, r.stamp, r.bad = true, stamp, ""
	if err != nil {
		// A file that cannot be used stops the sending. It does not go on
		// with destinations that someone may have meant to remove.
		r.bad, r.dests = err.Error(), nil
		return
	}
	states := map[string]*state{}
	for _, d := range c.Streams {
		s := r.states[d.Name]
		if s == nil {
			s = saved[d.Name]
		}
		if s == nil || !s.Made.Equal(d.Made) {
			s = &state{Made: d.Made, Next: -1} // new, or made again under an old name
		}
		states[d.Name] = s
	}
	r.dests, r.states = c.Streams, states
}

// Run delivers until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	t := time.NewTicker(r.Tick)
	defer t.Stop()
	for {
		r.reload()
		sent := r.deliver(ctx)
		r.mu.Lock()
		dirty := r.dirty
		r.dirty = false
		r.mu.Unlock()
		if sent || dirty {
			r.remember()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.wake:
		}
	}
}

// remember saves how far each destination has come.
func (r *Runner) remember() {
	r.mu.Lock()
	b := map[string]*state{}
	for name, s := range r.states {
		c := *s
		b[name] = &c
	}
	r.mu.Unlock()
	save(r.dir, stateFile, b) // if it fails, some changes are sent twice after a restart
}

// deliver sends what each destination is owed. It reports whether anything
// was sent.
func (r *Runner) deliver(ctx context.Context) (sent bool) {
	r.mu.Lock()
	dests := slices.Clone(r.dests)
	r.mu.Unlock()
	for _, d := range dests {
		for range 20 { // so that one destination with a long history does not hold up the others
			more, ok := r.step(ctx, d)
			sent = sent || ok
			if !more || ctx.Err() != nil {
				break
			}
		}
	}
	return sent
}

// step sends one batch to a destination.
func (r *Runner) step(ctx context.Context, d Dest) (more, sent bool) {
	r.mu.Lock()
	s := r.states[d.Name]
	if s == nil || time.Now().Before(s.retry) {
		r.mu.Unlock()
		return false, false
	}
	size := batch
	if s.single > 0 {
		size = 1
	}
	next, queued := s.Next, slices.Clone(s.queue)
	r.mu.Unlock()

	var changes []Event
	if d.Wants(Change) {
		var total int
		var err error
		if next < 0 { // the first time: from the start, or from when it was added
			if _, total, err = r.src.Changes(0, 0); err == nil {
				switch {
				case d.History:
					next = 0
				case d.Start != nil:
					next = max(0, min(*d.Start, total))
				default:
					next = total
				}
			}
		}
		if err == nil {
			changes, total, err = r.src.Changes(next, size)
		}
		r.mu.Lock()
		if err != nil {
			s.err = err.Error()
			r.mu.Unlock()
			return false, false
		}
		// Where a new destination starts is remembered at once: a change
		// made while this device is off must not be skipped after it.
		r.dirty = r.dirty || s.Next != next
		s.Next, s.total = next, total
		r.mu.Unlock()
	}
	events := append(changes, queued[:min(len(queued), size-len(changes))]...)
	if len(events) == 0 {
		return false, false
	}
	err := Send(ctx, d, events)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.states[d.Name] != s {
		return false, false // the destination was removed or made again meanwhile
	}
	// done takes what was sent off the list. The queue may have lost its
	// oldest meanwhile, so what goes is told by name and not by number.
	done := func() bool {
		ids := map[string]bool{}
		for _, e := range events[len(changes):] {
			ids[e.ID] = true
		}
		s.queue = slices.DeleteFunc(s.queue, func(e Event) bool { return ids[e.ID] })
		s.Next += len(changes)
		s.single = max(0, s.single-len(events))
		s.fails, s.retry = 0, time.Time{}
		return len(s.queue) > 0 || s.Next < s.total
	}
	var no Rejected
	switch refused := errors.As(err, &no); {
	case err == nil:
		s.Sent += len(events)
		s.LastOK, s.err, s.since, s.skips = time.Now(), "", time.Time{}, 0
		return done(), true
	case ctx.Err() != nil:
		return false, false
	case refused && len(events) > 1:
		// One of these is refused for good, and would hold up all that
		// follow. They go one at a time, which finds it.
		s.single, s.err = len(events), err.Error()
		return true, false
	case refused && s.skips < maxSkips:
		s.skips++
		s.Skipped++
		s.Refusal = err.Error()
		return done(), true
	}
	if s.fails == 0 {
		s.since = time.Now()
	}
	s.fails++
	s.err = err.Error()
	s.retry = time.Now().Add(min(5*time.Minute, r.Tick<<min(s.fails, 8)))
	return false, false
}

// Flush sends once more what is owed, for a device that is about to stop.
func (r *Runner) Flush(ctx context.Context) {
	r.reload()
	r.mu.Lock()
	for _, s := range r.states {
		s.retry = time.Time{}
	}
	r.mu.Unlock()
	r.deliver(ctx)
	r.remember()
}

// TestEvent is what 'knock logs test' sends, so that a person can see where
// events arrive and what they look like.
func TestEvent(network, reporter string) Event {
	return Event{ID: NewID(), Time: time.Now(), Kind: test, Action: "test", Severity: "info", Network: network, Reporter: reporter,
		Text: fmt.Sprintf("A test from %s: knock can send events here.", reporter)}
}
