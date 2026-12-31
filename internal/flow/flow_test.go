package flow

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/stream"
)

// world is a network as a device knows it.
type world struct {
	mu      sync.Mutex
	changes []stream.Event
	members []Member
	// read runs when changes are read, as something that happens meanwhile.
	read func(*world)
}

func (w *world) Changes(from, max int) ([]stream.Event, int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.read != nil && max > 0 {
		w.read(w)
	}
	if from >= len(w.changes) || max <= 0 {
		return nil, len(w.changes), nil
	}
	return w.changes[from:min(len(w.changes), from+max)], len(w.changes), nil
}

func (w *world) Members() []Member {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Member(nil), w.members...)
}

func (w *world) Here() (string, string) { return "home", "laptop" }

func (w *world) sign(action, about, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	seq := len(w.changes)
	w.changes = append(w.changes, stream.Event{ID: stream.NewID(), Kind: stream.Change, Action: action, About: about, Text: text, By: "ada", Seq: &seq, Network: "home", Reporter: "laptop"})
}

// sent is what the channels were asked to pass on.
type sent struct {
	mu   sync.Mutex
	got  []string
	fail error
	// down is what a channel answers instead of taking a message, and tried
	// counts how often each channel was asked.
	down  map[string]error
	tried map[string]int
	// before runs ahead of each message.
	before func()
}

func (s *sent) send(_ context.Context, c Channel, m Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.before != nil {
		s.before()
	}
	if s.tried == nil {
		s.tried = map[string]int{}
	}
	s.tried[c.Name]++
	if s.fail != nil {
		return s.fail
	}
	if err := s.down[c.Name]; err != nil {
		return err
	}
	s.got = append(s.got, c.Name+": "+m.Text)
	return nil
}

func (s *sent) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.got
	s.got = nil
	return out
}

func runner(t *testing.T, w *world, c Config) (*Runner, *sent, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	r, s, now := NewRunner(dir, w), &sent{}, time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	r.send = s.send
	r.now = func() time.Time { return now }
	r.step(context.Background()) // takes the configuration; what was signed before does not count
	return r, s, &now
}

var chat = Channel{Name: "chat", Kind: "slack", URL: "https://hooks.example.com/services/T/B/x"}

func same(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestChangesStartWorkflows(t *testing.T) {
	w := &world{members: []Member{{Name: "nas", Groups: []string{"servers"}}, {Name: "tv"}}}
	w.sign("device", "old", "Added old at 100.80.0.2, in no group")
	r, s, _ := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "new-devices", On: Trigger{Event: "device_added"}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		{Name: "servers-only", On: Trigger{Event: "device_added"}, If: []Cond{{Field: "group", Op: "is", Value: "servers"}},
			Do: []Step{{Kind: "tell", Channel: "chat", Text: "{device} joined {network}, signed by {by} ({workflow})"}}},
		{Name: "not-ada", On: Trigger{Event: "change"}, If: []Cond{{Field: "by", Op: "is_not", Value: "ada"}}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		{Name: "off", On: Trigger{Event: "change"}, Off: true, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		{Name: "rules", On: Trigger{Event: "access_changed"}, If: []Cond{{Field: "text", Op: "is", Value: "RULES"}}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
	}})
	same(t, s.take(), nil) // "old" was signed before the workflows were made

	w.sign("device", "nas", "Added nas at 100.80.0.3, in servers")
	w.sign("device", "tv", "Added tv at 100.80.0.4, in no group")
	w.sign("policy", "", "Changed the rules")
	w.sign("set_dns", "", "Set a name server")
	r.step(context.Background())
	same(t, s.take(), []string{
		"chat: Added nas at 100.80.0.3, in servers",
		"chat: nas joined home, signed by ada (servers-only)",
		"chat: Added tv at 100.80.0.4, in no group",
		"chat: Changed the rules",
	})
	st := r.Status()
	if st[0].Runs != 2 || st[1].Runs != 1 || st[2].Runs != 0 || st[3].Runs != 0 || !st[3].Off {
		t.Fatalf("runs: %+v", st)
	}

	// A new runner goes on where this one stopped.
	r2 := NewRunner(r.dir, w)
	s2 := &sent{}
	r2.send = s2.send
	w.sign("device", "nas", "Added nas again")
	r2.step(context.Background())
	if got := s2.take(); len(got) != 2 {
		t.Fatalf("after a restart: %v", got)
	}
	if st := r2.Status(); st[0].Runs != 3 {
		t.Fatalf("the count was not kept: %+v", st[0])
	}
}

func TestSeenEventsAndPauses(t *testing.T) {
	w := &world{members: []Member{{Name: "nas"}}}
	r, s, now := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "refusals", On: Trigger{Event: "refused"}, Every: 10, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		{Name: "alarms", On: Trigger{Event: "alarm"}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
	}})
	in, out := true, false
	refused := stream.Event{Kind: stream.Refused, Action: "inbound", Peer: "tv", Inbound: &in, Text: "Refused tcp/22 from tv"}
	r.Add(refused, stream.Event{Kind: stream.Refused, Action: "outbound", Peer: "tv", Inbound: &out, Text: "Did not send"},
		stream.Event{Kind: stream.Alarm, Action: "forked", Severity: "critical", Text: "Two histories"},
		stream.Event{Kind: stream.Alarm, Action: "server_back", Severity: "info", Text: "Back in step"})
	r.step(context.Background())
	same(t, s.take(), []string{"chat: Refused tcp/22 from tv", "chat: Two histories"})

	// Within ten minutes a second refusal is counted, not told.
	*now = now.Add(5 * time.Minute)
	r.Add(refused)
	r.step(context.Background())
	same(t, s.take(), nil)
	if st := r.Status()[0]; st.Runs != 1 || st.Held != 1 {
		t.Fatalf("%+v", st)
	}
	*now = now.Add(6 * time.Minute)
	r.Add(refused)
	r.step(context.Background())
	same(t, s.take(), []string{"chat: Refused tcp/22 from tv"})
}

func TestExpiryIsToldOnceForEachDate(t *testing.T) {
	end := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	w := &world{members: []Member{{Name: "nas", Expires: end}, {Name: "tv", Expires: end.AddDate(0, 1, 0)}, {Name: "pc"}}}
	r, s, now := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "renew", On: Trigger{Event: "expires_soon", Days: 7}, Do: []Step{{Kind: "tell", Channel: "chat"}, {Kind: "prepare", Change: "renew", Days: 90}}},
	}})
	same(t, s.take(), []string{"chat: nas expires on 15 Jan 2027, in 5 days. It can open nothing after that until an admin renews it."})
	d := r.Drafts()
	if len(d) != 1 || d[0].Text() != "Let nas stay for 90 more days" || d[0].Flow != "renew" || !strings.HasPrefix(d[0].Why, "nas expires") {
		t.Fatalf("drafts: %+v", d)
	}
	*now = now.Add(24 * time.Hour)
	r.step(context.Background())
	same(t, s.take(), nil)
	if len(r.Drafts()) != 1 {
		t.Fatal("the draft was prepared twice, or lost")
	}

	// An admin renews it: the draft has nothing left to ask for. Near the
	// new date there is a new notice.
	w.mu.Lock()
	w.members[0].Expires = end.AddDate(0, 0, 30)
	w.mu.Unlock()
	r.step(context.Background())
	if len(r.Drafts()) != 0 {
		t.Fatalf("a draft that was done with is still there: %+v", r.Drafts())
	}
	same(t, s.take(), nil)
	*now = end.AddDate(0, 0, 29)
	r.step(context.Background())
	// By then tv, which expires a day later, is within its seven days too.
	if got := s.take(); len(got) != 2 || !strings.Contains(got[0], "nas expires on 14 Feb 2027, in 24 hours") || !strings.Contains(got[1], "tv expires on 15 Feb 2027, in 2 days") {
		t.Fatalf("near the new date: %v", got)
	}
}

func TestDrafts(t *testing.T) {
	w := &world{members: []Member{{Name: "nas"}, {Name: "tv", Groups: []string{"guests"}}}}
	in := true
	r, _, now := runner(t, w, Config{Flows: []Flow{
		{Name: "quarantine", On: Trigger{Event: "refused"}, Do: []Step{{Kind: "prepare", Change: "add_group", Group: "quarantine"}, {Kind: "prepare", Change: "remove"}}},
	}})
	knock := func(peer string) {
		r.Add(stream.Event{Kind: stream.Refused, Action: "inbound", Peer: peer, Inbound: &in, Text: "Refused tcp/22 from " + peer})
		r.step(context.Background())
	}
	knock("tv")
	knock("tv")      // the same two drafts wait already
	knock("visitor") // not in the network: nothing to prepare
	d := r.Drafts()
	if len(d) != 2 || d[0].Text() != "Put tv in the group quarantine" || d[1].Text() != "Remove tv" || d[0].ID == d[1].ID || d[0].ID == "" {
		t.Fatalf("drafts: %+v", d)
	}
	// The admin signs the first, and later the second.
	w.mu.Lock()
	w.members[1].Groups = []string{"guests", "quarantine"}
	w.mu.Unlock()
	r.step(context.Background())
	if d := r.Drafts(); len(d) != 1 || d[0].Change != "remove" {
		t.Fatalf("after the group change: %+v", d)
	}
	// Nobody signs: after a month the draft goes.
	*now = now.Add(31 * 24 * time.Hour)
	r.step(context.Background())
	if d := r.Drafts(); len(d) != 0 {
		t.Fatalf("an old draft stays: %+v", d)
	}
}

func TestGroupsOfARemovedDevice(t *testing.T) {
	w := &world{members: []Member{{Name: "nas", Groups: []string{"servers"}}}}
	r, s, _ := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "server-gone", On: Trigger{Event: "device_removed"}, If: []Cond{{Field: "group", Op: "is", Value: "servers"}}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
	}})
	w.sign("revoke_device", "nas", "Removed nas")
	w.mu.Lock()
	w.members = nil
	w.mu.Unlock()
	r.step(context.Background())
	same(t, s.take(), []string{"chat: Removed nas"})
}

func TestDeliveryTriesAgain(t *testing.T) {
	w := &world{}
	r, s, now := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "all", On: Trigger{Event: "change"}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
	}})
	s.fail = errors.New("no answer")
	w.sign("policy", "", "Changed the rules")
	r.step(context.Background())
	st := r.Status()[0]
	if st.Waiting != 1 || !strings.Contains(st.Error, "tries again") || st.Since.IsZero() {
		t.Fatalf("%+v", st)
	}
	r.step(context.Background()) // too soon to try again
	s.mu.Lock()
	s.fail = nil
	s.mu.Unlock()
	r.step(context.Background())
	same(t, s.take(), nil)
	*now = now.Add(2 * time.Minute)
	r.step(context.Background())
	same(t, s.take(), []string{"chat: Changed the rules"})
	if st := r.Status()[0]; st.Waiting != 0 || st.Error != "" {
		t.Fatalf("%+v", st)
	}

	// What a channel refuses for good is given up at once.
	s.mu.Lock()
	s.fail = stream.Rejected{}
	s.mu.Unlock()
	w.sign("policy", "", "Changed the rules again")
	r.step(context.Background())
	if st := r.Status()[0]; st.Waiting != 0 || !strings.Contains(st.Error, "given up") {
		t.Fatalf("%+v", st)
	}
}

func TestCheck(t *testing.T) {
	ok := Config{Channels: []Channel{chat}, Flows: []Flow{{Name: "a", On: Trigger{Event: "expires_soon"}, Do: []Step{{Kind: "prepare", Change: "renew"}}}}}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	if ok.Flows[0].On.Days != 7 || ok.Flows[0].Do[0].Days != 90 {
		t.Fatalf("the usual numbers were not filled in: %+v", ok.Flows[0])
	}
	bad := map[string]Flow{
		"cannot be a name":   {Name: "Not A Name", On: Trigger{Event: "change"}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		"not something that": {Name: "a", On: Trigger{Event: "full_moon"}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		"does nothing yet":   {Name: "a", On: Trigger{Event: "change"}},
		"no channel named":   {Name: "a", On: Trigger{Event: "change"}, Do: []Step{{Kind: "tell", Channel: "pager"}}},
		"names no device":    {Name: "a", On: Trigger{Event: "access_changed"}, Do: []Step{{Kind: "prepare", Change: "remove"}}},
		"cannot ask about":   {Name: "a", On: Trigger{Event: "alarm"}, If: []Cond{{Field: "group", Op: "is", Value: "x"}}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		"cannot be a group":  {Name: "a", On: Trigger{Event: "refused"}, Do: []Step{{Kind: "prepare", Change: "add_group", Group: "Bad Group"}}},
		"not a change":       {Name: "a", On: Trigger{Event: "refused"}, Do: []Step{{Kind: "prepare", Change: "make_admin"}}},
		"is or is_not":       {Name: "a", On: Trigger{Event: "change"}, If: []Cond{{Field: "text", Op: "matches", Value: "x"}}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		"tells or prepares":  {Name: "a", On: Trigger{Event: "change"}, Do: []Step{{Kind: "sign"}}},
		"1 to 365":           {Name: "a", On: Trigger{Event: "expires_soon", Days: 900}, Do: []Step{{Kind: "tell", Channel: "chat"}}},
		"up to 2000":         {Name: "a", On: Trigger{Event: "change"}, Do: []Step{{Kind: "tell", Channel: "chat", Text: strings.Repeat("x", 2001)}}},
	}
	for want, f := range bad {
		c := Config{Channels: []Channel{chat}, Flows: []Flow{f}}
		if err := c.Check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v", want, err)
		}
	}
	two := Config{Channels: []Channel{chat}, Flows: []Flow{ok.Flows[0], ok.Flows[0]}}
	if err := two.Check(); err == nil || !strings.Contains(err.Error(), "two workflows") {
		t.Errorf("two of a name: %v", err)
	}
	channels := map[string]Channel{
		"starts with https":  {Name: "a", Kind: "slack", URL: "ftp://example.com/x"},
		"without encryption": {Name: "a", Kind: "web", URL: "http://example.com/hook"},
		"mail server looks":  {Name: "a", Kind: "email", URL: "mail.example.com", From: "a@example.com", To: []string{"b@example.com"}},
		"comes from":         {Name: "a", Kind: "email", URL: "smtp://mail.example.com", To: []string{"b@example.com"}},
		"who to write to":    {Name: "a", Kind: "email", URL: "smtp://mail.example.com", From: "a@example.com"},
		"not an email":       {Name: "a", Kind: "email", URL: "smtp://mail.example.com", From: "a@example.com", To: []string{"nobody"}},
		"or neither":         {Name: "a", Kind: "email", URL: "smtp://mail.example.com", From: "a@example.com", To: []string{"b@example.com"}, User: "a"},
		"not a kind of":      {Name: "a", Kind: "pigeon", URL: "https://example.com"},
		"span lines":         {Name: "a", Kind: "web", URL: "https://example.com/x", Secret: "a\nb"},
	}
	for want, ch := range channels {
		if err := ch.Check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v", want, err)
		}
	}
	mailbox := Channel{Name: "mail", Kind: "email", URL: "smtps://mail.example.com", From: "Knock <knock@example.com>", To: []string{"ops@example.com"}}
	if err := mailbox.Check(); err != nil || mailbox.URL != "smtps://mail.example.com:465" || mailbox.From != "knock@example.com" {
		t.Fatalf("%v %+v", err, mailbox)
	}
	if got := chat.Where(); got != "a chat at hooks.example.com" || strings.Contains(got, "services") {
		t.Fatalf("where: %q", got)
	}
}

func TestChatAndWeb(t *testing.T) {
	var got []string
	var header http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, header = append(got, r.URL.Path+" "+string(b)), r.Header
		if r.URL.Path == "/no" {
			http.Error(w, "invalid_payload", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	m := Message{Flow: "new-devices", Text: "Added nas", Event: stream.Event{Network: "home", Reporter: "laptop", Kind: stream.Change}}
	slack := Channel{Name: "chat", Kind: "slack", URL: srv.URL + "/hook"}
	if err := slack.Check(); err != nil {
		t.Fatal(err)
	}
	if err := slack.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var said struct{ Text string }
	json.Unmarshal([]byte(strings.TrimPrefix(got[0], "/hook ")), &said)
	if said.Text != "Added nas\nFrom knock on laptop, network home. Workflow: new-devices." {
		t.Fatalf("the chat got %q", got[0])
	}

	web := Channel{Name: "web", Kind: "web", URL: srv.URL + "/in", Secret: "token", Sign: "shared"}
	if err := web.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Source, Flow, Text string
		Event              stream.Event
	}
	json.Unmarshal([]byte(strings.TrimPrefix(got[1], "/in ")), &body)
	if body.Source != "knock" || body.Flow != "new-devices" || body.Text != "Added nas" || body.Event.Network != "home" {
		t.Fatalf("the web address got %q", got[1])
	}
	if header.Get("Authorization") != "Bearer token" || !strings.HasPrefix(header.Get("X-Knock-Signature"), "sha256=") {
		t.Fatalf("headers: %v", header)
	}

	var no stream.Rejected
	if err := (Channel{Name: "x", Kind: "slack", URL: srv.URL + "/no"}).Send(context.Background(), m); !errors.As(err, &no) {
		t.Fatalf("a refusal for good is not told apart: %v", err)
	}
}

// A mail server that takes one message and says what it got.
func mailServer(t *testing.T, hangUp ...bool) (addr string, got chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { io.WriteString(c, s+"\r\n") }
		var all strings.Builder
		say("220 test")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			all.WriteString(line)
			switch cmd := strings.ToUpper(strings.Fields(line + " x")[0]); cmd {
			case "EHLO":
				say("250-test\r\n250 AUTH PLAIN")
			case "DATA":
				say("354 go on")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					all.WriteString(l)
				}
				say("250 taken")
				if len(hangUp) > 0 {
					got <- all.String()
					return
				}
			case "QUIT":
				say("221 bye")
				got <- all.String()
				return
			case "AUTH":
				say("235 welcome")
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().String(), got
}

func TestEmail(t *testing.T) {
	addr, got := mailServer(t)
	c := Channel{Name: "mail", Kind: "email", URL: "smtp://" + addr, User: "knock", Secret: "pass", From: "knock@example.com", To: []string{"ops@example.com", "ada@example.com"}}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	m := Message{Flow: "alarms", Text: "Two histories: tv says #12 is é\nMore", Event: stream.Event{Network: "home", Reporter: "laptop"}}
	if err := c.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	all := <-got
	for _, want := range []string{"AUTH PLAIN", "MAIL FROM:<knock@example.com>", "RCPT TO:<ops@example.com>", "RCPT TO:<ada@example.com>",
		"To: ops@example.com, ada@example.com", "Subject: =?utf-8?q?knock:_Two_histories:_tv_says_#12_is_=C3=A9?=", "Content-Type: text/plain; charset=utf-8",
		"More", "From knock on laptop, network home. Workflow: alarms."} {
		if !strings.Contains(all, want) {
			t.Errorf("the mail lacks %q:\n%s", want, all)
		}
	}

}

func TestTry(t *testing.T) {
	var texts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Text string }
		json.NewDecoder(r.Body).Decode(&b)
		texts = append(texts, b.Text)
	}))
	defer srv.Close()
	c := Config{Channels: []Channel{{Name: "chat", Kind: "slack", URL: srv.URL}}}
	for _, tr := range Triggers {
		f := Flow{Name: "try-" + strings.ReplaceAll(tr.Event, "_", "-"), On: Trigger{Event: tr.Event}, Do: []Step{{Kind: "tell", Channel: "chat"}}}
		if tr.Device {
			f.If = []Cond{{Field: "device", Op: "is", Value: "nas"}}
			f.Do = append(f.Do, Step{Kind: "prepare", Change: "remove"})
		}
		c.Flows = append(c.Flows, f)
	}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	for _, f := range c.Flows {
		// The sample must be an event that starts the workflow it is for.
		if e := Sample(f, "home", "laptop"); !f.matches(e, func(string) []string { return nil }) {
			t.Errorf("the sample for %s does not start it: %+v", f.On.Event, e)
		}
		did, err := Try(context.Background(), c, f.Name, "home", "laptop")
		if err != nil || len(did) != len(f.Do) {
			t.Fatalf("%s: %v %v", f.Name, did, err)
		}
	}
	if len(texts) != len(Triggers) || !strings.HasPrefix(texts[0], "This is a test of the workflow try-device-added, and nothing happened.") {
		t.Fatalf("texts: %q", texts)
	}
	if _, err := Try(context.Background(), c, "nope", "home", "laptop"); err == nil {
		t.Fatal("tried a workflow that is not there")
	}
}
