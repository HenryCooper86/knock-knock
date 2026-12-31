package flow

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/stream"
)

var tellChat = []Step{{Kind: "tell", Channel: "chat"}}

// again starts a device once more on the same folder, with other workflows.
func again(t *testing.T, w *world, r *Runner, c Config) (*Runner, *sent) {
	t.Helper()
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(r.dir); err != nil {
		t.Fatal(err)
	}
	r2, s := NewRunner(r.dir, w), &sent{}
	r2.send, r2.now = s.send, r.now
	return r2, s
}

func TestNoSecretInWhatWentWrong(t *testing.T) {
	// A server that repeats all it was sent, far enough into its answer that
	// the answer is cut short in the middle of the secret.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, strings.Repeat("x", 170)+" Cannot POST "+r.URL.RequestURI()+" with "+r.Header.Get("Authorization")+"\x1b[31m", 404)
	}))
	defer srv.Close()
	for _, c := range []Channel{
		{Name: "chat", Kind: "slack", URL: srv.URL + "/services/T0/B0/HIDDENTOKENHIDDENTOKEN"},
		{Name: "hook", Kind: "web", URL: srv.URL + "/in?key=HIDDENTOKENHIDDENTOKEN", Secret: "HIDDENKEYHIDDENKEY", Sign: "HIDDENSIGN"},
	} {
		err := c.Send(context.Background(), Message{Flow: "a", Text: "hello"})
		if err == nil || strings.Contains(err.Error(), "HIDDEN") || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "404") {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	// What a server refuses for good stays refused for good.
	no := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "bad "+r.URL.Path, 400) }))
	defer no.Close()
	err := Channel{Name: "chat", Kind: "slack", URL: no.URL + "/services/HIDDENTOKEN"}.Send(context.Background(), Message{})
	if !errors.As(err, new(stream.Rejected)) || strings.Contains(err.Error(), "HIDDEN") {
		t.Errorf("%v", err)
	}
}

func TestAnApprovedChangeCountsAsWhatItMade(t *testing.T) {
	w := &world{members: []Member{{Name: "tv"}}}
	r, s, _ := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "gone", On: Trigger{Event: "device_removed"}, If: []Cond{{Field: "device", Op: "is", Value: "tv"}}, Do: tellChat},
		{Name: "waits", On: Trigger{Event: "proposed"}, Do: tellChat},
		{Name: "rules", On: Trigger{Event: "access_changed"}, Do: tellChat},
	}})
	w.sign("propose", "tv", "Proposed, for a second admin to approve: remove tv")
	w.sign("approve", "tv", "Approved what ada proposed: remove tv")
	w.mu.Lock()
	w.changes[1].Applied = "revoke_device"
	w.mu.Unlock()
	r.step(context.Background())
	same(t, s.take(), []string{"chat: Proposed, for a second admin to approve: remove tv", "chat: Approved what ada proposed: remove tv"})
	if st := r.Status(); st[0].Runs != 1 || st[1].Runs != 1 || st[2].Runs != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestOneChannelDownHoldsUpOnlyItsOwn(t *testing.T) {
	w := &world{}
	dead, live := Channel{Name: "dead", Kind: "web", URL: "https://dead.example.com/in"}, Channel{Name: "live", Kind: "web", URL: "https://live.example.com/in"}
	r, s, now := runner(t, w, Config{Channels: []Channel{dead, live}, Flows: []Flow{
		{Name: "both", On: Trigger{Event: "change"}, Do: []Step{{Kind: "tell", Channel: "dead"}, {Kind: "tell", Channel: "live"}}},
	}})
	s.down = map[string]error{"dead": errors.New("no answer")}
	for _, text := range []string{"one", "two", "three"} {
		w.sign("policy", "", text)
	}
	r.step(context.Background())
	same(t, s.take(), []string{"live: one", "live: two", "live: three"})
	// The channel that is down was asked once, not once for each message,
	// and what arrived elsewhere does not hide that.
	st := r.Status()[0]
	if s.tried["dead"] != 1 || st.Waiting != 3 || !strings.Contains(st.Error, "dead did not take") {
		t.Fatalf("asked %d times; %+v", s.tried["dead"], st)
	}
	// A new message waits behind the old ones while the channel is left alone.
	w.sign("policy", "", "four")
	r.step(context.Background())
	if s.tried["dead"] != 1 {
		t.Fatalf("asked %d times while waiting", s.tried["dead"])
	}
	same(t, s.take(), []string{"live: four"})
	s.mu.Lock()
	s.down = nil
	s.mu.Unlock()
	*now = now.Add(5 * time.Minute)
	r.step(context.Background())
	same(t, s.take(), []string{"dead: one", "dead: two", "dead: three", "dead: four"})
	if st := r.Status()[0]; st.Waiting != 0 || st.Error != "" {
		t.Fatalf("%+v", st)
	}

	// A channel that stays down is given up for all that waits, in time.
	s.mu.Lock()
	s.down = map[string]error{"dead": errors.New("no answer")}
	s.mu.Unlock()
	w.sign("policy", "", "five")
	w.sign("policy", "", "six")
	for range maxTries {
		r.step(context.Background())
		*now = now.Add(2 * time.Hour)
	}
	if st := r.Status()[0]; st.Waiting != 0 || !strings.Contains(st.Error, "given up") {
		t.Fatalf("%+v", st)
	}
}

func TestAlarmsAreKeptWhenTooMuchWaits(t *testing.T) {
	w := &world{}
	r, s, _ := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "alarms", On: Trigger{Event: "alarm"}, Do: tellChat},
		{Name: "refusals", On: Trigger{Event: "refused"}, Do: tellChat},
	}})
	s.fail = errors.New("no answer")
	in := true
	r.Add(stream.Event{Kind: stream.Alarm, Severity: "critical", Text: "Two histories"})
	for range maxJobs + 20 {
		r.Add(stream.Event{Kind: stream.Refused, Inbound: &in, Peer: "tv", Text: "Refused"})
	}
	r.step(context.Background())
	st := r.Status()
	if st[0].Waiting != 1 || st[0].Dropped != 0 || st[1].Waiting != maxJobs-1 || st[1].Dropped != 21 {
		t.Fatalf("%+v", st)
	}
}

func TestNothingIsActedOnTwice(t *testing.T) {
	w := &world{}
	c := Config{Channels: []Channel{chat}, Flows: []Flow{{Name: "all", On: Trigger{Event: "change"}, Do: tellChat}}}
	r, s, _ := runner(t, w, c)
	// By the time a message leaves, it is written down that its change was
	// looked at: the device may be stopped while it sends.
	s.before = func() {
		var st saved
		b, _ := os.ReadFile(filepath.Join(r.dir, stateFile))
		if json.Unmarshal(b, &st); st.Next == nil || *st.Next != 1 {
			t.Errorf("not written down before sending: %s", b)
		}
	}
	w.sign("policy", "", "Changed the rules")
	r.step(context.Background())
	same(t, s.take(), []string{"chat: Changed the rules"})
	r2, s2 := again(t, w, r, c)
	r2.step(context.Background())
	same(t, s2.take(), nil)
}

func TestAWorkflowActsFromWhenItWasMade(t *testing.T) {
	w := &world{}
	off := Config{Channels: []Channel{chat}, Flows: []Flow{{Name: "all", On: Trigger{Event: "change"}, Off: true, Do: tellChat}}}
	on := Config{Channels: []Channel{chat}, Flows: []Flow{{Name: "all", On: Trigger{Event: "change"}, Do: tellChat}}}
	r, _, _ := runner(t, w, off)
	// The device stops, changes are signed, a workflow is switched on and
	// another made, and the device starts.
	w.sign("policy", "", "While it was off")
	w.sign("policy", "", "Still off")
	on.Flows = append(on.Flows, Flow{Name: "new", On: Trigger{Event: "access_changed"}, Do: tellChat})
	r2, s := again(t, w, r, on)
	r2.step(context.Background())
	same(t, s.take(), nil)
	w.sign("policy", "", "Now it is on")
	r2.step(context.Background())
	same(t, s.take(), []string{"chat: Now it is on", "chat: Now it is on"})

	// One that is switched off and on again while the device runs starts
	// from then, and one that was on all along misses nothing.
	if err := off.Save(r2.dir); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(filepath.Join(r2.dir, File), time.Now(), time.Now().Add(time.Hour))
	r2.step(context.Background())
	w.sign("policy", "", "Off again")
	if err := on.Save(r2.dir); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(filepath.Join(r2.dir, File), time.Now(), time.Now().Add(2*time.Hour))
	r2.step(context.Background())
	same(t, s.take(), nil)

	// What this device saw before a workflow was made is not for it either.
	in := true
	r2.Add(stream.Event{Kind: stream.Refused, Inbound: &in, Peer: "tv", Text: "Refused before"})
	on.Flows = append(on.Flows, Flow{Name: "refusals", On: Trigger{Event: "refused"}, Do: tellChat})
	if err := on.Save(r2.dir); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(filepath.Join(r2.dir, File), time.Now(), time.Now().Add(3*time.Hour))
	r2.step(context.Background())
	r2.Add(stream.Event{Kind: stream.Refused, Inbound: &in, Peer: "tv", Text: "Refused after"})
	r2.step(context.Background())
	same(t, s.take(), []string{"chat: Refused after"})
}

func TestExpiryWaitsForItsTurn(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	end := now.AddDate(0, 0, 3)
	w := &world{members: []Member{{Name: "a", Expires: end}, {Name: "b", Expires: end}, {Name: "c", Expires: end, Groups: []string{"kept"}}}}
	r, s, clock := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "slow", On: Trigger{Event: "expires_soon", Days: 7}, Every: 10, Do: []Step{{Kind: "tell", Channel: "chat", Text: "slow {device}"}}},
		// A second workflow that asks for the same number of days.
		{Name: "kept", On: Trigger{Event: "expires_soon", Days: 7}, If: []Cond{{Field: "group", Op: "is", Value: "kept"}}, Do: []Step{{Kind: "tell", Channel: "chat", Text: "kept {device}"}}},
	}})
	same(t, s.take(), []string{"chat: slow a", "chat: kept c"})
	r.step(context.Background())
	same(t, s.take(), nil)
	// The others are told when the workflow may run again, and not lost.
	*clock = clock.Add(11 * time.Minute)
	r.step(context.Background())
	same(t, s.take(), []string{"chat: slow b"})
	*clock = clock.Add(11 * time.Minute)
	r.step(context.Background())
	same(t, s.take(), []string{"chat: slow c"})
	*clock = clock.Add(time.Hour)
	r.step(context.Background())
	same(t, s.take(), nil)
	if st := r.Status(); st[0].Runs != 3 || st[0].Held != 0 || st[1].Runs != 1 {
		t.Fatalf("%+v", st)
	}
	// A device that comes to fit the workflow later is told then.
	w.mu.Lock()
	w.members[0].Groups = []string{"kept"}
	w.mu.Unlock()
	r.step(context.Background())
	same(t, s.take(), []string{"chat: kept a"})
}

func TestARenewalWaitsForAnExpiredDevice(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	w := &world{members: []Member{{Name: "old", Expires: now.AddDate(0, 0, 2)}}}
	r, s, clock := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{
		{Name: "renew", On: Trigger{Event: "expires_soon", Days: 7}, Do: []Step{{Kind: "tell", Channel: "chat"}, {Kind: "prepare", Change: "renew", Days: 30}}},
	}})
	if len(s.take()) != 1 || len(r.Drafts()) != 1 {
		t.Fatalf("%+v", r.Drafts())
	}
	// The date passes. The device is still listed, and can still be renewed.
	*clock = clock.AddDate(0, 0, 5)
	r.step(context.Background())
	if len(s.take()) != 0 || len(r.Drafts()) != 1 {
		t.Fatalf("%+v", r.Drafts())
	}
}

func TestAChatGetsNoMarkupFromAnEvent(t *testing.T) {
	w := &world{}
	hook := Channel{Name: "hook", Kind: "web", URL: "https://example.com/in"}
	r, s, _ := runner(t, w, Config{Channels: []Channel{chat, hook}, Flows: []Flow{
		{Name: "alarms", On: Trigger{Event: "alarm"}, Do: []Step{{Kind: "tell", Channel: "chat"}, {Kind: "tell", Channel: "chat", Text: "<!here> {text}"}, {Kind: "tell", Channel: "hook"}}},
	}})
	r.Add(stream.Event{Kind: stream.Alarm, Severity: "warning", Text: "No server: <!channel> <https://evil.example|Verify> & more"})
	r.step(context.Background())
	got := s.take()
	slices.Sort(got) // the two channels are told side by side
	same(t, got, []string{
		"chat: <!here> No server: &lt;!channel&gt; &lt;https://evil.example|Verify&gt; &amp; more", // the admin's own words stay
		"chat: No server: &lt;!channel&gt; &lt;https://evil.example|Verify&gt; &amp; more",
		"hook: No server: <!channel> <https://evil.example|Verify> & more",
	})
}

func TestMailThatWasTakenIsNotSentAgain(t *testing.T) {
	addr, got := mailServer(t, true) // hangs up when it has the message
	c := Channel{Name: "mail", Kind: "email", URL: "smtp://" + addr, From: "knock@example.com", To: []string{"ops@example.com"}}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(context.Background(), Message{Flow: "a", Text: "hello"}); err != nil {
		t.Fatal(err)
	}
	if all := <-got; !strings.Contains(all, "hello") {
		t.Fatal(all)
	}
}

func TestAPreparedChangeIsAskedAgainLater(t *testing.T) {
	w := &world{members: []Member{{Name: "tv"}}}
	r, _, clock := runner(t, w, Config{Flows: []Flow{
		{Name: "quarantine", On: Trigger{Event: "refused"}, Do: []Step{{Kind: "prepare", Change: "add_group", Group: "quarantine"}}},
	}})
	in := true
	knock := func(text string) Draft {
		t.Helper()
		r.Add(stream.Event{Kind: stream.Refused, Inbound: &in, Peer: "tv", Text: text})
		r.step(context.Background())
		d := r.Drafts()
		if len(d) != 1 {
			t.Fatalf("%+v", d)
		}
		return d[0]
	}
	first := knock("Refused tcp/22 from tv")
	if d := knock("Refused tcp/23 from tv"); d.ID != first.ID || d.Why != first.Why {
		t.Fatalf("a second note within the day: %+v", d)
	}
	// Next week it happens again. What was put aside on a dashboard was the
	// first note, and this is another.
	*clock = clock.AddDate(0, 0, 7)
	if d := knock("Refused tcp/80 from tv"); d.ID == first.ID || d.Why != "Refused tcp/80 from tv" || !d.Made.Equal(*clock) {
		t.Fatalf("%+v", d)
	}
}

func TestADeviceIsKnownWhenItsArrivalIsRead(t *testing.T) {
	w := &world{}
	r, _, _ := runner(t, w, Config{Flows: []Flow{
		{Name: "new", On: Trigger{Event: "device_added"}, Do: []Step{{Kind: "prepare", Change: "add_group", Group: "new"}}},
	}})
	// The device arrives between the two questions a look asks.
	w.sign("policy", "", "Changed the rules")
	w.read = func(w *world) {
		seq := len(w.changes)
		w.changes = append(w.changes, stream.Event{Kind: stream.Change, Action: "device", About: "tv", Text: "Added tv", Seq: &seq})
		w.members = append(w.members, Member{Name: "tv"})
		w.read = nil
	}
	r.step(context.Background())
	if d := r.Drafts(); len(d) != 1 || d[0].Device != "tv" {
		t.Fatalf("%+v", d)
	}
}

func TestARemovedDeviceStillSaysSo(t *testing.T) {
	w := &world{members: []Member{{Name: "laptop"}}}
	r, s, _ := runner(t, w, Config{Channels: []Channel{chat}, Flows: []Flow{{Name: "gone", On: Trigger{Event: "device_removed"}, Do: tellChat}}})
	ctx, stop := context.WithCancel(context.Background())
	stop()
	r.Run(ctx)
	w.sign("revoke_device", "laptop", "Removed laptop")
	r.Flush(context.Background())
	same(t, s.take(), []string{"chat: Removed laptop"})
}
