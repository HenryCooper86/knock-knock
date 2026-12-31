package node

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/filter"
	"github.com/HenryCooper86/knock-knock/internal/flow"
	"github.com/HenryCooper86/knock-knock/internal/stream"
	"github.com/HenryCooper86/knock-knock/internal/trust"
)

// A device sends the changes it verified to an endpoint, and nothing that a
// server made up.
func TestChangesAreSentOn(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	var mu sync.Mutex
	var got []stream.Event
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in struct{ Events []stream.Event }
		b, _ := io.ReadAll(q.Body)
		if json.Unmarshal(b, &in) != nil {
			http.Error(w, "bad", 400)
			return
		}
		mu.Lock()
		got = append(got, in.Events...)
		mu.Unlock()
	}))
	t.Cleanup(hook.Close)
	events := func() []stream.Event { mu.Lock(); defer mu.Unlock(); return append([]stream.Event(nil), got...) }

	dir := n.join("nas")
	n.ok(stream.Config{Streams: []stream.Dest{{Name: "hook", Kind: "http", URL: hook.URL, History: true, Made: time.Now()}}}.Save(string(dir)))
	a := n.with(dir, func(o *Options) { o.streamTick = 20 * time.Millisecond })

	// The history: the network was created, an invite was made, nas joined.
	eventually(t, "the history to arrive", func() bool { return len(events()) >= 3 })
	first := events()
	if first[0].Kind != stream.Change || first[0].Action != "genesis" || *first[0].Seq != 0 || first[0].Reporter != "nas" || first[0].Network != "home" || first[0].Hash == "" || !strings.HasPrefix(first[0].ID, "chg-") {
		t.Fatalf("the first event is not the creation of the network: %+v", first[0])
	}
	if last := first[len(first)-1]; last.Action != "device" || last.About != "nas" || !strings.HasPrefix(last.By, "invite ") {
		t.Errorf("the last event of the history is not nas joining: %+v", last)
	}

	// A change that an admin signs now arrives, with who signed it.
	before := len(events())
	n.refresh()
	n.policy("allow nas -> nas: tcp/22\n")
	eventually(t, "the new rules to arrive", func() bool { return len(events()) > before })
	e := events()[before]
	if e.Action != "policy" || e.By == "" || !strings.Contains(e.Text, "rules") || *e.Seq != before {
		t.Errorf("unexpected event for new rules: %+v", e)
	}
	// It is the hash of the entry that this device holds.
	a.mu.Lock()
	want := trust.EntryHash(a.log.Since(before)[0]).String()
	a.mu.Unlock()
	if e.Hash != want {
		t.Errorf("the event names entry %s, the log holds %s", e.Hash, want)
	}
	eventually(t, "the status to say so", func() bool {
		s, err := a.Status()
		return err == nil && len(s.Streams) == 1 && s.Streams[0].Sent == len(events()) && s.Streams[0].Error == "" && s.Streams[0].To == hook.URL
	})
}

// A device runs its workflows on the changes it verified: it tells a chat,
// and leaves a change for an admin to sign. What was signed before the
// workflow was made starts nothing.
func TestWorkflowsRunOnVerifiedChanges(t *testing.T) {
	t.Parallel()
	n := newNetwork(t)
	var mu sync.Mutex
	var got []string
	chat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in struct{ Text string }
		b, _ := io.ReadAll(q.Body)
		json.Unmarshal(b, &in)
		mu.Lock()
		got = append(got, in.Text)
		mu.Unlock()
	}))
	t.Cleanup(chat.Close)
	said := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }

	dir := n.join("nas")
	c := flow.Config{Channels: []flow.Channel{{Name: "chat", Kind: "slack", URL: chat.URL, Made: time.Now()}}, Flows: []flow.Flow{
		{Name: "new-devices", On: flow.Trigger{Event: "device_added"}, Do: []flow.Step{{Kind: "tell", Channel: "chat", Text: "{device} joined {network}"}, {Kind: "prepare", Change: "add_group", Group: "new"}}},
	}}
	n.ok(c.Check())
	n.ok(c.Save(string(dir)))
	a := n.with(dir, func(o *Options) { o.streamTick = 20 * time.Millisecond })
	eventually(t, "the workflow to be in use", func() bool { s, err := a.Status(); return err == nil && len(s.Workflows) == 1 && len(s.Channels) == 1 })
	if s, _ := a.Status(); s.Channels[0].Where != "a chat at 127.0.0.1" || strings.Contains(s.Channels[0].Where, chat.URL) {
		t.Fatalf("the status gives the channel as %+v", s.Channels[0])
	}

	n.join("tv")
	n.refresh()
	eventually(t, "the chat to hear of tv", func() bool { return len(said()) == 1 })
	if text := said()[0]; text != "tv joined home\nFrom knock on nas, network home. Workflow: new-devices." {
		t.Fatalf("the chat got %q", text)
	}
	eventually(t, "the change to be prepared", func() bool { s, err := a.Status(); return err == nil && len(s.Prepared) == 1 })
	s, _ := a.Status()
	if d := s.Prepared[0]; d.Text() != "Put tv in the group new" || d.Flow != "new-devices" || !strings.HasPrefix(d.Why, "Added tv") {
		t.Fatalf("prepared: %+v", d)
	}
	if st := s.WorkflowStatus[0]; st.Runs != 1 || st.Error != "" {
		t.Fatalf("status: %+v", st)
	}
	// nas itself joined before the workflow was made, and the workflow did
	// not change the network: tv is in no group.
	if len(said()) != 1 {
		t.Fatalf("the chat heard %q", said())
	}
	a.mu.Lock()
	for _, d := range a.log.Devices() {
		if len(d.Groups) != 0 {
			t.Errorf("%s is in %v, and nobody signed that", d.Name, d.Groups)
		}
	}
	a.mu.Unlock()
}

func TestWatcher(t *testing.T) {
	var w watcher
	now := time.Now()
	base := Status{Network: "home", Name: "nas", Peers: []PeerStatus{{Name: "laptop", Linked: true, Connected: true, Path: "direct"}, {Name: "phone", Linked: true}},
		Blocked: []filter.Block{{Inbound: true, Peer: "phone", Service: "tcp/22", Count: 4}}}
	// The first look only takes stock.
	if got := w.observe(base, now); len(got) != 0 {
		t.Fatalf("the first look told of %+v", got)
	}
	kinds := func(es []stream.Event) (out []string) {
		for _, e := range es {
			out = append(out, e.Kind+"/"+e.Action)
		}
		return out
	}
	// More was refused, a device came, another left.
	s := base
	s.Peers = []PeerStatus{{Name: "laptop", Linked: true}, {Name: "phone", Linked: true, Connected: true, Path: "relay"}}
	s.Blocked = []filter.Block{{Inbound: true, Peer: "phone", Service: "tcp/22", Count: 7}, {Peer: "laptop", Service: "tcp/445", Count: 1}}
	got := w.observe(s, now.Add(time.Second))
	if strings.Join(kinds(got), " ") != "refused/inbound refused/outbound device/left device/connected" {
		t.Fatalf("got %v", kinds(got))
	}
	if got[0].Count != 3 || !strings.Contains(got[0].Text, "Refused tcp/22 from phone, 3 times") || *got[0].Inbound != true || got[0].Reporter != "nas" || got[0].Network != "home" {
		t.Errorf("unexpected refusal: %+v", got[0])
	}
	if !strings.Contains(got[3].Text, "through a server") || got[3].Peer != "phone" {
		t.Errorf("unexpected arrival: %+v", got[3])
	}
	if got := w.observe(s, now.Add(2*time.Second)); len(got) != 0 {
		t.Fatalf("nothing changed, and it told of %v", kinds(got))
	}

	// A peer that knows more of the log for a short while is no alarm; one
	// that does for long is, once. A contradiction is one at once.
	s.Peers[0].Ahead = true
	if got := w.observe(s, now.Add(10*time.Second)); len(got) != 0 {
		t.Fatalf("an alarm at once: %v", kinds(got))
	}
	s.Peers[1].Forked = true
	got = w.observe(s, now.Add(10*time.Second+behindAlarm))
	if strings.Join(kinds(got), " ") != "alarm/behind alarm/forked" || got[1].Severity != "critical" || got[0].Severity != "warning" {
		t.Fatalf("got %v", kinds(got))
	}
	if got := w.observe(s, now.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("the same alarms again: %v", kinds(got))
	}
	s.Peers[0].Ahead = false
	if got := w.observe(s, now.Add(time.Hour+time.Second)); strings.Join(kinds(got), " ") != "alarm/caught_up" {
		t.Fatalf("got %v", kinds(got))
	}

	// A server that is away for long, and comes back. An expiry.
	s.ServerError = "connection refused"
	at := now.Add(2 * time.Hour)
	if got := w.observe(s, at); len(got) != 0 {
		t.Fatalf("an alarm at once: %v", kinds(got))
	}
	if got := w.observe(s, at.Add(serverAlarm)); strings.Join(kinds(got), " ") != "alarm/server_down" || !strings.Contains(got[0].Text, "connection refused") {
		t.Fatalf("got %v", kinds(got))
	}
	s.ServerError, s.Expires, s.Unmet = "", at, []string{"knock 0.3 or newer"}
	if got := w.observe(s, at.Add(serverAlarm+time.Second)); strings.Join(kinds(got), " ") != "alarm/server_back alarm/expired alarm/unmet" {
		t.Fatalf("got %v", kinds(got))
	}
	if got := w.observe(s, at.Add(serverAlarm+time.Minute)); len(got) != 0 {
		t.Fatalf("told again: %v", kinds(got))
	}
}
