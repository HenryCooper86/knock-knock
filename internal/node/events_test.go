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

	"knock-knock/internal/filter"
	"knock-knock/internal/stream"
	"knock-knock/internal/trust"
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
