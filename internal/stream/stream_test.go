package stream

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func change(seq int, text string) Event {
	return Event{ID: fmt.Sprintf("chg-%04d", seq), Time: time.Now(), Kind: Change, Action: "policy", Severity: "info", Text: text, Network: "home", Reporter: "nas", Seq: &seq, Hash: fmt.Sprintf("%064d", seq), By: "ana"}
}

// received is a server that keeps every request it was sent.
type received struct {
	*httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	heads  []http.Header
	paths  []string
	answer func(w http.ResponseWriter, body []byte)
}

func receive(t *testing.T) *received {
	r := &received{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		r.bodies, r.heads, r.paths = append(r.bodies, b), append(r.heads, q.Header.Clone()), append(r.paths, q.URL.Path)
		answer := r.answer
		r.mu.Unlock()
		if answer != nil {
			answer(w, b)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *received) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

func TestDatadog(t *testing.T) {
	srv := receive(t)
	srv.answer = func(w http.ResponseWriter, _ []byte) { w.WriteHeader(202); w.Write([]byte("{}")) }
	old := datadogHost
	datadogHost = func(site string) string { return srv.URL + "/" + site }
	t.Cleanup(func() { datadogHost = old })

	d := Dest{Name: "dd", Kind: "datadog", Site: "datadoghq.eu", Secret: "KEY"}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	aged := change(1, "an old change")
	aged.Time = time.Now().Add(-48 * time.Hour)
	alarm := Event{ID: NewID(), Time: time.Now(), Kind: Alarm, Action: "forked", Severity: "critical", Text: "histories differ", Network: "home", Reporter: "nas"}
	if err := Send(t.Context(), d, []Event{aged, change(2, "a new change"), alarm}); err != nil {
		t.Fatal(err)
	}
	if srv.paths[0] != "/datadoghq.eu/api/v2/logs" || srv.heads[0].Get("DD-API-KEY") != "KEY" || srv.heads[0].Get("Content-Type") != "application/json" {
		t.Fatalf("sent to %s with %v", srv.paths[0], srv.heads[0])
	}
	var logs []map[string]any
	if err := json.Unmarshal(srv.bodies[0], &logs); err != nil || len(logs) != 3 {
		t.Fatalf("body is not an array of three logs: %v %s", err, srv.bodies[0])
	}
	// Datadog rejects a log whose own time is older than 18 hours.
	if _, has := logs[0]["timestamp"]; has {
		t.Error("an old change carries a time that Datadog would reject it for")
	}
	if _, has := logs[1]["timestamp"]; !has {
		t.Error("a new change carries no time")
	}
	if logs[1]["ddsource"] != "knock" || logs[1]["hostname"] != "nas" || logs[1]["message"] != "a new change" || logs[1]["status"] != "info" || logs[2]["status"] != "critical" || logs[1]["ddtags"] != "network:home,kind:change" {
		t.Errorf("unexpected log: %v", logs[1])
	}
	if k := logs[0]["knock"].(map[string]any); k["seq"].(float64) != 1 || k["by"] != "ana" || k["time"] == nil {
		t.Errorf("the event itself is not in the log: %v", k)
	}

	srv.answer = func(w http.ResponseWriter, _ []byte) { http.Error(w, `{"errors":["Forbidden"]}`, 403) }
	err := Send(t.Context(), d, []Event{change(3, "x")})
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "KEY") {
		t.Fatalf("a refused key gave %v", err)
	}
	for _, bad := range []Dest{{Name: "dd", Kind: "datadog", Site: "evil.example", Secret: "k"}, {Name: "dd", Kind: "datadog"}, {Name: "Bad Name", Kind: "datadog", Secret: "k"}} {
		if bad.Check() == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestElastic(t *testing.T) {
	srv := receive(t)
	srv.answer = func(w http.ResponseWriter, _ []byte) {
		// The first was stored before, the second is new.
		w.Write([]byte(`{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception","reason":"exists"}}},{"create":{"status":201}}]}`))
	}
	d := Dest{Name: "es", Kind: "elastic", URL: srv.URL + "/", Secret: "ZW5jb2RlZA=="}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	if err := Send(t.Context(), d, []Event{change(1, "one"), change(2, "two")}); err != nil {
		t.Fatalf("an event that was stored before should count as sent: %v", err)
	}
	if srv.paths[0] != "/logs-knock-default/_bulk" || srv.heads[0].Get("Authorization") != "ApiKey ZW5jb2RlZA==" || srv.heads[0].Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("sent to %s with %v", srv.paths[0], srv.heads[0])
	}
	body := string(srv.bodies[0])
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if !strings.HasSuffix(body, "\n") || len(lines) != 4 {
		t.Fatalf("not four lines that end in a newline: %q", body)
	}
	var action map[string]map[string]string
	var doc map[string]any
	if json.Unmarshal([]byte(lines[0]), &action) != nil || action["create"]["_id"] != "chg-0001" || json.Unmarshal([]byte(lines[1]), &doc) != nil {
		t.Fatalf("unexpected lines: %s", lines[:2])
	}
	if doc["message"] != "one" || doc["@timestamp"] == nil || doc["event"].(map[string]any)["action"] != "change-policy" || doc["observer"].(map[string]any)["name"] != "nas" || doc["knock"].(map[string]any)["hash"] == "" {
		t.Errorf("unexpected document: %v", doc)
	}

	srv.answer = func(w http.ResponseWriter, _ []byte) {
		w.Write([]byte(`{"errors":true,"items":[{"create":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]}`))
	}
	if err := Send(t.Context(), d, []Event{change(3, "three")}); err == nil || !strings.Contains(err.Error(), "bad field") {
		t.Fatalf("a refused document gave %v", err)
	}
	d.Secret = "elastic:secret"
	srv.answer = func(w http.ResponseWriter, _ []byte) {
		w.Write([]byte(`{"errors":false,"items":[{"create":{"status":201}}]}`))
	}
	if err := Send(t.Context(), d, []Event{change(4, "four")}); err != nil || !strings.HasPrefix(srv.heads[2].Get("Authorization"), "Basic ") {
		t.Fatalf("a name and password: %v, %q", err, srv.heads[2].Get("Authorization"))
	}
	for _, bad := range []Dest{{Name: "es", Kind: "elastic", URL: "http://logs.example:9200", Secret: "k"}, {Name: "es", Kind: "elastic", URL: "https://u:p@logs.example", Secret: "k"}, {Name: "es", Kind: "elastic", URL: srv.URL, Secret: "k", Index: "Bad/Index"}, {Name: "es", Kind: "elastic", URL: srv.URL + "?pretty", Secret: "k"}} {
		if err := bad.Check(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestHTTP(t *testing.T) {
	srv := receive(t)
	d := Dest{Name: "hook", Kind: "http", URL: srv.URL + "/in", Secret: "token", Sign: "shared"}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	if err := Send(t.Context(), d, []Event{change(1, "one")}); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("shared"))
	mac.Write(srv.bodies[0])
	if got := srv.heads[0].Get("X-Knock-Signature"); got != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("the signature %q is not of the body", got)
	}
	if srv.heads[0].Get("Authorization") != "Bearer token" {
		t.Errorf("Authorization is %q", srv.heads[0].Get("Authorization"))
	}
	var got struct {
		Source string
		Events []Event
	}
	if json.Unmarshal(srv.bodies[0], &got) != nil || got.Source != "knock" || len(got.Events) != 1 || *got.Events[0].Seq != 1 {
		t.Errorf("unexpected body %s", srv.bodies[0])
	}
	for _, address := range []string{"https://example.com/in?token=SECRET", "https://example.com/services/T0/SECRET"} {
		if with := (Dest{Kind: "http", URL: address}); with.To() != "https://example.com/…" {
			t.Errorf("status would show %s for %s", with.To(), address)
		}
	}
	// An endpoint that repeats the token in its answer does not get it into
	// what status shows.
	srv.answer = func(w http.ResponseWriter, _ []byte) { http.Error(w, "bad token: token\x1b[31m and shared", 401) }
	if err := Send(t.Context(), d, []Event{change(9, "x")}); err == nil || strings.Contains(err.Error(), "token:") && strings.Contains(err.Error(), ": token") || strings.Contains(err.Error(), "shared") || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("the error repeats a key or a control character: %q", err)
	}
	// The key is not sent on to wherever the endpoint points.
	other := receive(t)
	srv.answer = func(w http.ResponseWriter, _ []byte) { w.Header().Set("Location", other.URL); w.WriteHeader(307) }
	if err := Send(t.Context(), d, []Event{change(2, "two")}); err == nil || other.count() != 0 {
		t.Fatalf("a redirect was followed with the key: %v, %d requests", err, other.count())
	}
}

func TestSyslog(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	lines := make(chan string, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				lines <- sc.Text()
			}
			c.Close()
		}
	}()
	e := change(7, "Replaced the rules")
	e.Severity = "warning"
	for kind, want := range map[string]string{"wazuh": "<132>" + e.Time.Format(time.Stamp) + " nas knock: {", "syslog": "<132>1 " + e.Time.UTC().Format("2006-01-02T15:04:05.000Z") + " nas knock - change - {"} {
		d := Dest{Name: "s", Kind: kind, URL: "tcp://" + ln.Addr().String()}
		if err := d.Check(); err != nil {
			t.Fatal(err)
		}
		if err := Send(t.Context(), d, []Event{e}); err != nil {
			t.Fatal(err)
		}
		line := <-lines
		if !strings.HasPrefix(line, want) {
			t.Errorf("%s: %q does not start with %q", kind, line, want)
		}
		var msg map[string]Event
		if err := json.Unmarshal([]byte(line[strings.Index(line, "{"):]), &msg); err != nil || *msg["knock"].Seq != 7 {
			t.Errorf("%s: the text is not the event as JSON: %v %q", kind, err, line)
		}
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	d := Dest{Name: "s", Kind: "wazuh", URL: "udp://" + pc.LocalAddr().String()}
	if err := Send(t.Context(), d, []Event{e, e}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || strings.Count(string(buf[:n]), "<132>") != 1 || strings.HasSuffix(string(buf[:n]), "\n") {
		t.Errorf("a datagram is not one message: %v %q", err, buf[:n])
	}
	// A port that nothing listens on says so, even over UDP.
	closed := pc.LocalAddr().String()
	pc.Close()
	if err := Send(t.Context(), Dest{Name: "s", Kind: "wazuh", URL: "udp://" + closed}, []Event{e}); err == nil {
		t.Error("events to a closed port count as sent")
	}
	for _, bad := range []Dest{{Name: "s", Kind: "syslog", URL: "udp://logs.example"}, {Name: "s", Kind: "syslog", URL: "logs.example:514"}, {Name: "s", Kind: "syslog", URL: "tcp://user:word@127.0.0.1:514"}, {Name: "s", Kind: "syslog", URL: "tcp://127.0.0.1:514/x?y=1"}} {
		if bad.Check() == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	far := Dest{Name: "s", Kind: "syslog", URL: "tls://logs.example"}
	if err := far.Check(); err != nil || far.URL != "tls://logs.example:6514" {
		t.Errorf("tls without a port: %v %s", err, far.URL)
	}
}

// log is a source of changes that a test adds to.
type log struct {
	mu sync.Mutex
	n  int
}

func (l *log) Changes(from, max int) ([]Event, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Event
	for i := from; i < l.n && len(out) < max; i++ {
		out = append(out, change(i, fmt.Sprintf("change %d", i)))
	}
	return out, l.n, nil
}

func (l *log) add(n int) {
	l.mu.Lock()
	l.n += n
	l.mu.Unlock()
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("it never happened: %s", what)
}

func fileEvents(t *testing.T, path string) []Event {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	// A line that is being written is not read yet.
	b = b[:bytes.LastIndexByte(b, '\n')+1]
	var out []Event
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("a line of %s is not an event: %q", path, line)
		}
		out = append(out, e)
	}
	return out
}

func TestRunner(t *testing.T) {
	dir := t.TempDir()
	out, old := filepath.Join(dir, "events.json"), filepath.Join(dir, "all.json")
	src := &log{n: 3}
	made := time.Now().Truncate(time.Second)
	c := Config{Streams: []Dest{{Name: "new", Kind: "file", URL: out, Made: made}, {Name: "all", Kind: "file", URL: old, History: true, Send: []string{Change}, Made: made}}}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, File)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the keys are readable by others: %v", fi.Mode())
	}
	start := func() (*Runner, context.CancelFunc, chan struct{}) {
		r := NewRunner(dir, src)
		r.Tick = 20 * time.Millisecond
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { r.Run(ctx); close(done) }()
		return r, cancel, done
	}
	r, cancel, done := start()
	// With history, everything so far is sent; without, only what comes after.
	eventually(t, "the history arrives", func() bool { return len(fileEvents(t, old)) == 3 })
	src.add(2)
	eventually(t, "new changes arrive at both", func() bool { return len(fileEvents(t, old)) == 5 && len(fileEvents(t, out)) == 2 })
	if got := fileEvents(t, out); *got[0].Seq != 3 || *got[1].Seq != 4 {
		t.Errorf("the destination without history got changes %d and %d", *got[0].Seq, *got[1].Seq)
	}
	// What is not a change goes only to who asked for it.
	r.Add(Event{ID: NewID(), Kind: Refused, Text: "refused"})
	eventually(t, "a refusal arrives", func() bool { return len(fileEvents(t, out)) == 3 })
	if len(fileEvents(t, old)) != 5 {
		t.Error("a destination for changes only got something else")
	}
	eventually(t, "the state is saved", func() bool {
		st := r.Status()
		return len(st) == 2 && st[0].Sent == 3 && st[1].Sent == 5 && st[0].Waiting == 0 && st[0].Error == ""
	})
	cancel()
	<-done

	// After a restart nothing is sent twice, and what happened meanwhile is.
	src.add(1)
	r, cancel, done = start()
	eventually(t, "the change made while it was off arrives", func() bool { return len(fileEvents(t, old)) == 6 && len(fileEvents(t, out)) == 4 })

	// A destination that is made again under its old name starts again.
	c.Streams[1].Made = made.Add(time.Hour)
	os.Remove(old)
	time.Sleep(30 * time.Millisecond) // so that the file's time differs
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new one gets the history", func() bool { return len(fileEvents(t, old)) == 6 })

	// A file that cannot be used stops the sending and says why.
	os.WriteFile(filepath.Join(dir, File), []byte(`{"streams":[{"name":"x","kind":"nothing"}]}`), 0o600)
	eventually(t, "the problem is said", func() bool { return strings.Contains(r.Problem(), "not a kind") && len(r.Status()) == 0 })
	cancel()
	<-done
}

func TestRunnerRetries(t *testing.T) {
	dir := t.TempDir()
	srv := receive(t)
	srv.answer = func(w http.ResponseWriter, _ []byte) { http.Error(w, "down", 503) }
	src := &log{n: 1}
	c := Config{Streams: []Dest{{Name: "hook", Kind: "http", URL: srv.URL, History: true, Made: time.Now()}}}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(dir, src)
	r.Tick = 10 * time.Millisecond
	// The runner writes into dir, so it has ended before dir is taken away.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "the failure shows", func() bool {
		st := r.Status()
		return len(st) == 1 && strings.Contains(st[0].Error, "503") && st[0].Waiting == 1 && !st[0].Since.IsZero()
	})
	r.Add(Event{ID: NewID(), Kind: Alarm, Text: "kept while it is down"})
	srv.mu.Lock()
	srv.answer = nil
	srv.mu.Unlock()
	eventually(t, "it is sent once the endpoint is back", func() bool {
		st := r.Status()
		return st[0].Sent == 2 && st[0].Error == "" && st[0].Waiting == 0
	})
	var last struct{ Events []Event }
	srv.mu.Lock()
	json.Unmarshal(srv.bodies[len(srv.bodies)-1], &last)
	srv.mu.Unlock()
	if len(last.Events) != 2 || last.Events[0].Kind != Change || last.Events[1].Kind != Alarm {
		t.Errorf("after the failure it sent %+v", last.Events)
	}
}

// One event that a destination refuses for good is found and left out, and
// the ones after it arrive. A destination that refuses them all is broken:
// the log is not emptied into it.
func TestRefusedEventIsSkipped(t *testing.T) {
	for _, all := range []bool{false, true} {
		dir := t.TempDir()
		srv := receive(t)
		var mu sync.Mutex
		var took []int
		srv.answer = func(w http.ResponseWriter, body []byte) {
			var in struct{ Events []Event }
			json.Unmarshal(body, &in)
			for _, e := range in.Events {
				if all || *e.Seq == 2 {
					http.Error(w, "field [seq] is not allowed", 400)
					return
				}
			}
			mu.Lock()
			for _, e := range in.Events {
				took = append(took, *e.Seq)
			}
			mu.Unlock()
		}
		c := Config{Streams: []Dest{{Name: "hook", Kind: "http", URL: srv.URL, History: true, Made: time.Now()}}}
		if err := c.Save(dir); err != nil {
			t.Fatal(err)
		}
		r := NewRunner(dir, &log{n: 6})
		r.Tick = 10 * time.Millisecond
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { r.Run(ctx); close(done) }()
		if all {
			eventually(t, "it stops skipping", func() bool {
				st := r.Status()
				return len(st) == 1 && st[0].Skipped == maxSkips && strings.Contains(st[0].Error, "400") && st[0].Waiting == 6-maxSkips
			})
		} else {
			eventually(t, "the others arrive", func() bool {
				st := r.Status()
				return len(st) == 1 && st[0].Sent == 5 && st[0].Skipped == 1 && st[0].Waiting == 0 && st[0].Error == "" && strings.Contains(st[0].Refusal, "not allowed")
			})
			mu.Lock()
			if fmt.Sprint(took) != "[0 1 3 4 5]" {
				t.Errorf("it took %v", took)
			}
			mu.Unlock()
		}
		cancel()
		<-done // it writes into dir, which is taken away after this
	}
}

func TestQueueAndSettings(t *testing.T) {
	dir := t.TempDir()
	c := Config{Streams: []Dest{{Name: "f", Kind: "file", URL: filepath.Join(dir, "e.json"), Send: []string{Alarm, Refused}, Made: time.Now()}}}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(dir, &log{})
	r.reload()
	// A flood of refusals does not push an alarm out.
	r.Add(Event{ID: "alarm", Kind: Alarm})
	for range maxQueue + 50 {
		r.Add(Event{ID: NewID(), Kind: Refused})
	}
	s := r.states["f"]
	if len(s.queue) != maxQueue || s.Dropped != 51 || s.queue[0].ID != "alarm" {
		t.Fatalf("%d wait, %d were dropped, the first is %s", len(s.queue), s.Dropped, s.queue[0].ID)
	}
	// Two destinations with one name would share what is owed to each.
	c.Streams = append(c.Streams, c.Streams[0])
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "two destinations") {
		t.Errorf("the same name twice: %v", err)
	}
	// A pipe that nobody reads is refused at once, and holds nothing up.
	pipe := filepath.Join(dir, "pipe")
	if err := mkfifo(pipe); err == nil { // Windows has no such pipes
		done := make(chan error, 1)
		go func() { done <- Send(t.Context(), Dest{Kind: "file", URL: pipe}, []Event{change(1, "x")}) }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("wrote into a pipe")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a pipe holds the sending up")
		}
	}
	// Without history, sending starts where the destination was added, and
	// not where the device happens to look first.
	start := 2
	dir = t.TempDir()
	out := filepath.Join(dir, "e.json")
	c = Config{Streams: []Dest{{Name: "f", Kind: "file", URL: out, Start: &start, Made: time.Now()}}}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	r = NewRunner(dir, &log{n: 4})
	r.Flush(t.Context())
	if got := fileEvents(t, out); len(got) != 2 || *got[0].Seq != 2 {
		t.Fatalf("it sent %d changes", len(got))
	}
}
