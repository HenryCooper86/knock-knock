package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/stream"
)

// A destination is added from a terminal: the key is typed and not shown, a
// test event must arrive first, and the key ends up where only the
// administrator reads it.
func TestLogsCommand(t *testing.T) {
	n := newTestNet(t)
	dir := n.enroll("nas")
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	statusSocket = filepath.Join(t.TempDir(), "none.sock")
	rootWas, askWas := isRoot, askPassphrase
	t.Cleanup(func() { statusSocket, isRoot, askPassphrase = socketPath, rootWas, askWas })

	var mu sync.Mutex
	var got []stream.Event
	var auth []string
	status := 200
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in struct{ Events []stream.Event }
		b, _ := io.ReadAll(q.Body)
		json.Unmarshal(b, &in)
		mu.Lock()
		defer mu.Unlock()
		got, auth = append(got, in.Events...), append(auth, q.Header.Get("Authorization"))
		w.WriteHeader(status)
	}))
	t.Cleanup(hook.Close)
	logs := func(args ...string) error { return dispatch(t.Context(), "logs", args) }

	isRoot = func() bool { return false }
	if err := logs("add", "http", "--url", hook.URL); err == nil || !strings.Contains(err.Error(), "sudo knk logs add http") {
		t.Fatalf("without the administrator: %v", err)
	}
	isRoot = func() bool { return true }
	askPassphrase = func(string) (string, error) { return "TOKEN-1", nil }

	// An endpoint that refuses the test event is not added.
	status = 403
	if err := logs("add", "http", "--url", hook.URL, "--auth"); err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "nothing was added") {
		t.Fatalf("a refused test: %v", err)
	}
	if c, err := stream.Load(string(dir)); err != nil || len(c.Streams) != 0 {
		t.Fatalf("it was added all the same: %+v %v", c, err)
	}
	status = 200
	for _, bad := range [][]string{{"add", "http", "--url", "http://logs.example/in"}, {"add", "nothing", "--url", hook.URL}, {"add", "http", "--url", hook.URL, "--send", "gossip"},
		{"add", "datadog", "--site", "evil.example"}, {"add"}, {"remove", "none"}, {"test", "none"}} {
		if err := logs(bad...); err == nil {
			t.Errorf("knk logs %v was accepted", bad)
		}
	}

	n.ok(logs("add", "http", "--url", hook.URL, "--auth", "--send", "changes,alarms", "--history"))
	c, err := stream.Load(string(dir))
	n.ok(err)
	if len(c.Streams) != 1 {
		t.Fatalf("saved %+v", c)
	}
	d := c.Streams[0]
	if d.Name != "http" || d.Secret != "TOKEN-1" || !d.History || !slices.Equal(d.Send, []string{stream.Change, stream.Alarm}) || d.Made.IsZero() {
		t.Fatalf("saved %+v", d)
	}
	if fi, err := os.Stat(filepath.Join(string(dir), stream.File)); err != nil || !private(fi.Mode()) {
		t.Fatalf("the file with the key: %v %v", fi, err)
	}
	mu.Lock()
	last := got[len(got)-1]
	if last.Kind != "test" || last.Reporter != "nas" || last.Network != "home" || auth[len(auth)-1] != "Bearer TOKEN-1" {
		t.Errorf("the test event was %+v with %q", last, auth[len(auth)-1])
	}
	before := len(got)
	mu.Unlock()

	if err := logs("add", "http", "--url", hook.URL); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("the same name twice: %v", err)
	}
	n.ok(logs("add", "file", "--name", "copy", "--url", filepath.Join(t.TempDir(), "events.json")))
	if c, _ := stream.Load(string(dir)); len(c.Streams) != 2 || c.Streams[1].Start == nil || *c.Streams[1].Start < 2 || c.Streams[0].Start != nil {
		t.Fatalf("where sending starts was not saved: %+v", c.Streams)
	}
	// A key can come in a file, which is read once and deleted. A link in
	// its place is not followed.
	keys := t.TempDir()
	n.ok(os.WriteFile(filepath.Join(keys, "key"), []byte("TOKEN-2\n"), 0o600))
	n.ok(os.Symlink(filepath.Join(keys, "key"), filepath.Join(keys, "link")))
	if err := logs("add", "http", "--name", "linked", "--url", hook.URL, "--key-file", filepath.Join(keys, "link")); err == nil {
		t.Fatal("followed a link to a key")
	}
	n.ok(logs("add", "http", "--name", "filed", "--url", hook.URL, "--key-file", filepath.Join(keys, "key")))
	if _, err := os.Stat(filepath.Join(keys, "key")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the file with the key was left")
	}
	if mu.Lock(); auth[len(auth)-1] != "Bearer TOKEN-2" {
		t.Errorf("the key from the file was sent as %q", auth[len(auth)-1])
	}
	mu.Unlock()
	n.ok(logs("remove", "filed"))
	mu.Lock()
	before = len(got)
	mu.Unlock()
	n.ok(logs("test", "http"))
	if mu.Lock(); len(got) != before+1 {
		t.Errorf("'logs test' sent %d events", len(got)-before)
	}
	mu.Unlock()
	n.ok(logs()) // knock is not running, so the list comes from the file
	n.ok(logs("remove", "http"))
	if c, _ := stream.Load(string(dir)); len(c.Streams) != 1 || c.Streams[0].Name != "copy" {
		t.Fatalf("after removing: %+v", c)
	}
}

// From the dashboard, the key is asked for in a window of the system and
// handed to the administrator's side in a private file. It is in no argument
// and in nothing that the page gets.
func TestLogsFromTheDashboard(t *testing.T) {
	n := newTestNet(t)
	n.dash.ctx = t.Context()
	type call struct {
		why  string
		args []string
		key  string
		url  string
		mode os.FileMode
	}
	ran := make(chan call, 1)
	old := asRoot
	asRoot = func(_ context.Context, why string, args ...string) error {
		c := call{why: why, args: args}
		for _, a := range args {
			if file, ok := strings.CutPrefix(a, "--key-file="); ok {
				fi, err := os.Stat(file)
				if err != nil {
					return err
				}
				b, _ := os.ReadFile(file)
				c.key, c.mode = string(b), fi.Mode().Perm()
			}
			if file, ok := strings.CutPrefix(a, "--url-file="); ok {
				b, _ := os.ReadFile(file)
				c.url = string(b)
			}
		}
		ran <- c
		return errors.New("datadoghq.eu answered 403 Forbidden (the key was not accepted)")
	}
	t.Cleanup(func() { asRoot = old })
	idle := func() webHere {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var h webHere
			n.must("here", m{}, &h)
			if !h.Trying.Busy {
				return h
			}
			if time.Now().After(end) {
				t.Fatal("still trying")
			}
		}
	}

	// What is wrong with the rest is said before anyone is asked for a key.
	asked := answer(t, "  DD-KEY\n")
	for _, bad := range []m{{"kind": "datadog", "site": "evil.example"}, {"kind": "elastic", "url": "http://es.example:9200"}, {"kind": "http", "url": "https://x.example", "send": []string{"gossip"}},
		{"kind": "file", "url": "relative"}, {"kind": "syslog", "url": "udp://logs.example"}, {"kind": "datadog", "name": "--no-test"}} {
		if e := n.call("logs-add", bad, nil); e == "" {
			t.Errorf("%v was accepted", bad)
		}
	}
	if len(*asked) != 0 {
		t.Fatalf("asked for a key although the rest was wrong: %q", *asked)
	}

	var out json.RawMessage
	n.must("logs-add", m{"kind": "datadog", "site": "datadoghq.eu", "send": []string{"change", "alarm"}, "history": true}, &out)
	c := <-ran
	want := []string{"logs", "add", "datadog", "--name=datadog", "--page", "--send=change,alarm", "--site=datadoghq.eu", "--history"}
	if !slices.Equal(c.args[:len(c.args)-1], want) || c.key != "DD-KEY" || !private(c.mode) || !strings.Contains(c.why, "datadoghq.eu") {
		t.Fatalf("ran %+v", c)
	}
	if strings.Contains(strings.Join(c.args, " ")+string(out), "DD-KEY") {
		t.Fatalf("the key is in an argument or went to the page: %v %s", c.args, out)
	}
	if len(*asked) != 1 || !strings.Contains((*asked)[0], "Datadog API key") {
		t.Fatalf("asked %q", *asked)
	}
	// What went wrong on the administrator's side is said, and the file with
	// the key is gone.
	if h := idle(); !strings.Contains(h.Trying.Problem, "403") {
		t.Fatalf("the problem: %+v", h.Trying)
	}
	file := strings.TrimPrefix(c.args[len(c.args)-1], "--key-file=")
	if _, err := os.Stat(filepath.Dir(file)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the key was left in %s", file)
	}

	// Nobody types a key: nothing is added.
	answer(t)
	if e := n.call("logs-add", m{"kind": "elastic", "url": "https://es.example:9200"}, nil); e == "" {
		t.Fatal("added without a key")
	}
	// An endpoint with a token and a signature asks twice; a file asks for nothing.
	asked = answer(t, "TOKEN", "SHARED")
	n.must("logs-add", m{"kind": "http", "name": "hook", "url": "https://example.com/in?token=T", "auth": true, "sign": true}, nil)
	c = <-ran
	if len(*asked) != 2 || !slices.ContainsFunc(c.args, func(a string) bool { return strings.HasPrefix(a, "--sign-file=") }) || c.url != "https://example.com/in?token=T" {
		t.Fatalf("asked %d times, ran %v with the address %q", len(*asked), c.args, c.url)
	}
	// An address can hold a token, so it is no argument, and neither the
	// system's window nor a command to type instead repeats it.
	if all := strings.Join(c.args, " ") + c.why; strings.Contains(all, "token=T") || strings.Contains(all, "/in") {
		t.Fatalf("the address is in an argument or in the window: %v %q", c.args, c.why)
	}
	if hand := byHand(c.args); strings.Contains(hand, "-file") || strings.Contains(hand, "--page") || !strings.Contains(hand, "--auth") || !strings.Contains(hand, "--sign") {
		t.Errorf("the command to type instead: %s", hand)
	}
	idle()
	asked = answer(t)
	events := filepath.Join(os.TempDir(), "knock-events.json") // a whole path on any system
	n.must("logs-add", m{"kind": "file", "url": events, "send": []string{"change", "refused", "alarm", "device"}}, nil)
	c = <-ran
	if len(*asked) != 0 || !slices.Equal(c.args, []string{"logs", "add", "file", "--name=file", "--page", "--url=" + events}) {
		t.Fatalf("asked %d times, ran %v", len(*asked), c.args)
	}
	idle()

	if e := n.call("logs-remove", m{"name": "--history"}, nil); e == "" {
		t.Fatal("took a flag for a name")
	}
	n.must("logs-remove", m{"name": "hook"}, nil)
	if c = <-ran; !slices.Equal(c.args, []string{"logs", "remove", "hook"}) {
		t.Fatalf("ran %v", c.args)
	}
	idle()
}
