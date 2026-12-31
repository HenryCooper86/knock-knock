package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HenryCooper86/knock-knock/internal/flow"
	"github.com/HenryCooper86/knock-knock/internal/node"
)

// Channels and workflows are set up from a terminal: an address is typed and
// not shown, a test message must arrive first, and nothing is kept that
// would not run.
func TestWorkflowsCommand(t *testing.T) {
	n := newTestNet(t)
	dir := n.enroll("nas")
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	statusSocket = filepath.Join(t.TempDir(), "none.sock")
	rootWas, askWas := isRoot, askPassphrase
	t.Cleanup(func() { statusSocket, isRoot, askPassphrase = socketPath, rootWas, askWas })

	var mu sync.Mutex
	var got []string
	status := 200
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in struct{ Text string }
		b, _ := io.ReadAll(q.Body)
		json.Unmarshal(b, &in)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, in.Text)
		w.WriteHeader(status)
	}))
	t.Cleanup(hook.Close)
	texts := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := got
		got = nil
		return out
	}
	run := func(args ...string) error { return dispatch(t.Context(), "workflows", args) }

	isRoot = func() bool { return false }
	if err := run("channel", "add", "slack"); err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("without the administrator: %v", err)
	}
	isRoot = func() bool { return true }
	askPassphrase = func(string) (string, error) { return hook.URL + "/services/SECRET", nil }

	// A chat that refuses the test message is not added.
	status = 404
	if err := run("channel", "add", "slack"); err == nil || !strings.Contains(err.Error(), "nothing was added") {
		t.Fatalf("a refused test: %v", err)
	}
	status = 200
	texts()
	n.ok(run("channel", "add", "slack", "--name", "chat"))
	if said := texts(); len(said) != 1 || !strings.HasPrefix(said[0], "A test from nas: this channel works") {
		t.Fatalf("the test message: %q", said)
	}
	if fi, err := os.Stat(filepath.Join(string(dir), flow.File)); err != nil || !private(fi.Mode()) {
		t.Fatalf("the file with the address can be read by others: %v %v", fi.Mode(), err)
	}
	for _, bad := range [][]string{{"channel", "add", "slack", "--name", "chat"}, {"channel", "add", "pigeon"}, {"channel", "add", "email", "--server", "smtp://mail.example.com"},
		{"channel", "remove", "none"}, {"channel", "test", "none"}, {"channel"}, {"set"}, {"test", "none"}, {"remove", "none"}, {"nonsense"}} {
		if err := run(bad...); err == nil {
			t.Errorf("knk workflows %v was accepted", bad)
		}
	}

	write := func(flows string) string {
		file := filepath.Join(t.TempDir(), "workflows.json")
		n.ok(os.WriteFile(file, []byte(flows), 0o600))
		return file
	}
	// A file that names a channel that is not there, or holds something
	// else than workflows, changes nothing.
	for _, bad := range []string{
		`{"flows":[{"name":"a","on":{"event":"change"},"do":[{"kind":"tell","channel":"pager"}]}]}`,
		`{"flows":[{"name":"a","on":{"event":"change"},"do":[]}]}`,
		`{"flows":[],"channels":[{"name":"x","kind":"slack","url":"https://evil.example/"}]}`,
		`not json`,
	} {
		if err := run("set", "--file", write(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	n.ok(run("set", "--file", write(`{"flows":[
		{"name":"new-devices","on":{"event":"device_added"},"if":[{"field":"device","op":"is","value":"tv"}],"do":[{"kind":"tell","channel":"chat","text":"{device} joined"},{"kind":"prepare","change":"add_group","group":"new"}]},
		{"name":"renew","on":{"event":"expires_soon"},"do":[{"kind":"prepare","change":"renew"}]}]}`)))
	c, err := flow.Load(string(dir))
	n.ok(err)
	if len(c.Flows) != 2 || len(c.Channels) != 1 || c.Flows[1].On.Days != 7 || c.Channels[0].URL != hook.URL+"/services/SECRET" {
		t.Fatalf("saved %+v", c)
	}

	// A channel in use stays.
	if err := run("channel", "remove", "chat"); err == nil || !strings.Contains(err.Error(), "new-devices tells chat") {
		t.Fatalf("removed a channel in use: %v", err)
	}
	texts()
	n.ok(run("test", "new-devices"))
	if said := texts(); len(said) != 1 || !strings.Contains(said[0], "This is a test") || !strings.Contains(said[0], "tv joined") {
		t.Fatalf("the trial run said %q", said)
	}
	n.ok(run("channel", "test", "chat"))
	n.ok(run())
	n.ok(run("show"))
	n.ok(run("remove", "new-devices"))
	n.ok(run("channel", "remove", "chat"))
	if c, err := flow.Load(string(dir)); err != nil || len(c.Flows) != 1 || len(c.Channels) != 0 {
		t.Fatalf("after removing: %+v %v", c, err)
	}
}

// The page gets what there is to build with, and never an address.
func TestWorkflowsPage(t *testing.T) {
	n := newTestNet(t)
	dir := n.enroll("nas")
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	t.Setenv("KNOCK_ADMIN_DIR", t.TempDir())
	statusSocket = filepath.Join(t.TempDir(), "none.sock")
	t.Cleanup(func() { statusSocket = socketPath })
	d := &dash{}
	out, err := d.workflowsHere(context.Background(), nil, nil)
	n.ok(err)
	b, _ := json.Marshal(out)
	var page struct {
		Joined, Running bool
		Triggers        []struct{ Event, Words string }
		Fields, Changes []map[string]string
		Kinds           []map[string]string
		Flows           []flow.Flow
	}
	n.ok(json.Unmarshal(b, &page))
	if !page.Joined || page.Running || len(page.Triggers) != len(flow.Triggers) || len(page.Fields) != 4 || len(page.Changes) != 4 || len(page.Kinds) != 3 || page.Flows == nil {
		t.Fatalf("the page got %s", b)
	}
	// Nothing can be saved for a device that does not run: there is nobody to run it.
	if _, err := d.saveWorkflows(context.Background(), nil, []byte(`{"flows":[]}`)); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("saved without a device: %v", err)
	}
	if _, err := dismissPrepared(context.Background(), nil, []byte(`{"id":"../../x"}`)); err == nil {
		t.Fatal("dismissed something that is no prepared change")
	}
	_, err = dismissPrepared(context.Background(), nil, []byte(`{"id":"draft-0123456789abcdef"}`))
	n.ok(err)
	if _, err := d.workflowDo(context.Background(), nil, []byte(`{"what":"test","name":"Bad Name; rm"}`)); err == nil {
		t.Fatal("ran a command for a name that is no name")
	}
}

// fakeDevice answers as a running knock would, from the workflows the
// administrator's side saved, with drafts that a test puts there.
func fakeDevice(t *testing.T, dir node.Dir, drafts func() []flow.Draft) {
	t.Helper()
	// The path of a socket has to be short.
	tmp, err := os.MkdirTemp("", "kn")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(tmp, "s"))
	if err != nil {
		t.Fatal(err)
	}
	statusSocket = filepath.Join(tmp, "s")
	t.Cleanup(func() { statusSocket = socketPath; ln.Close(); os.RemoveAll(tmp) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cfg, _ := flow.Load(string(dir))
			st := node.Status{Name: "nas", Network: "home", Workflows: cfg.Flows, Channels: cfg.Places(), Prepared: drafts()}
			for _, f := range cfg.Flows {
				st.WorkflowStatus = append(st.WorkflowStatus, flow.Status{Name: f.Name, Off: f.Off})
			}
			json.NewEncoder(c).Encode(st)
			c.Close()
		}
	}()
}

// From the dashboard, a channel's address is asked for in a window of the
// system and handed to the administrator's side in a private file. It is in
// no argument and in nothing that the page gets. Workflows are checked
// before anyone is asked for a password.
func TestWorkflowsFromTheDashboard(t *testing.T) {
	n := newTestNet(t)
	n.dash.ctx = t.Context()
	dir := n.enroll("nas")
	t.Setenv("KNOCK_STATE_DIR", string(dir))
	var mu sync.Mutex
	var got []string
	var drafts []flow.Draft
	fakeDevice(t, dir, func() []flow.Draft { mu.Lock(); defer mu.Unlock(); return slices.Clone(drafts) })
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in struct{ Text string }
		b, _ := io.ReadAll(q.Body)
		json.Unmarshal(b, &in)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, in.Text)
	}))
	t.Cleanup(hook.Close)
	secret := hook.URL + "/services/SECRET-PATH"

	// The administrator's side is this test: it runs what it is asked to.
	type call struct {
		why  string
		args []string
		mode os.FileMode
	}
	var ran []call
	var refuse error
	oldRoot, oldIs := asRoot, isRoot
	isRoot = func() bool { return true }
	asRoot = func(ctx context.Context, why string, args ...string) error {
		c := call{why: why, args: args}
		for _, a := range args {
			if file, ok := strings.CutPrefix(a, "--url-file="); ok {
				if fi, err := os.Stat(file); err == nil {
					c.mode = fi.Mode()
				}
			}
		}
		mu.Lock()
		ran = append(ran, c)
		no := refuse
		mu.Unlock()
		if no != nil {
			return no
		}
		// On Windows a test runs as an administrator, whose files are not
		// ones that a user made for the administrator's side.
		if runtime.GOOS == "windows" {
			args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--page" })
		}
		return dispatch(ctx, args[0], args[1:])
	}
	t.Cleanup(func() { asRoot, isRoot = oldRoot, oldIs })
	page := func() (webWorkflows, string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var raw json.RawMessage
			n.must("workflows", m{}, &raw)
			var w webWorkflows
			n.ok(json.Unmarshal(raw, &w))
			if !w.Trying.Busy {
				return w, string(raw)
			}
			if time.Now().After(end) {
				t.Fatal("still trying")
			}
		}
	}
	last := func() call { mu.Lock(); defer mu.Unlock(); return ran[len(ran)-1] }

	// What is wrong with the rest is said before anyone is asked for anything.
	asked := answer(t, secret)
	for _, bad := range []m{{"kind": "slack", "name": "Bad Name"}, {"kind": "pigeon"}, {"kind": "email", "server": "mail.example.com", "from": "a@example.com", "to": []string{"b@example.com"}},
		{"kind": "email", "server": "smtp://mail.example.com", "from": "a@example.com", "to": []string{}}, {"kind": "slack", "name": "--no-test"}} {
		if e := n.call("channel-add", bad, nil); e == "" {
			t.Errorf("%v was accepted", bad)
		}
	}
	if len(*asked) != 0 || last == nil || func() int { mu.Lock(); defer mu.Unlock(); return len(ran) }() != 0 {
		t.Fatalf("asked %q and ran %v although the rest was wrong", *asked, ran)
	}

	var out json.RawMessage
	n.must("channel-add", m{"kind": "slack", "name": "chat"}, &out)
	w, raw := page()
	c := last()
	if len(*asked) != 1 || !strings.Contains((*asked)[0], "webhook") || !private(c.mode) {
		t.Fatalf("asked %q, the file's mode is %v", *asked, c.mode)
	}
	if all := strings.Join(c.args, " ") + c.why + string(out) + raw; strings.Contains(all, "SECRET-PATH") || strings.Contains(all, hook.URL) {
		t.Fatalf("the address is in an argument, in the window's reason or went to the page: %v %q %s", c.args, c.why, raw)
	}
	if !slices.Equal(c.args[:6], []string{"workflows", "channel", "add", "slack", "--page", "--name=chat"}) {
		t.Fatalf("ran %v", c.args)
	}
	if len(w.Channels) != 1 || w.Channels[0].Where != "a chat at 127.0.0.1" || !w.Running || w.Device != "nas" || w.Trying.Problem != "" {
		t.Fatalf("the page got %s", raw)
	}
	if file := strings.TrimPrefix(c.args[len(c.args)-1], "--url-file="); file == c.args[len(c.args)-1] {
		t.Fatalf("no file with the address: %v", c.args)
	} else if _, err := os.Stat(filepath.Dir(file)); !os.IsNotExist(err) {
		t.Errorf("the address was left in %s", file)
	}
	mu.Lock()
	if len(got) != 1 || !strings.HasPrefix(got[0], "A test from nas") {
		t.Fatalf("the test message: %q", got)
	}
	mu.Unlock()

	// Where no password window can open, the command to type instead names
	// no file of the page's and no address.
	if hand := byHand(c.args); strings.Contains(hand, "-file") || strings.Contains(hand, "--page") || !strings.HasSuffix(hand, "knk workflows channel add slack --name=chat") {
		t.Errorf("the command to type instead: %s", hand)
	}
	if hand := byHand([]string{"workflows", "channel", "add", "web", "--page", "--name=hook", "--url-file=/tmp/x/url", "--key-file=/tmp/x/key", "--sign-file=/tmp/x/sign"}); !strings.HasSuffix(hand, "knk workflows channel add web --name=hook --auth --sign") {
		t.Errorf("the command to type instead: %s", hand)
	}
	if hand := byHand([]string{"workflows", "set", "--page", "--file=/tmp/x/workflows"}); strings.Contains(hand, "/tmp/x") || !strings.Contains(hand, "workflows set --file 'a file") {
		t.Errorf("the command to type instead: %s", hand)
	}

	// A workflow that would not run is refused before the password window.
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(ran) }
	before := count()
	for _, bad := range []m{
		{"flows": []m{{"name": "a", "on": m{"event": "change"}, "do": []m{{"kind": "tell", "channel": "pager"}}}}},
		{"flows": []m{{"name": "a", "on": m{"event": "access_changed"}, "do": []m{{"kind": "prepare", "change": "remove"}}}}},
		{"flows": []m{{"name": "a", "on": m{"event": "change"}, "do": []m{}}}},
	} {
		if e := n.call("workflows-save", bad, nil); e == "" {
			t.Errorf("%v was accepted", bad)
		}
	}
	if count() != before {
		t.Fatal("asked for a password for workflows that would be refused")
	}
	n.must("workflows-save", m{"flows": []m{{"name": "new-devices", "on": m{"event": "device_added"}, "if": []m{{"field": "group", "op": "is", "value": "servers"}},
		"do": []m{{"kind": "tell", "channel": "chat", "text": "{device} joined"}, {"kind": "prepare", "change": "add_group", "group": "new"}}}}}, nil)
	w, _ = page()
	if c = last(); !slices.Equal(c.args[:3], []string{"workflows", "set", "--page"}) || !strings.Contains(c.why, "1 workflow") {
		t.Fatalf("ran %+v", c)
	}
	if len(w.Flows) != 1 || w.Flows[0].Name != "new-devices" || len(w.Flows[0].Do) != 2 || len(w.Status) != 1 {
		t.Fatalf("saved %+v", w.Flows)
	}
	if cfg, err := flow.Load(string(dir)); err != nil || len(cfg.Channels) != 1 || cfg.Channels[0].URL != secret {
		t.Fatalf("saving the workflows lost the channel: %+v %v", cfg, err)
	}

	// A trial run tells, and says that it is one.
	n.must("workflow-do", m{"what": "test", "name": "new-devices"}, nil)
	page()
	mu.Lock()
	if len(got) != 2 || !strings.Contains(got[1], "This is a test") || !strings.Contains(got[1], "example-device joined") {
		t.Fatalf("the trial run said %q", got)
	}
	mu.Unlock()
	for _, bad := range []m{{"what": "test", "name": "--file=/etc/passwd"}, {"what": "sign", "name": "chat"}, {"what": "channel-remove", "name": ""}} {
		if e := n.call("workflow-do", bad, nil); e == "" {
			t.Errorf("%v was accepted", bad)
		}
	}

	// Nobody gives the password: nothing changes, and the page is told so.
	mu.Lock()
	refuse = errDeclined
	mu.Unlock()
	n.must("workflows-save", m{"flows": []m{}}, nil)
	if w, _ = page(); !w.Trying.Declined || w.Trying.Problem != "" || len(w.Flows) != 1 {
		t.Fatalf("after a closed password window: %+v, %d workflows", w.Trying, len(w.Flows))
	}
	mu.Lock()
	refuse = nil
	mu.Unlock()

	// What a workflow prepared is listed until it is dismissed on this computer.
	mu.Lock()
	drafts = []flow.Draft{{ID: "draft-0123456789abcdef", Flow: "new-devices", Made: time.Now(), Change: "add_group", Device: "nas", Group: "new", Why: "Added nas"}}
	mu.Unlock()
	if w, _ = page(); len(w.Prepared) != 1 || w.Prepared[0].Device != "nas" {
		t.Fatalf("prepared: %+v", w.Prepared)
	}
	n.must("prepared-dismiss", m{"id": "draft-0123456789abcdef"}, nil)
	if w, _ = page(); len(w.Prepared) != 0 {
		t.Fatalf("a dismissed change is still listed: %+v", w.Prepared)
	}

	// A channel in use stays; the administrator's side says why.
	n.must("workflow-do", m{"what": "channel-remove", "name": "chat"}, nil)
	if w, _ = page(); !strings.Contains(w.Trying.Problem, "new-devices tells chat") || len(w.Channels) != 1 {
		t.Fatalf("removed a channel in use: %+v", w)
	}
}
